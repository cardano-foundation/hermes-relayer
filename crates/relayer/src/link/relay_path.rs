use alloc::collections::BTreeMap as HashMap;
use alloc::collections::{BTreeSet, VecDeque};
use ibc_relayer_types::core::ics04_channel::packet::Sequence;
use std::ops::Sub;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ibc_proto::google::protobuf::Any;
use ibc_proto::ibc::applications::transfer::v2::FungibleTokenPacketData as RawPacketData;
use itertools::Itertools;
use tracing::{debug, error, info, span, trace, warn, Level};

use ibc_relayer_types::core::ics02_client::client_type::ClientType;
use ibc_relayer_types::core::ics02_client::events::ClientMisbehaviour as ClientMisbehaviourEvent;
use ibc_relayer_types::core::ics03_connection::connection::State as ConnectionState;
use ibc_relayer_types::core::ics04_channel::channel::{
    ChannelEnd, Ordering, State as ChannelState,
};
use ibc_relayer_types::core::ics04_channel::events::{SendPacket, WriteAcknowledgement};
use ibc_relayer_types::core::ics04_channel::msgs::{
    acknowledgement::MsgAcknowledgement, chan_close_confirm::MsgChannelCloseConfirm,
    recv_packet::MsgRecvPacket, timeout::MsgTimeout, timeout_on_close::MsgTimeoutOnClose,
};
use ibc_relayer_types::core::ics04_channel::packet::{Packet, PacketMsgType};
use ibc_relayer_types::core::ics24_host::identifier::{ChannelId, ClientId, ConnectionId, PortId};
use ibc_relayer_types::events::{IbcEvent, IbcEventType, WithBlockDataType};
use ibc_relayer_types::signer::Signer;
use ibc_relayer_types::timestamp::Timestamp;
use ibc_relayer_types::tx_msg::Msg;
use ibc_relayer_types::Height;

use crate::chain::counterparty::unreceived_acknowledgements;
use crate::chain::counterparty::unreceived_packets;
use crate::chain::endpoint::ChainStatus;
use crate::chain::handle::ChainHandle;
use crate::chain::requests::Paginate;
use crate::chain::requests::QueryChannelRequest;
use crate::chain::requests::QueryClientEventRequest;
use crate::chain::requests::QueryClientStateRequest;
use crate::chain::requests::QueryConnectionRequest;
use crate::chain::requests::QueryHeight;
use crate::chain::requests::QueryHostConsensusStateRequest;
use crate::chain::requests::QueryNextSequenceReceiveRequest;
use crate::chain::requests::QueryPacketCommitmentRequest;
use crate::chain::requests::QueryPacketDelayRequest;
use crate::chain::requests::QueryTxRequest;
use crate::chain::requests::QueryUnreceivedAcksRequest;
use crate::chain::requests::QueryUnreceivedPacketsRequest;
use crate::chain::requests::{IncludeProof, Qualified};
use crate::chain::tracking::TrackedMsgs;
use crate::chain::tracking::TrackingId;
use crate::channel::error::ChannelError;
use crate::channel::{Channel, ChannelSide};
use crate::config::types::ics20_field_size_limit::Ics20FieldSizeLimit;
use crate::config::types::ics20_field_size_limit::ValidationResult;
use crate::config::ChainConfig;
use crate::event::source::EventBatch;
use crate::event::IbcEventWithHeight;
use crate::foreign_client::{ForeignClient, ForeignClientError};
use crate::link::error::{self, LinkError};
use crate::link::operational_data::{
    OperationalData, OperationalDataTarget, TrackedEvents, TransitMessage,
};
use crate::link::packet_events::query_packet_events_at_source_heights;
use crate::link::packet_events::query_send_packet_events;
use crate::link::packet_events::query_write_ack_events;
use crate::link::pending::PendingTxs;
use crate::link::relay_sender::{AsyncReply, SubmitReply};
use crate::link::relay_summary::RelaySummary;
use crate::link::LinkParameters;
use crate::link::{pending, relay_sender};
use crate::path::PathIdentifiers;
use crate::telemetry;
use crate::util::collate::CollatedIterExt;
use crate::util::pretty::PrettyEvents;
use crate::util::queue::Queue;

const MAX_RETRIES: usize = 5;

#[path = "cardano_proofs.rs"]
mod cardano_proofs;

/// Whether or not to resubmit packets when pending transactions
/// fail to process within the given timeout duration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Resubmit {
    Yes,
    No,
}

impl Resubmit {
    /// Packet resubmission is enabled when the clear interval for packets is 0. Otherwise,
    /// when the packet clear interval is > 0, the relayer will periodically clear unsent packets
    /// such that resubmitting packets is not necessary.
    pub fn from_clear_interval(clear_interval: u64) -> Self {
        if clear_interval == 0 {
            Self::Yes
        } else {
            Self::No
        }
    }
}

fn retry_cardano_refund_preparation<T>(
    timeout: Duration,
    mut attempt: impl FnMut() -> Result<T, LinkError>,
    now: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<T, LinkError> {
    let deadline = now() + timeout;
    loop {
        let error = match attempt() {
            Ok(result) => return Ok(result),
            Err(error) => error,
        };
        // Retry only readiness failures from queries and client preparation.
        // Submission errors may be ambiguous and keep their existing reconciliation.
        let readiness_failure = matches!(
            error.detail(),
            error::LinkErrorDetail::Query(_)
                | error::LinkErrorDetail::Client(_)
                | error::LinkErrorDetail::Channel(_)
        ) && error
            .to_string()
            .contains("Current HostState root is not yet stability-accepted");
        // Only retry the observed transport timeout when it came from a query.
        // A channel submission can contain the same message with an unknown outcome.
        let query_failure = match error.detail() {
            error::LinkErrorDetail::Query(_) => true,
            error::LinkErrorDetail::Channel(channel) => matches!(
                &channel.source,
                crate::channel::error::ChannelErrorDetail::Query(_)
                    | crate::channel::error::ChannelErrorDetail::ChainQuery(_)
            ),
            _ => false,
        };
        let retryable = readiness_failure
            || (query_failure
                && error
                    .to_string()
                    .contains("Ogmios WebSocket connection timed out after "));
        let remaining = deadline.saturating_duration_since(now());
        if !retryable || remaining.is_zero() {
            return Err(error);
        }
        let delay = Duration::from_secs(30).min(remaining);
        warn!(%error, retry_after_seconds = delay.as_secs(),
            "Retaining Cardano refund while a temporary preparation failure recovers");
        sleep(delay);
        if now() >= deadline {
            return Err(error);
        }
    }
}

#[derive(Default)]
struct PacketChecks {
    receives: Option<BTreeSet<Sequence>>,
    acknowledgements: Option<BTreeSet<Sequence>>,
    closed: Option<bool>,
}

struct PacketSnapshot {
    status: ChainStatus,
    checks: PacketChecks,
}

struct PacketSubmission {
    operation: OperationalData,
    reply: crossbeam_channel::Receiver<Result<AsyncReply, LinkError>>,
}

struct CardanoDiscovery {
    packets: crossbeam_channel::Sender<TrackedEvents>,
    next_receive: crossbeam_channel::Sender<IbcEventWithHeight>,
    queued: crossbeam_channel::Receiver<IbcEventWithHeight>,
}

impl CardanoDiscovery {
    fn suggest_root(&self, send: IbcEventWithHeight) {
        // There is only one producer. While a previous header is confirming,
        // retain the newest send as the hint. Only the hint is replaceable.
        let Err(crossbeam_channel::TrySendError::Full(mut next)) = self.next_receive.try_send(send)
        else {
            return;
        };
        if let Ok(previous) = self.queued.try_recv() {
            info!(old = %previous.height, new = %next.height, "Coalescing pending Cardano update hints");
            if previous.height > next.height {
                next = previous;
            }
        }
        let _ = self.next_receive.try_send(next);
    }
}

pub struct RelayPath<ChainA: ChainHandle, ChainB: ChainHandle> {
    channel: Channel<ChainA, ChainB>,
    refresh_cardano_route: bool,
    route_heights: Option<(Height, Height)>,

    pub(crate) path_id: PathIdentifiers,

    // Operational data, targeting both the source and destination chain.
    // These vectors of operational data are ordered decreasingly by
    // their age, with element at position `0` being the oldest.
    // The operational data targeting the source chain comprises
    // mostly timeout packet messages.
    // The operational data targeting the destination chain
    // comprises mostly RecvPacket and Ack msgs.
    pub src_operational_data: Queue<OperationalData>,
    pub dst_operational_data: Queue<OperationalData>,

    // Toggle for the transaction confirmation mechanism.
    confirm_txes: bool,
    source_submission: Option<PacketSubmission>,
    destination_submission: Option<PacketSubmission>,
    receive_streak: usize,
    prepared_packets: bool,
    discovery: Option<CardanoDiscovery>,
    cardano_activity: Option<Arc<AtomicBool>>,
    independent_source_submission: bool,

    // Stores pending (i.e., unconfirmed) operational data.
    // The relaying path periodically tries to confirm these pending
    // transactions if [`confirm_txes`] is true.
    pending_txs_src: PendingTxs<ChainA>,
    pending_txs_dst: PendingTxs<ChainB>,

    pub max_memo_size: Ics20FieldSizeLimit,
    pub max_receiver_size: Ics20FieldSizeLimit,
    pub exclude_src_sequences: Vec<Sequence>,
}

impl<ChainA: ChainHandle, ChainB: ChainHandle> RelayPath<ChainA, ChainB> {
    pub fn new(
        channel: Channel<ChainA, ChainB>,
        with_tx_confirmation: bool,
        link_parameters: LinkParameters,
    ) -> Result<Self, LinkError> {
        let src_chain = channel.src_chain().clone();
        let dst_chain = channel.dst_chain().clone();

        let src_chain_id = src_chain.id();
        let dst_chain_id = dst_chain.id();

        let src_channel_id = channel
            .src_channel_id()
            .ok_or_else(|| LinkError::missing_channel_id(src_chain.id()))?
            .clone();

        let dst_channel_id = channel
            .dst_channel_id()
            .ok_or_else(|| LinkError::missing_channel_id(dst_chain.id()))?
            .clone();

        let src_port_id = channel.src_port_id().clone();
        let dst_port_id = channel.dst_port_id().clone();

        let path = PathIdentifiers {
            port_id: dst_port_id.clone(),
            channel_id: dst_channel_id.clone(),
            counterparty_port_id: src_port_id.clone(),
            counterparty_channel_id: src_channel_id.clone(),
        };
        let refresh_cardano_route = matches!(
            src_chain.config().map_err(LinkError::relayer)?,
            ChainConfig::Cardano(_)
        ) || matches!(
            dst_chain.config().map_err(LinkError::relayer)?,
            ChainConfig::Cardano(_)
        );

        let independent_source_submission = channel.ordering == Ordering::Unordered
            && channel.connection_delay.is_zero()
            && matches!(
                src_chain.config().map_err(LinkError::relayer)?,
                ChainConfig::Cardano(_)
            );
        Ok(Self {
            source_submission: None,
            destination_submission: None,
            receive_streak: 0,
            prepared_packets: false,
            discovery: None,
            cardano_activity: None,
            independent_source_submission,
            channel,
            refresh_cardano_route,
            route_heights: None,

            path_id: path,

            src_operational_data: Queue::new(),
            dst_operational_data: Queue::new(),

            confirm_txes: with_tx_confirmation,
            pending_txs_src: PendingTxs::new(src_chain, src_channel_id, src_port_id, dst_chain_id),
            pending_txs_dst: PendingTxs::new(dst_chain, dst_channel_id, dst_port_id, src_chain_id),

            max_memo_size: link_parameters.max_memo_size,
            max_receiver_size: link_parameters.max_receiver_size,

            exclude_src_sequences: link_parameters.exclude_src_sequences,
        })
    }

    pub fn src_chain(&self) -> &ChainA {
        self.channel.src_chain()
    }

    pub fn dst_chain(&self) -> &ChainB {
        self.channel.dst_chain()
    }

    pub fn src_client_id(&self) -> &ClientId {
        self.channel.src_client_id()
    }

    pub fn dst_client_id(&self) -> &ClientId {
        self.channel.dst_client_id()
    }

    pub fn src_connection_id(&self) -> &ConnectionId {
        self.channel.src_connection_id()
    }

    pub fn dst_connection_id(&self) -> &ConnectionId {
        self.channel.dst_connection_id()
    }

    pub fn src_port_id(&self) -> &PortId {
        &self.path_id.counterparty_port_id
    }

    pub fn dst_port_id(&self) -> &PortId {
        &self.path_id.port_id
    }

    pub fn src_channel_id(&self) -> &ChannelId {
        &self.path_id.counterparty_channel_id
    }

    pub fn dst_channel_id(&self) -> &ChannelId {
        &self.path_id.channel_id
    }

    pub fn channel(&self) -> &Channel<ChainA, ChainB> {
        &self.channel
    }

    /// Refresh both ends at explicit heights, bypassing the open-channel cache.
    /// A half-completed cutover waits without changing the route or queued work.
    pub fn refresh_channel_route(&mut self) -> Result<(), LinkError> {
        if !self.refresh_cardano_route {
            return Ok(());
        }
        let heights = (self.src_latest_height()?, self.dst_latest_height()?);
        if self.route_heights == Some(heights) {
            return Ok(());
        }
        let source = self.src_channel(QueryHeight::Specific(heights.0))?;
        let destination = self.dst_channel(QueryHeight::Specific(heights.1))?;
        let unavailable = |detail: &str| LinkError::channel_route(detail.to_string());
        let mut mismatches = Vec::new();
        for (side, actual, expected_port, expected_channel) in [
            ("source", &source, self.dst_port_id(), self.dst_channel_id()),
            (
                "destination",
                &destination,
                self.src_port_id(),
                self.src_channel_id(),
            ),
        ] {
            if actual.counterparty().port_id() != expected_port {
                mismatches.push(format!(
                    "{side}.counterparty.port_id expected={expected_port} actual={}",
                    actual.counterparty().port_id()
                ));
            }
            if actual.counterparty().channel_id() != Some(expected_channel) {
                mismatches.push(format!(
                    "{side}.counterparty.channel_id expected={expected_channel} actual={:?}",
                    actual.counterparty().channel_id()
                ));
            }
            if actual.ordering != self.channel.ordering {
                mismatches.push(format!(
                    "{side}.ordering expected={:?} actual={:?}",
                    self.channel.ordering, actual.ordering
                ));
            }
        }
        if source.version != destination.version {
            mismatches.push(format!(
                "destination.version expected={} actual={}",
                source.version, destination.version
            ));
        }
        if !mismatches.is_empty() {
            return Err(unavailable(&format!(
                "channel identity, ordering or version changed: source={}/{} on {} at {} destination={}/{} on {} at {}: {}",
                self.src_port_id(), self.src_channel_id(), self.src_chain().id(), heights.0,
                self.dst_port_id(), self.dst_channel_id(), self.dst_chain().id(), heights.1,
                mismatches.join(" | "),
            )));
        }
        let ([source_hop], [destination_hop]) = (
            source.connection_hops().as_slice(),
            destination.connection_hops().as_slice(),
        ) else {
            return Err(unavailable("one connection hop is required on both ends"));
        };
        if source_hop == self.src_connection_id() && destination_hop == self.dst_connection_id() {
            self.route_heights = Some(heights);
            return Ok(());
        }
        let (source_connection, _) = self
            .src_chain()
            .query_connection(
                QueryConnectionRequest {
                    connection_id: source_hop.clone(),
                    height: QueryHeight::Specific(heights.0),
                },
                IncludeProof::No,
            )
            .map_err(LinkError::relayer)?;
        let (destination_connection, _) = self
            .dst_chain()
            .query_connection(
                QueryConnectionRequest {
                    connection_id: destination_hop.clone(),
                    height: QueryHeight::Specific(heights.1),
                },
                IncludeProof::No,
            )
            .map_err(LinkError::relayer)?;
        if !source_connection.state_matches(&ConnectionState::Open)
            || !destination_connection.state_matches(&ConnectionState::Open)
            || source_connection.counterparty().connection_id() != Some(destination_hop)
            || destination_connection.counterparty().connection_id() != Some(source_hop)
            || source_connection.counterparty().client_id() != destination_connection.client_id()
            || destination_connection.counterparty().client_id() != source_connection.client_id()
            || source_connection.delay_period() != destination_connection.delay_period()
        {
            return Err(unavailable(
                "waiting for both channel ends to use the replacement connection",
            ));
        }

        self.prepared_packets = false;
        let previous = self.channel.clone();
        self.channel = Channel {
            ordering: source.ordering,
            a_side: ChannelSide::new(
                previous.src_chain().clone(),
                source_connection.client_id().clone(),
                source_hop.clone(),
                self.src_port_id().clone(),
                Some(self.src_channel_id().clone()),
                Some(source.version.clone()),
            ),
            b_side: ChannelSide::new(
                previous.dst_chain().clone(),
                destination_connection.client_id().clone(),
                destination_hop.clone(),
                self.dst_port_id().clone(),
                Some(self.dst_channel_id().clone()),
                Some(destination.version.clone()),
            ),
            connection_delay: source_connection.delay_period(),
        };
        // Rebuild from retained events, including the new connection delay.
        // Queries or client updates may fail. Publish the replacement queues
        // only after all their messages have been prepared successfully.
        let rebuilt = (|| {
            let mut source_queue = VecDeque::new();
            let mut destination_queue = VecDeque::new();
            for old in self
                .src_operational_data
                .clone_vec()
                .into_iter()
                .chain(self.dst_operational_data.clone_vec())
            {
                let (source, destination) = self.generate_operational_data(old.into_events())?;
                for data in [source, destination].into_iter().flatten() {
                    if data.batch.is_empty() {
                        continue;
                    }
                    let data = self.prepare_operational_data(data)?;
                    match data.target {
                        OperationalDataTarget::Source => source_queue.push_back(data),
                        OperationalDataTarget::Destination => destination_queue.push_back(data),
                    }
                }
            }
            Ok::<_, LinkError>((source_queue, destination_queue))
        })();
        let (source_queue, destination_queue) = match rebuilt {
            Ok(queues) => queues,
            Err(error) => {
                self.channel = previous;
                return Err(error);
            }
        };
        self.src_operational_data.replace(source_queue);
        self.dst_operational_data.replace(destination_queue);
        self.route_heights = Some(heights);
        info!(source_connection = %source_hop, destination_connection = %destination_hop,
            "packet worker adopted the channel replacement connection");
        Ok(())
    }

    fn src_channel(&self, height_query: QueryHeight) -> Result<ChannelEnd, LinkError> {
        self.src_chain()
            .query_channel(
                QueryChannelRequest {
                    port_id: self.src_port_id().clone(),
                    channel_id: self.src_channel_id().clone(),
                    height: height_query,
                },
                IncludeProof::No,
            )
            .map(|(channel_end, _)| channel_end)
            .map_err(|e| LinkError::channel(ChannelError::query(self.src_chain().id(), e)))
    }

    fn dst_channel(&self, height_query: QueryHeight) -> Result<ChannelEnd, LinkError> {
        self.dst_chain()
            .query_channel(
                QueryChannelRequest {
                    port_id: self.dst_port_id().clone(),
                    channel_id: self.dst_channel_id().clone(),
                    height: height_query,
                },
                IncludeProof::No,
            )
            .map(|(channel_end, _)| channel_end)
            .map_err(|e| LinkError::channel(ChannelError::query(self.dst_chain().id(), e)))
    }

    fn src_signer(&self) -> Result<Signer, LinkError> {
        self.src_chain()
            .get_signer()
            .map_err(|e| LinkError::signer(self.src_chain().id(), e))
    }

    fn dst_signer(&self) -> Result<Signer, LinkError> {
        self.dst_chain()
            .get_signer()
            .map_err(|e| LinkError::signer(self.dst_chain().id(), e))
    }

    pub(crate) fn src_latest_height(&self) -> Result<Height, LinkError> {
        self.src_chain()
            .query_latest_height()
            .map_err(|e| LinkError::query(self.src_chain().id(), e))
    }

    pub(crate) fn dst_latest_height(&self) -> Result<Height, LinkError> {
        self.dst_chain()
            .query_latest_height()
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))
    }

    fn src_time_at_height(&self, height: Height) -> Result<Instant, LinkError> {
        Self::chain_time_at_height(self.src_chain(), height)
    }

    fn dst_time_at_height(&self, height: Height) -> Result<Instant, LinkError> {
        Self::chain_time_at_height(self.dst_chain(), height)
    }

    pub(crate) fn src_time_latest(&self) -> Result<Instant, LinkError> {
        let elapsed = Timestamp::now()
            .duration_since(
                &self
                    .src_chain()
                    .query_application_status()
                    .unwrap()
                    .timestamp,
            )
            .unwrap_or_default();

        Ok(Instant::now().sub(elapsed))
    }

    pub(crate) fn dst_time_latest(&self) -> Result<Instant, LinkError> {
        let elapsed = Timestamp::now()
            .duration_since(
                &self
                    .dst_chain()
                    .query_application_status()
                    .unwrap()
                    .timestamp,
            )
            .unwrap_or_default();

        Ok(Instant::now().sub(elapsed))
    }

    pub(crate) fn src_max_block_time(&self) -> Result<Duration, LinkError> {
        // TODO(hu55a1n1): Ideally, we should get the `max_expected_time_per_block` using the
        // `/genesis` endpoint once it is working in tendermint-rs.
        Ok(self
            .src_chain()
            .config()
            .map_err(LinkError::relayer)?
            .max_block_time())
    }

    pub(crate) fn dst_max_block_time(&self) -> Result<Duration, LinkError> {
        Ok(self
            .dst_chain()
            .config()
            .map_err(LinkError::relayer)?
            .max_block_time())
    }

    fn unordered_channel(&self) -> bool {
        self.channel.ordering == Ordering::Unordered
    }

    fn ordered_channel(&self) -> bool {
        self.channel.ordering == Ordering::Ordered
    }

    pub fn build_update_client_on_dst(&self, height: Height) -> Result<Vec<Any>, LinkError> {
        let client = self.restore_dst_client();
        client
            .wait_and_build_update_client_for_proof(height)
            .map_err(LinkError::client)
    }

    pub fn build_update_client_on_src(&self, height: Height) -> Result<Vec<Any>, LinkError> {
        let client = self.restore_src_client();
        client
            .wait_and_build_update_client_for_proof(height)
            .map_err(LinkError::client)
    }

    fn build_chan_close_confirm_from_event(
        &self,
        event: &IbcEventWithHeight,
    ) -> Result<Option<Any>, LinkError> {
        // Build the `MsgChannelCloseConfirm` only from `Timeout` or `CloseInitChannel` event types
        if event.event.event_type() != IbcEventType::Timeout
            && event.event.event_type() != IbcEventType::CloseInitChannel
        {
            return Ok(None);
        }

        // Nothing to do if channel on destination is already closed
        let dst_channel = self.dst_channel(QueryHeight::Latest)?;

        if dst_channel.state_matches(&ChannelState::Closed) {
            return Ok(None);
        }

        let src_channel_id = self.src_channel_id();
        let proofs = self
            .src_chain()
            .build_channel_proofs(self.src_port_id(), src_channel_id, event.height)
            .map_err(|e| LinkError::channel(ChannelError::channel_proof(e)))?;

        let counterparty_upgrade_sequence = self.src_channel(QueryHeight::Latest)?.upgrade_sequence;

        // Build the domain type message
        let new_msg = MsgChannelCloseConfirm {
            port_id: self.dst_port_id().clone(),
            channel_id: self.dst_channel_id().clone(),
            proofs,
            signer: self.dst_signer()?,
            counterparty_upgrade_sequence,
        };

        Ok(Some(new_msg.to_any()))
    }

    /// Determines if the events received are relevant and should be processed.
    /// Only events for a port/channel matching one of the channel ends should be processed.
    fn filter_relaying_events(
        &self,
        events: Vec<IbcEventWithHeight>,
        tracking_id: TrackingId,
    ) -> TrackedEvents {
        let src_channel_id = self.src_channel_id();

        let mut result = vec![];

        for event_with_height in events.into_iter() {
            match &event_with_height.event {
                IbcEvent::SendPacket(send_packet_ev) => {
                    if src_channel_id == send_packet_ev.src_channel_id()
                        && self.src_port_id() == send_packet_ev.src_port_id()
                    {
                        result.push(event_with_height);
                    }
                }
                IbcEvent::WriteAcknowledgement(write_ack_ev) => {
                    if src_channel_id == write_ack_ev.dst_channel_id()
                        && self.src_port_id() == write_ack_ev.dst_port_id()
                    {
                        result.push(event_with_height);
                    }
                }
                IbcEvent::CloseInitChannel(chan_close_ev) => {
                    if src_channel_id == chan_close_ev.channel_id()
                        && self.src_port_id() == chan_close_ev.port_id()
                    {
                        result.push(event_with_height);
                    }
                }
                IbcEvent::TimeoutPacket(timeout_ev) => {
                    if src_channel_id == timeout_ev.src_channel_id()
                        && self.channel.src_port_id() == timeout_ev.src_port_id()
                    {
                        result.push(event_with_height);
                    }
                }
                _ => {}
            }
        }

        // Transform into `TrackedEvents`
        TrackedEvents::new(result, tracking_id)
    }

    fn relay_pending_packets(
        &self,
        height: Option<Height>,
        clear_limit: usize,
    ) -> Result<(), LinkError> {
        let _span = span!(Level::ERROR, "relay_pending_packets", ?height).entered();

        let tracking_id = TrackingId::new_packet_clearing();
        telemetry!(received_event_batch, tracking_id);

        let src_config = self.src_chain().config().map_err(LinkError::relayer)?;
        let chunk_size = src_config.query_packets_chunk_size();

        for i in 1..=MAX_RETRIES {
            let cleared_recv = self.schedule_recv_packet_and_timeout_msgs(
                height,
                chunk_size,
                clear_limit,
                tracking_id,
            );

            let cleared_ack =
                self.schedule_packet_ack_msgs(height, chunk_size, clear_limit, tracking_id);

            match cleared_recv.and(cleared_ack) {
                Ok(()) => return Ok(()),
                Err(e) => error!(
                    "failed to clear packets, retry {}/{}: {}",
                    i, MAX_RETRIES, e
                ),
            }
        }

        Err(LinkError::old_packet_clearing_failed())
    }

    /// Clears any packets that were sent before `height`.
    /// If no height is passed in, then the latest height of the source chain is used.
    pub fn schedule_packet_clearing(
        &self,
        height: Option<Height>,
        clear_limit: usize,
    ) -> Result<(), LinkError> {
        let _span = span!(Level::ERROR, "schedule_packet_clearing", ?height).entered();

        let clear_height = height
            .map(|h| h.decrement().map_err(|e| LinkError::decrement_height(h, e)))
            .transpose()?;

        let clear_height = if let Some(clear_height) = clear_height {
            let latest_src_height = self.src_latest_height()?;
            let capped_clear_height =
                cap_packet_clearing_height_to_latest(clear_height, latest_src_height);

            if capped_clear_height != clear_height {
                warn!(
                    %clear_height,
                    %latest_src_height,
                    %capped_clear_height,
                    src_chain = %self.src_chain().id(),
                    src_channel = %self.src_channel_id(),
                    "packet clearing query height is ahead of source latest height; capping to avoid waiting for an unavailable proof height",
                );
            }

            Some(capped_clear_height)
        } else {
            None
        };

        self.relay_pending_packets(clear_height, clear_limit)?;

        debug!(height = ?clear_height, "done relaying pending packets at clear height");

        Ok(())
    }

    /// Generate & schedule operational data from the input `batch` of IBC events.
    pub fn update_schedule(&self, batch: EventBatch) -> Result<(), LinkError> {
        let _span = span!(
            Level::ERROR,
            "update_schedule",
            %batch.tracking_id,
            %batch.height,
        )
        .entered();

        // Collect relevant events from the incoming batch & adjust their height.
        let events = self.filter_relaying_events(batch.events, batch.tracking_id);

        // Update telemetry info
        telemetry!({
            for event_with_height in events.events() {
                self.backlog_update(&event_with_height.event);
            }
        });

        // Only a new live send can trigger an early update. Recovery scans
        // often include old packets for which a retained root already exists.
        if let Some(discovery) = &self.discovery {
            if let Some(send) = events
                .events()
                .iter()
                .find(|ev| matches!(ev.event, IbcEvent::SendPacket(_)))
            {
                let pending = self.restore_dst_client().in_flight_update_heights();
                if (!discovery.packets.is_empty() || !pending.is_empty())
                    && !pending.iter().any(|h| *h > send.height)
                {
                    discovery.suggest_root(send.clone());
                }
            }
        }
        self.events_to_operational_data(events)
    }

    /// Only the background worker splits discovery from submission. The
    /// original link filters live events and scans for missed packets. The
    /// executor owns all proof, timeout, submission and confirmation state.
    pub(crate) fn separate_cardano_discovery(
        &mut self,
    ) -> Result<Option<(Self, crossbeam_channel::Receiver<TrackedEvents>)>, LinkError> {
        if !self.preserve_packet_origin() || !self.channel.connection_delay.is_zero() {
            return Ok(None);
        }
        let mut executor = self.new_worker_path()?;
        let mut updater = self.new_worker_path()?;
        let (next_receive, hints) = crossbeam_channel::bounded(1);
        let queued = hints.clone();
        let span = tracing::Span::current();
        std::thread::Builder::new().name("cardano-receive-update".into()).spawn(move || {
            let _guard = span.enter();
            for event in hints {
                if let Err(error) = updater.prepare_receive_root(event) {
                    debug!(%error, "early client update unavailable, leaving packet to normal dispatch");
                }
            }
        }).map_err(|e| LinkError::channel_route(e.to_string()))?;
        let (packets, rx) = crossbeam_channel::unbounded();
        let active = Arc::new(AtomicBool::new(false));
        executor.cardano_activity = Some(active.clone());
        self.cardano_activity = Some(active);
        self.discovery = Some(CardanoDiscovery {
            packets,
            next_receive,
            queued,
        });
        Ok(Some((executor, rx)))
    }

    // Command workers see new blocks but not the independent executor's queue.
    // A long confirmation wait must not cause them to tear down a live path.
    pub(crate) fn cardano_executor_active(&self) -> bool {
        self.discovery
            .as_ref()
            .is_some_and(|d| !d.packets.is_empty())
            || self
                .cardano_activity
                .as_ref()
                .is_some_and(|active| active.load(AtomicOrdering::Acquire))
    }

    pub(crate) fn finish_cardano_pass(&self, retry_pending: bool) {
        if let Some(active) = &self.cardano_activity {
            active.store(
                retry_pending || self.destination_submission.is_some() || self.has_pending_work(),
                AtomicOrdering::Release,
            );
        }
    }

    fn new_worker_path(&self) -> Result<Self, LinkError> {
        Self::new(
            self.channel.clone(),
            self.confirm_txes,
            LinkParameters {
                src_port_id: self.src_port_id().clone(),
                src_channel_id: self.src_channel_id().clone(),
                max_memo_size: self.max_memo_size,
                max_receiver_size: self.max_receiver_size,
                exclude_src_sequences: self.exclude_src_sequences.clone(),
            },
        )
    }

    /// Read a bounded snapshot so that ongoing arrivals cannot defer dispatch.
    /// A live event and a recovery scan often describe the same transfer.
    pub(crate) fn collect_cardano_events(
        &mut self,
        rx: &crossbeam_channel::Receiver<TrackedEvents>,
        retry: &mut VecDeque<TrackedEvents>,
    ) -> Result<(), LinkError> {
        if retry.is_empty() && rx.is_empty() {
            return Ok(());
        }
        // Publish before draining the receiver so the command workers can
        // observe the handoff even while proof construction is blocked.
        if let Some(active) = &self.cardano_activity {
            active.store(true, AtomicOrdering::Release);
        }
        self.refresh_channel_route()?;
        let key = |event: &IbcEvent| match event {
            IbcEvent::SendPacket(event) => Some((false, event.packet.sequence)),
            IbcEvent::WriteAcknowledgement(event) => Some((true, event.packet.sequence)),
            _ => None,
        };
        // A clearing scan can rediscover the entire queue during one submission.
        // Keep the original proof for identical events. Do not suppress retries
        // of an in-flight transaction whose result is still unknown.
        let mut seen = HashMap::new();
        for op in self.dst_operational_data.clone_vec() {
            for msg in op.batch {
                let event = msg.event_with_height.event;
                if let Some(id) = key(&event) {
                    seen.insert(id, event);
                }
            }
        }
        let mut groups = Vec::new();
        retry.extend(rx.try_iter().take(rx.len().min(32)));
        for _ in 0..retry.len().min(32) {
            let mut group = retry.pop_front().expect("bounded snapshot");
            group.events.retain(|item| {
                let Some(key) = key(&item.event) else {
                    return true;
                };
                if seen.get(&key) == Some(&item.event) {
                    return false;
                }
                seen.insert(key, item.event.clone());
                true
            });
            if !group.is_empty() {
                groups.push(group);
            }
        }

        if groups.is_empty() {
            return Ok(());
        }
        self.prepared_packets = false;
        // Each event group keeps its own Cosmos proof height. Only the initial
        // destination checks are shared. The schedule is refreshed before relay.
        let snapshot = if groups.len() > 1
            && self.channel.connection_delay.is_zero()
            && self.preserve_packet_origin()
            && groups.iter().flat_map(TrackedEvents::events).all(|item| {
                matches!(
                    item.event,
                    IbcEvent::SendPacket(_) | IbcEvent::WriteAcknowledgement(_)
                )
            }) {
            // If one provider query fails, retry independently so an unrelated
            // receive can still progress while acknowledgement queries fail.
            self.packet_snapshot(groups.iter().flat_map(TrackedEvents::events))
                .inspect(|_| {
                    info!(
                        groups = groups.len(),
                        "Sharing Cardano packet checks across event groups"
                    )
                })
                .inspect_err(|err| warn!(%err, "Retrying Cardano packet checks separately"))
                .ok()
        } else {
            None
        };
        for group in groups {
            if let Err(err) = self.schedule_events(&group, snapshot.as_ref()) {
                if !err.is_retryable_preparation() {
                    return Err(err);
                }
                warn!(%err, "Retrying packet preparation without blocking other batches");
                retry.push_back(group);
            }
        }
        Ok(())
    }

    /// Produces and schedules operational data for this relaying path based on the input events.
    pub(crate) fn events_to_operational_data(
        &self,
        events: TrackedEvents,
    ) -> Result<(), LinkError> {
        // Obtain the operational data for the source chain (mostly timeout packets) and for the
        // destination chain (e.g., receive packet messages).
        if let Some(discovery) = &self.discovery {
            if !events.is_empty() {
                discovery.packets.send(events).map_err(|_| {
                    LinkError::channel_route("Cardano packet executor stopped".into())
                })?;
            }
            return Ok(());
        }
        self.schedule_events(&events, None)
    }

    fn schedule_events(
        &self,
        events: &TrackedEvents,
        snapshot: Option<&PacketSnapshot>,
    ) -> Result<(), LinkError> {
        let (src_opt, dst_opt) = self.generate_with_snapshot(events, snapshot)?;

        if let Some(src_od) = src_opt {
            self.schedule_operational_data(src_od)?;
        }
        if let Some(dst_od) = dst_opt {
            self.schedule_operational_data(dst_od)?;
        }

        Ok(())
    }

    /// Generates operational data out of a set of events.
    /// Handles building operational data targeting both the destination and source chains.
    ///
    /// For the destination chain, the op. data will contain `RecvPacket` messages,
    /// as well as channel close handshake (`ChanCloseConfirm`), `WriteAck` messages.
    ///
    /// For the source chain, the op. data will contain timeout packet messages (`MsgTimeoutOnClose`
    /// or `MsgTimeout`).
    fn generate_operational_data(
        &self,
        events: TrackedEvents,
    ) -> Result<(Option<OperationalData>, Option<OperationalData>), LinkError> {
        self.generate_with_snapshot(&events, None)
    }

    fn packet_snapshot<'a>(
        &self,
        input: impl Iterator<Item = &'a IbcEventWithHeight>,
    ) -> Result<PacketSnapshot, LinkError> {
        let status = self
            .dst_chain()
            .query_application_status()
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))?;
        let checks = self.packet_checks(input, Some(status.height))?;
        Ok(PacketSnapshot { status, checks })
    }

    fn generate_with_snapshot(
        &self,
        events: &TrackedEvents,
        snapshot: Option<&PacketSnapshot>,
    ) -> Result<(Option<OperationalData>, Option<OperationalData>), LinkError> {
        let _span = span!(
            Level::ERROR,
            "generate_operational_data",
            tracking_id = %events.tracking_id(),
        )
        .entered();

        let input = events.events();
        let src_height = match input.first() {
            None => return Ok((None, None)),
            Some(ev) => events.query_height.unwrap_or(ev.height),
        };

        let local;
        let PacketSnapshot {
            status: dst_latest_info,
            checks,
        } = match snapshot {
            Some(shared) => shared,
            None => {
                local = self.packet_snapshot(input.iter())?;
                &local
            }
        };
        let dst_latest_height = dst_latest_info.height;

        // Operational data targeting the source chain (e.g., Timeout packets)
        let mut src_od = OperationalData::new(
            dst_latest_height,
            OperationalDataTarget::Source,
            events.tracking_id(),
            self.channel.connection_delay,
        );

        // Operational data targeting the destination chain (e.g., SendPacket messages)
        let mut dst_od = OperationalData::new(
            src_height,
            OperationalDataTarget::Destination,
            events.tracking_id(),
            self.channel.connection_delay,
        );

        for event_with_height in input {
            trace!(event = %event_with_height, "processing event");

            if let Some(packet) = event_with_height.event.packet() {
                // If the event is a ICS-04 packet event, and the packet contains ICS-20
                // packet data, check that the ICS-20 fields are within the configured limits.
                if !check_ics20_fields_size(
                    &packet.data,
                    self.max_memo_size,
                    self.max_receiver_size,
                ) {
                    telemetry!(
                        filtered_packets,
                        &self.src_chain().id(),
                        &self.dst_chain().id(),
                        &packet.source_channel,
                        &packet.destination_channel,
                        &packet.source_port,
                        &packet.destination_port,
                        1
                    );
                    continue;
                }
            }

            let (dst_msg, src_msg) = match &event_with_height.event {
                IbcEvent::CloseInitChannel(_) => (
                    self.build_chan_close_confirm_from_event(event_with_height)?,
                    None,
                ),
                IbcEvent::TimeoutPacket(_) => {
                    // When a timeout packet for an ordered channel is processed on-chain (src here)
                    // the chain closes the channel but no close init event is emitted, instead
                    // we get a timeout packet event (this happens for both unordered and ordered channels)
                    // Here we check that the channel is closed on src and send a channel close confirm
                    // to the counterparty.
                    if self.ordered_channel()
                        && self
                            .src_channel(QueryHeight::Specific(event_with_height.height))?
                            .state_matches(&ChannelState::Closed)
                    {
                        (
                            self.build_chan_close_confirm_from_event(event_with_height)?,
                            None,
                        )
                    } else {
                        (None, None)
                    }
                }
                IbcEvent::SendPacket(ref event) => {
                    if self.send_packet_event_handled(event, checks.receives.as_ref())? {
                        debug!(?event, "SendPacket event has already been handled");

                        (None, None)
                    } else {
                        self.build_recv_or_timeout_from_send_packet_event(
                            event,
                            dst_latest_info,
                            checks.closed,
                            events.query_height.unwrap_or(event_with_height.height),
                        )?
                    }
                }
                IbcEvent::WriteAcknowledgement(ref event) => {
                    if checks
                        .closed
                        .map_or_else(|| self.channel_closed(QueryHeight::Latest), Ok)?
                    {
                        (None, None)
                    } else if self.write_ack_event_handled(event, checks)? {
                        debug!(
                            ?event,
                            "WriteAcknowledgement event has already been handled"
                        );

                        (None, None)
                    } else {
                        (
                            self.build_ack_from_recv_event(
                                event,
                                events.query_height.unwrap_or(event_with_height.height),
                            )?,
                            None,
                        )
                    }
                }
                _ => (None, None),
            };

            // Collect messages to be sent to the destination chain (e.g., RecvPacket)
            if let Some(msg) = dst_msg {
                trace!(%msg.type_url, event = %event_with_height, "collected event");

                dst_od.batch.push(TransitMessage {
                    event_with_height: event_with_height.clone(),
                    msg,
                });
            }

            // Collect timeout messages, to be sent to the source chain
            if let Some(msg) = src_msg {
                // For Ordered channels a single timeout event should be sent as this closes the channel.
                // Otherwise a multi message transaction will fail.
                if self.unordered_channel() || src_od.batch.is_empty() {
                    trace!(%msg.type_url, event = %event_with_height, "collected event");

                    src_od.batch.push(TransitMessage {
                        event_with_height: event_with_height.clone(),
                        msg,
                    });
                }
            }
        }

        let src_od = Some(src_od).filter(|s| !s.batch.is_empty());
        let dst_od = Some(dst_od).filter(|s| !s.batch.is_empty());

        Ok((src_od, dst_od))
    }

    /// Relays an [`OperationalData`] using a specific
    /// sender, which implements [`relay_sender::Submit`].
    pub(crate) fn relay_from_operational_data<S: relay_sender::Submit>(
        &self,
        initial_od: OperationalData,
    ) -> Result<S::Reply, LinkError> {
        // We will operate on potentially different operational data if the initial one fails.
        let _span = span!(Level::INFO, "relay", odata = %initial_od.info()).entered();

        let mut odata = initial_od;

        for i in 0..MAX_RETRIES {
            debug!(retry.current = i + 1, retry.max = MAX_RETRIES, "retrying");

            // Consume the operational data by attempting to send its messages
            match self.send_from_operational_data::<S>(&mut odata) {
                Ok(reply) => {
                    // Done with this op. data
                    info!("submitted");

                    telemetry!({
                        let (chain, counterparty, channel_id, port_id) =
                            self.target_info(odata.target);

                        ibc_telemetry::global().tx_submitted(
                            reply.len(),
                            odata.tracking_id,
                            &chain,
                            channel_id,
                            port_id,
                            &counterparty,
                        );
                    });

                    return Ok(reply);
                }
                Err(LinkError(error::LinkErrorDetail::Send(_), _)) => {
                    if i + 1 == MAX_RETRIES {
                        error!("{}/{} retries exhausted, giving up", i + 1, MAX_RETRIES)
                    } else {
                        debug!("{}/{} retries exhausted, retrying with newly-generated operational data", i + 1, MAX_RETRIES);

                        // If we haven't exhausted all retries, regenerate the op. data & retry
                        match self.regenerate_operational_data(odata.clone()) {
                            None => return Ok(S::Reply::empty()), // Nothing to retry
                            Some(new_od) => odata = new_od,
                        }
                    }
                }
                Err(e) => {
                    // Unrecoverable error, propagate up the stack
                    return Err(e);
                }
            }
        }

        Ok(S::Reply::empty())
    }

    /// Generates fresh operational data for a tx given the initial operational data
    /// that failed to send.
    ///
    /// Return value:
    ///   - `Some(..)`: a new operational data from which to retry sending,
    ///   - `None`: all the events in the initial operational data were exhausted (i.e., turned
    ///     into timeouts), so there is nothing to retry.
    ///
    /// Side effects: may schedule a new operational data targeting the source chain, comprising
    /// new timeout messages.
    pub(crate) fn regenerate_operational_data(
        &self,
        initial_odata: OperationalData,
    ) -> Option<OperationalData> {
        let previous_height = initial_odata.proofs_height;
        let op_info = initial_odata.info();

        warn!(
            "failed. Regenerate operational data from {} events",
            op_info.batch_len()
        );

        // Retry by re-generating the operational data using the initial events
        let (src_opt, dst_opt) = match self.generate_operational_data(initial_odata.into_events()) {
            Ok(new_operational_data) => new_operational_data,
            Err(e) => {
                error!(
                    "failed to regenerate operational data from initial data: {} \
                    with error {}, discarding this op. data",
                    op_info, e
                );
                return None;
            } // Cannot retry, contain the error by reporting a None
        };

        if let Some(src_od) = src_opt {
            if src_od.target == op_info.target() {
                // Our target is the _source_ chain, retry these messages
                info!(odata = %src_od.info(), "will retry");
                return self.retry_at_height(src_od, previous_height);
            } else {
                // Our target is the _destination_ chain, the data in `src_od` contains
                // potentially new timeout messages that have to be handled separately.
                if let Err(e) = self.schedule_operational_data(src_od) {
                    error!(
                        "failed to schedule newly-generated operational data from \
                        initial data: {} with error {}, discarding this op. data",
                        op_info, e
                    );
                    return None;
                }
            }
        }

        if let Some(dst_od) = dst_opt {
            if dst_od.target == op_info.target() {
                // Our target is the _destination_ chain, retry these messages
                info!(odata = %dst_od.info(), "will retry");
                return self.retry_at_height(dst_od, previous_height);
            } else {
                // Our target is the _source_ chain, but `dst_od` has new messages
                // intended for the destination chain, this should never be the case
                error!(
                    "generated new messages for destination chain while handling \
                    failed events targeting the source chain!",
                );
            }
        } else {
            // There is no message intended for the destination chain
            if op_info.target() == OperationalDataTarget::Destination {
                info!("exhausted all events from this operational data");
                return None;
            }
        }

        None
    }

    // A regenerated timeout can use a newer consensus height. Schedule its
    // client update and delay before retrying it, including after a pending tx.
    fn retry_at_height(&self, op: OperationalData, previous: Height) -> Option<OperationalData> {
        if op.proofs_height != previous && op.conn_delay_needed() && self.refresh_cardano_route {
            if let Err(e) = self.schedule_operational_data(op) {
                error!(%e, "failed to schedule a rebuilt packet with a new proof height");
            }
            return None;
        }
        Some(op)
    }

    /// Commit the bounded probabilistic observation before packet proof use.
    fn prepare_probabilistic_checkpoint_updates(
        &self,
        target: OperationalDataTarget,
        update_height: Height,
        _tracking_id: TrackingId,
    ) -> Result<(), LinkError> {
        let (client_state, _) = match target {
            OperationalDataTarget::Source => self
                .src_chain()
                .query_client_state(
                    QueryClientStateRequest {
                        client_id: self.src_client_id().clone(),
                        height: QueryHeight::Latest,
                    },
                    IncludeProof::No,
                )
                .map_err(|error| LinkError::query(self.src_chain().id(), error))?,
            OperationalDataTarget::Destination => self
                .dst_chain()
                .query_client_state(
                    QueryClientStateRequest {
                        client_id: self.dst_client_id().clone(),
                        height: QueryHeight::Latest,
                    },
                    IncludeProof::No,
                )
                .map_err(|error| LinkError::query(self.dst_chain().id(), error))?,
        };
        if client_state.client_type() != ClientType::CardanoProbabilistic {
            return Ok(());
        }

        // The probabilistic builder commits its bounded operations before returning.
        let messages = match target {
            OperationalDataTarget::Source => self.build_update_client_on_src(update_height)?,
            OperationalDataTarget::Destination => self.build_update_client_on_dst(update_height)?,
        };
        if !messages.is_empty() {
            error!("probabilistic proof preparation returned an unstaged update");
            return Err(LinkError::update_client_failed());
        }
        Ok(())
    }

    fn prepare_probabilistic_checkpoints(&self, odata: &OperationalData) -> Result<(), LinkError> {
        if odata.conn_delay_needed() {
            return Ok(());
        }
        self.prepare_probabilistic_checkpoint_updates(
            odata.target,
            odata.client_update_height(self)?,
            odata.tracking_id,
        )
    }

    fn send_from_operational_data<S: relay_sender::Submit>(
        &self,
        odata: &mut OperationalData,
    ) -> Result<S::Reply, LinkError> {
        if odata.batch.is_empty() {
            error!("ignoring empty operational data!");
            return Ok(S::Reply::empty());
        }

        let msgs = self.prepare_with_cardano_proof_retry(odata, |od| {
            self.prepare_probabilistic_checkpoints(od)?;
            od.assemble_msgs(self)
        })?;

        match odata.target {
            OperationalDataTarget::Source => S::submit(self.src_chain(), msgs),
            OperationalDataTarget::Destination => S::submit(self.dst_chain(), msgs),
        }
    }

    fn enqueue_pending_tx(&self, reply: AsyncReply, odata: OperationalData) {
        if !self.confirm_txes {
            return;
        }

        match odata.target {
            OperationalDataTarget::Source => {
                self.pending_txs_src.insert_new_pending_tx(reply, odata);
            }
            OperationalDataTarget::Destination => {
                self.pending_txs_dst.insert_new_pending_tx(reply, odata);
            }
        }
    }

    /// One read per chunk and operation type. Never share results across
    /// submissions, proof replacements, or queue refreshes.
    fn packet_checks<'a>(
        &self,
        events: impl Iterator<Item = &'a IbcEventWithHeight>,
        channel_height: Option<Height>,
    ) -> Result<PacketChecks, LinkError> {
        let mut checks = PacketChecks::default();
        if self.ordered_channel() {
            return Ok(checks);
        }
        let mut sends = BTreeSet::new();
        let mut acks = BTreeSet::new();
        for item in events {
            match &item.event {
                IbcEvent::SendPacket(send) => {
                    sends.insert(send.packet.sequence);
                }
                IbcEvent::WriteAcknowledgement(ack) => {
                    acks.insert(ack.packet.sequence);
                }
                _ => {}
            }
        }
        if sends.len() + acks.len() < 2 {
            return Ok(checks);
        }
        let Ok(config @ ChainConfig::Cardano(_)) = self.dst_chain().config() else {
            return Ok(checks);
        };
        let size = config.query_packets_chunk_size().max(1);
        for chunk in sends.into_iter().collect_vec().chunks(size) {
            checks
                .receives
                .get_or_insert_with(BTreeSet::new)
                .extend(self.query_unreceived(chunk.to_vec())?);
        }
        for chunk in acks.into_iter().collect_vec().chunks(size) {
            checks
                .acknowledgements
                .get_or_insert_with(BTreeSet::new)
                .extend(self.query_unreceived_acks(chunk.to_vec())?);
        }
        if let Some(height) = channel_height {
            checks.closed = Some(self.channel_closed(QueryHeight::Specific(height))?);
        }
        Ok(checks)
    }

    fn channel_closed(&self, height: QueryHeight) -> Result<bool, LinkError> {
        Ok(self
            .dst_channel(height)?
            .state_matches(&ChannelState::Closed))
    }

    fn query_unreceived(&self, sequences: Vec<Sequence>) -> Result<Vec<Sequence>, LinkError> {
        self.dst_chain()
            .query_unreceived_packets(QueryUnreceivedPacketsRequest {
                port_id: self.dst_port_id().clone(),
                channel_id: self.dst_channel_id().clone(),
                packet_commitment_sequences: sequences,
            })
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))
    }

    /// Checks if a packet commitment has been cleared on source.
    /// The packet commitment is cleared when either an acknowledgment or a timeout is received on source.
    fn send_packet_commitment_cleared_on_src(&self, packet: &Packet) -> Result<bool, LinkError> {
        let (bytes, _) = self
            .src_chain()
            .query_packet_commitment(
                QueryPacketCommitmentRequest {
                    port_id: self.src_port_id().clone(),
                    channel_id: self.src_channel_id().clone(),
                    sequence: packet.sequence,
                    height: QueryHeight::Latest,
                },
                IncludeProof::No,
            )
            .map_err(|e| LinkError::query(self.src_chain().id(), e))?;

        Ok(bytes.is_empty())
    }

    /// Checks if a send packet event has already been handled (e.g. by another relayer).
    fn send_packet_event_handled(
        &self,
        sp: &SendPacket,
        pending: Option<&BTreeSet<Sequence>>,
    ) -> Result<bool, LinkError> {
        let received = match pending {
            Some(sequences) => !sequences.contains(&sp.packet.sequence),
            None => self.query_unreceived(vec![sp.packet.sequence])?.is_empty(),
        };
        Ok(received || self.send_packet_commitment_cleared_on_src(&sp.packet)?)
    }

    fn query_unreceived_acks(&self, sequences: Vec<Sequence>) -> Result<Vec<Sequence>, LinkError> {
        self.dst_chain()
            .query_unreceived_acknowledgements(QueryUnreceivedAcksRequest {
                port_id: self.dst_port_id().clone(),
                channel_id: self.dst_channel_id().clone(),
                packet_ack_sequences: sequences,
            })
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))
    }

    fn write_ack_event_handled(
        &self,
        rp: &WriteAcknowledgement,
        checks: &PacketChecks,
    ) -> Result<bool, LinkError> {
        let sequence = rp.packet.sequence;
        match &checks.acknowledgements {
            Some(pending) => Ok(!pending.contains(&sequence)),
            None => Ok(self.query_unreceived_acks(vec![sequence])?.is_empty()),
        }
    }

    /// Returns the `processed_height` for the consensus state at specified height
    fn update_height(
        chain: &impl ChainHandle,
        client_id: ClientId,
        consensus_height: Height,
    ) -> Result<Height, LinkError> {
        let events_with_heights = chain
            .query_txs(QueryTxRequest::Client(QueryClientEventRequest {
                probabilistic_epoch: None,
                query_height: QueryHeight::Latest,
                event_id: WithBlockDataType::UpdateClient,
                client_id,
                consensus_height,
            }))
            .map_err(|e| LinkError::query(chain.id(), e))?;

        // The handler may treat redundant updates as no-ops and emit `UpdateClient` events for them
        // but the `processed_height` is the height at which the first `UpdateClient` event for this
        // consensus state/height was emitted. We expect that these events are received in the exact
        // same order in which they were emitted.
        match events_with_heights.first() {
            Some(event_with_height) => {
                if matches!(&event_with_height.event, IbcEvent::UpdateClient(_)) {
                    Ok(event_with_height.height)
                } else {
                    Err(LinkError::unexpected_event(event_with_height.event.clone()))
                }
            }
            None => Err(LinkError::update_client_event_not_found()),
        }
    }

    /// Loops over `tx_events` and returns a tuple of optional events where the first element is a
    /// `ChainError` variant, the second one is an `UpdateClient` variant and the third one is a
    /// `ClientMisbehaviour` variant. This function is essentially just an `Iterator::find()` for
    /// multiple variants with a single pass.
    #[inline]
    fn event_per_type(
        mut tx_events: Vec<IbcEventWithHeight>,
    ) -> (
        Option<IbcEvent>,
        Option<Height>,
        Option<ClientMisbehaviourEvent>,
    ) {
        let mut error = None;
        let mut update = None;
        let mut misbehaviour = None;

        while let Some(event_with_height) = tx_events.pop() {
            match event_with_height.event {
                IbcEvent::ChainError(_) => error = Some(event_with_height.event),
                IbcEvent::UpdateClient(_) => update = Some(event_with_height.height),
                IbcEvent::ClientMisbehaviour(event) => misbehaviour = Some(event),
                _ => {}
            }
        }

        (error, update, misbehaviour)
    }

    /// Returns an instant (in the past) that corresponds to the block timestamp of the chain at
    /// specified height (relative to the relayer's current time). If the timestamp is in the future
    /// wrt the relayer's current time, we simply return the current relayer time.
    fn chain_time_at_height(
        chain: &impl ChainHandle,
        height: Height,
    ) -> Result<Instant, LinkError> {
        let chain_time = chain
            .query_host_consensus_state(QueryHostConsensusStateRequest {
                height: QueryHeight::Specific(height),
            })
            .map_err(LinkError::relayer)?
            .timestamp();
        let duration = Timestamp::now()
            .duration_since(&chain_time)
            .unwrap_or_default();
        Ok(Instant::now().sub(duration))
    }

    /// Handles updating the client on the destination chain
    /// Cardano tracks processing metadata by consensus height, so it needs no event height.
    fn update_client_dst(
        &self,
        src_chain_height: Height,
        tracking_id: TrackingId,
    ) -> Result<Option<Height>, LinkError> {
        self.do_update_client_dst(src_chain_height, tracking_id, MAX_RETRIES)
    }

    /// Perform actual update_client_dst with retries.
    ///
    /// Note that the retry is only performed in the case when there
    /// is a ChainError event. It would return error immediately if
    /// there are other errors returned from calls such as
    /// build_update_client_on_dst.
    fn do_update_client_dst(
        &self,
        src_chain_height: Height,
        tracking_id: TrackingId,
        retries_left: usize,
    ) -> Result<Option<Height>, LinkError> {
        info!( "sending update_client to client hosted on source chain for height {} (retries left: {})", src_chain_height, retries_left );

        self.prepare_probabilistic_checkpoint_updates(
            OperationalDataTarget::Destination,
            src_chain_height,
            tracking_id,
        )?;
        let dst_update = self.build_update_client_on_dst(src_chain_height)?;
        let cardano = matches!(
            self.dst_chain().config().map_err(LinkError::relayer)?,
            ChainConfig::Cardano(_)
        );
        // A retained consensus state may be older than the event lookback window.
        if cardano && dst_update.is_empty() {
            return Ok(None);
        }
        let tm = TrackedMsgs::new(dst_update, tracking_id);
        let dst_tx_events = self
            .dst_chain()
            .send_messages_and_wait_commit(tm)
            .map_err(LinkError::relayer)?;

        info!("result: {}", PrettyEvents(dst_tx_events.as_slice()));

        let (error, update, misbehaviour) = Self::event_per_type(dst_tx_events);
        match (error, update, misbehaviour) {
            // A committed Cardano update may have no event. The Gateway must
            // still find its exact consensus record before the proof can be sent.
            (None, _, None) if cardano => Ok(None),
            (None, Some(update_event_height), None) => Ok(Some(update_event_height)),
            (Some(chain_error), _, _) => {
                // At least one chain-error so retry if possible.
                if retries_left == 0 {
                    Err(LinkError::client(ForeignClientError::chain_error_event(
                        self.dst_chain().id(),
                        chain_error,
                    )))
                } else {
                    self.do_update_client_dst(src_chain_height, tracking_id, retries_left - 1)
                }
            }
            (None, None, None) => {
                // `tm` was empty and update wasn't required
                match Self::update_height(
                    self.dst_chain(),
                    self.dst_client_id().clone(),
                    src_chain_height,
                ) {
                    Ok(update_height) => Ok(Some(update_height)),
                    Err(_) if retries_left > 0 => {
                        self.do_update_client_dst(src_chain_height, tracking_id, retries_left - 1)
                    }
                    _ => Err(LinkError::update_client_failed()),
                }
            }
            // At least one misbehaviour event, so don't retry.
            (_, _, Some(_misbehaviour)) => Err(LinkError::update_client_failed()),
        }
    }

    /// Handles updating the client on the source chain
    /// Cardano tracks processing metadata by consensus height, so it needs no event height.
    fn update_client_src(
        &self,
        dst_chain_height: Height,
        tracking_id: TrackingId,
    ) -> Result<Option<Height>, LinkError> {
        self.do_update_client_src(dst_chain_height, tracking_id, MAX_RETRIES)
    }

    /// Perform actual update_client_src with retries.
    ///
    /// Note that the retry is only performed in the case when there
    /// is a ChainError event. It would return error immediately if
    /// there are other errors returned from calls such as
    /// build_update_client_on_src.
    fn do_update_client_src(
        &self,
        dst_chain_height: Height,
        tracking_id: TrackingId,
        retries_left: usize,
    ) -> Result<Option<Height>, LinkError> {
        info!("sending update_client to client hosted on source chain for height {} (retries left: {})", dst_chain_height, retries_left);

        self.prepare_probabilistic_checkpoint_updates(
            OperationalDataTarget::Source,
            dst_chain_height,
            tracking_id,
        )?;
        let src_update = self.build_update_client_on_src(dst_chain_height)?;
        let cardano = matches!(
            self.src_chain().config().map_err(LinkError::relayer)?,
            ChainConfig::Cardano(_)
        );
        // A retained consensus state may be older than the event lookback window.
        if cardano && src_update.is_empty() {
            return Ok(None);
        }
        let tm = TrackedMsgs::new(src_update, tracking_id);
        let src_tx_events = self
            .src_chain()
            .send_messages_and_wait_commit(tm)
            .map_err(LinkError::relayer)?;

        info!("result: {}", PrettyEvents(src_tx_events.as_slice()));

        let (error, update, misbehaviour) = Self::event_per_type(src_tx_events);
        match (error, update, misbehaviour) {
            // A committed Cardano update may have no event. The Gateway must
            // still find its exact consensus record before the proof can be sent.
            (None, _, None) if cardano => Ok(None),
            (None, Some(update_event_height), None) => Ok(Some(update_event_height)),
            (Some(chain_error), _, _) => {
                // At least one chain-error so retry if possible.
                if retries_left == 0 {
                    Err(LinkError::client(ForeignClientError::chain_error_event(
                        self.src_chain().id(),
                        chain_error,
                    )))
                } else {
                    self.do_update_client_src(dst_chain_height, tracking_id, retries_left - 1)
                }
            }
            (None, None, None) => {
                // `tm` was empty and update wasn't required
                match Self::update_height(
                    self.src_chain(),
                    self.src_client_id().clone(),
                    dst_chain_height,
                ) {
                    Ok(update_height) => Ok(Some(update_height)),
                    Err(_) if retries_left > 0 => {
                        self.do_update_client_src(dst_chain_height, tracking_id, retries_left - 1)
                    }
                    _ => Err(LinkError::update_client_failed()),
                }
            }
            // At least one misbehaviour event, so don't retry.
            (_, _, Some(_misbehaviour)) => Err(LinkError::update_client_failed()),
        }
    }

    fn preserve_packet_origin(&self) -> bool {
        self.unordered_channel()
            && matches!(self.src_chain().config(), Ok(ChainConfig::CosmosSdk(_)))
            && matches!(self.dst_chain().config(), Ok(ChainConfig::Cardano(_)))
    }

    /// Schedules the relaying of [`MsgRecvPacket`] and [`MsgTimeout`] messages.
    ///
    /// The optional [`Height`] parameter allows specify a height on the source
    /// chain where to query for packet data. If `None`, the latest available
    /// height on the source chain is used.
    ///
    /// Blocks until _all_ outstanding messages have been scheduled.
    pub fn schedule_recv_packet_and_timeout_msgs(
        &self,
        opt_query_height: Option<Height>,
        chunk_size: usize,
        clear_limit: usize,
        tracking_id: TrackingId,
    ) -> Result<(), LinkError> {
        let _span = span!(
            Level::ERROR,
            "schedule_recv_packet_and_timeout_msgs",
            query_height = %opt_query_height.map(|h| h.to_string()).unwrap_or_default()
        )
        .entered();

        // Pull the s.n. of all packets that the destination chain has not yet received.
        let (sequences, src_response_height) = unreceived_packets(
            self.dst_chain(),
            self.src_chain(),
            &self.path_id,
            Paginate::All,
        )
        .map_err(LinkError::supervisor)?;

        let query_height = opt_query_height.unwrap_or(src_response_height);

        // Skip: no relevant events found.
        if sequences.is_empty() {
            return Ok(());
        }

        // Retain only sequences which should not be filtered out
        let mut raw_sequences: Vec<Sequence> = sequences
            .into_iter()
            .filter(|sequence| !self.exclude_src_sequences.contains(sequence))
            .collect();
        raw_sequences.sort();

        let source_is_cardano = self.ordered_channel()
            && raw_sequences.len() > 1
            && matches!(
                self.src_chain().config().map_err(LinkError::relayer)?,
                ChainConfig::Cardano(_)
            );

        let raw_sequences = if should_clear_earliest_sequence_only(
            self.ordered_channel(),
            source_is_cardano,
            raw_sequences.len(),
        ) {
            let earliest = raw_sequences[0];
            let blocked = &raw_sequences[1..];
            warn!(
                src_chain = %self.src_chain().id(),
                dst_chain = %self.dst_chain().id(),
                src_channel = %self.src_channel_id(),
                dst_channel = %self.dst_channel_id(),
                earliest_sequence = %earliest,
                blocked_sequences = %blocked.iter().copied().collated().format(", "),
                "ordered channel has later unreceived packets blocked behind an earlier packet; attempting to clear the earliest sequence first",
            );
            vec![earliest]
        } else {
            raw_sequences
        };

        let sequences = &raw_sequences[..raw_sequences.len().min(clear_limit)];

        debug!(
            dst_chain = %self.dst_chain().id(),
            src_chain = %self.src_chain().id(),
            total = sequences.len(),
            sequences = %sequences.iter().copied().collated().format(", "),
            "sequence numbers of unreceived packets to send to the destination chain out of the ones with commitments on the source chain",
        );

        // Chunk-up the list of sequence nrs. into smaller parts,
        // and schedule operational data incrementally across each chunk.
        for events_chunk in query_packet_events_at_source_heights(
            sequences,
            Qualified::SmallerEqual(query_height),
            self.src_chain(),
            &self.path_id,
            chunk_size,
            query_send_packet_events,
        ) {
            // Update telemetry info
            telemetry!({
                for event_with_height in events_chunk.iter() {
                    self.record_cleared_send_packet(event_with_height);
                }
            });

            self.events_to_operational_data(TrackedEvents::cleared(
                events_chunk,
                tracking_id,
                query_height,
                self.preserve_packet_origin(),
            ))?;
        }

        Ok(())
    }

    /// Schedules the relaying of [`MsgAcknowledgement`] messages.
    ///
    /// The `opt_query_height` parameter allows to optionally use a specific height on the source
    /// chain where to query for packet data. If `None`, the latest available height on the source
    /// chain is used.
    pub fn schedule_packet_ack_msgs(
        &self,
        opt_query_height: Option<Height>,
        chunk_size: usize,
        clear_limit: usize,
        tracking_id: TrackingId,
    ) -> Result<(), LinkError> {
        let _span = span!(
            Level::ERROR,
            "build_packet_ack_msgs",
            query_height = %opt_query_height.map(|h| h.to_string()).unwrap_or_default()
        )
        .entered();

        let sequences_and_height = unreceived_acknowledgements(
            self.dst_chain(),
            self.src_chain(),
            &self.path_id,
            Paginate::All,
        )
        .map_err(LinkError::supervisor)?;

        let Some((sequences, src_response_height)) = sequences_and_height else {
            return Ok(());
        };

        let query_height = opt_query_height.unwrap_or(src_response_height);

        // Skip: no relevant events found.
        if sequences.is_empty() {
            return Ok(());
        }

        // Retain only sequences which should not be filtered out
        let raw_sequences: Vec<Sequence> = sequences
            .into_iter()
            .filter(|sequence| !self.exclude_src_sequences.contains(sequence))
            .collect();

        let sequences = &raw_sequences[..raw_sequences.len().min(clear_limit)];

        debug!(
            dst_chain = %self.dst_chain().id(),
            src_chain = %self.src_chain().id(),
            total = sequences.len(),
            sequences = %sequences.iter().copied().collated().format(", "),
            "sequence numbers of ack packets to send to the destination chain out of the ones with acknowledgments on the source chain",
        );

        // Incrementally process all the available sequence numbers in chunks
        for events_chunk in query_packet_events_at_source_heights(
            sequences,
            Qualified::SmallerEqual(query_height),
            self.src_chain(),
            &self.path_id,
            chunk_size,
            query_write_ack_events,
        ) {
            telemetry!(self.record_cleared_acknowledgments(events_chunk.iter()));
            self.events_to_operational_data(TrackedEvents::cleared(
                events_chunk,
                tracking_id,
                query_height,
                self.preserve_packet_origin(),
            ))?;
        }

        Ok(())
    }

    fn build_recv_packet(&self, packet: &Packet, height: Height) -> Result<Option<Any>, LinkError> {
        let proofs = self
            .src_chain()
            .build_packet_proofs(
                PacketMsgType::Recv,
                &packet.source_port,
                &packet.source_channel,
                packet.sequence,
                height,
            )
            .map_err(|e| LinkError::packet_proofs_constructor(self.src_chain().id(), e))?;

        let msg = MsgRecvPacket::new(packet.clone(), proofs.clone(), self.dst_signer()?);

        trace!(packet = %packet, height = %proofs.height(), "built recv_packet msg");

        Ok(Some(msg.to_any()))
    }

    fn build_ack_from_recv_event(
        &self,
        event: &WriteAcknowledgement,
        height: Height,
    ) -> Result<Option<Any>, LinkError> {
        let packet = event.packet.clone();

        let proofs = self
            .src_chain()
            .build_packet_proofs(
                PacketMsgType::Ack,
                &packet.destination_port,
                &packet.destination_channel,
                packet.sequence,
                height,
            )
            .map_err(|e| LinkError::packet_proofs_constructor(self.src_chain().id(), e))?;

        let msg = MsgAcknowledgement::new(
            packet,
            event.ack.clone().into(),
            proofs.clone(),
            self.dst_signer()?,
        );

        trace!(packet = %msg.packet, height = %proofs.height(), "built acknowledgment msg");

        Ok(Some(msg.to_any()))
    }

    fn build_timeout_packet(
        &self,
        packet: &Packet,
        height: Height,
    ) -> Result<Option<Any>, LinkError> {
        let dst_channel_id = self.dst_channel_id();

        trace!(%packet, %height, "build timeout for channel");

        let (packet_type, next_sequence_received) = if self.ordered_channel() {
            let (next_seq, _) = self
                .dst_chain()
                .query_next_sequence_receive(
                    QueryNextSequenceReceiveRequest {
                        port_id: self.dst_port_id().clone(),
                        channel_id: dst_channel_id.clone(),
                        height: QueryHeight::Specific(height),
                    },
                    IncludeProof::No,
                )
                .map_err(|e| LinkError::query(self.dst_chain().id(), e))?;

            (PacketMsgType::TimeoutOrdered, next_seq)
        } else {
            (PacketMsgType::TimeoutUnordered, packet.sequence)
        };
        info!(
            src_chain = %self.src_chain().id(),
            dst_chain = %self.dst_chain().id(),
            packet_sequence = %packet.sequence,
            next_sequence_received = %next_sequence_received,
            packet_type = ?packet_type,
            "building packet timeout for pending packet",
        );

        let proofs = self
            .dst_chain()
            .build_packet_proofs(
                packet_type,
                &packet.destination_port,
                &packet.destination_channel,
                next_sequence_received,
                height,
            )
            .map_err(|e| LinkError::packet_proofs_constructor(self.dst_chain().id(), e))?;

        let msg = MsgTimeout::new(
            packet.clone(),
            next_sequence_received,
            proofs.clone(),
            self.src_signer()?,
        );

        trace!(packet = %msg.packet, height = %proofs.height(), "built timeout msg");

        Ok(Some(msg.to_any()))
    }

    fn build_timeout_on_close_packet(
        &self,
        packet: &Packet,
        height: Height,
    ) -> Result<Option<Any>, LinkError> {
        let dst_channel_id = self.dst_channel_id();

        trace!(%packet, %height, "build timeout on close for channel");
        let (packet_type, next_sequence_received) = if self.ordered_channel() {
            let (next_seq, _) = self
                .dst_chain()
                .query_next_sequence_receive(
                    QueryNextSequenceReceiveRequest {
                        port_id: self.dst_port_id().clone(),
                        channel_id: dst_channel_id.clone(),
                        height: QueryHeight::Specific(height),
                    },
                    IncludeProof::No,
                )
                .map_err(|e| LinkError::query(self.dst_chain().id(), e))?;

            (PacketMsgType::TimeoutOnCloseOrdered, next_seq)
        } else {
            (PacketMsgType::TimeoutOnCloseUnordered, packet.sequence)
        };

        let proofs = self
            .dst_chain()
            .build_packet_proofs(
                packet_type,
                &packet.destination_port,
                &packet.destination_channel,
                next_sequence_received,
                height,
            )
            .map_err(|e| LinkError::packet_proofs_constructor(self.dst_chain().id(), e))?;

        // The proof shows the destination's closed channel, at its own upgrade
        // sequence. It differs from the source's after a one-sided upgrade cancel.
        let counterparty_upgrade_sequence = self
            .dst_channel(QueryHeight::Specific(height))?
            .upgrade_sequence;

        let msg = MsgTimeoutOnClose::new(
            packet.clone(),
            next_sequence_received,
            proofs.clone(),
            self.src_signer()?,
            counterparty_upgrade_sequence,
        );

        trace!(packet = %msg.packet, height = %proofs.height(), "built timeout on close msg");

        Ok(Some(msg.to_any()))
    }

    fn build_timeout_from_send_packet_event(
        &self,
        event: &SendPacket,
        dst_info: &ChainStatus,
        closed: Option<bool>,
    ) -> Result<Option<Any>, LinkError> {
        let packet = event.packet.clone();

        if closed.map_or_else(
            || self.channel_closed(QueryHeight::Specific(dst_info.height)),
            Ok,
        )? {
            Ok(self.build_timeout_on_close_packet(&event.packet, dst_info.height)?)
        } else if packet.timed_out(&dst_info.timestamp, dst_info.height) {
            Ok(self.build_timeout_packet(&event.packet, dst_info.height)?)
        } else {
            Ok(None)
        }
    }

    fn build_recv_or_timeout_from_send_packet_event(
        &self,
        event: &SendPacket,
        dst_info: &ChainStatus,
        closed: Option<bool>,
        height: Height,
    ) -> Result<(Option<Any>, Option<Any>), LinkError> {
        crate::time!(
            "build_recv_or_timeout_from_send_packet_event",
            {
                "src_channel": event.packet.source_channel,
                "dst_channel": event.packet.destination_channel,
            }
        );

        let timeout = self.build_timeout_from_send_packet_event(event, dst_info, closed)?;

        if timeout.is_some() {
            Ok((None, timeout))
        } else {
            Ok((self.build_recv_packet(&event.packet, height)?, None))
        }
    }

    /// Drives the relaying of elapsed operational data items meant for
    /// a specified target chain forward.
    ///
    /// Given an iterator of `OperationalData` elements, this function
    /// first determines whether the current piece of operational data
    /// has elapsed.
    ///
    /// A piece of operational data is considered 'elapsed' if it has been waiting
    /// for an amount of time that surpasses both of the following:
    /// 1. The time duration specified in the connection delay
    /// 2. The number of blocks specified in the connection delay
    ///
    /// If the current piece of operational data has elapsed, then relaying
    /// is performed using the asynchronous sender. Operational data is
    /// retained as pending and is associated with one or more transaction
    /// hash(es).
    ///
    /// Should an error occur when attempting to relay a piece of operational
    /// data, this function returns all subsequent unprocessed pieces of
    /// operational data back to the caller so that they can be re-queued
    /// for processing; the operational data that failed to send is dropped.
    ///
    /// Note that pieces of operational data that have not elapsed yet are
    /// also placed in the 'unprocessed' bucket.
    fn execute_schedule_for_target_chain<I: Iterator<Item = OperationalData>>(
        &self,
        operations: I,
        target_chain: OperationalDataTarget,
    ) -> Result<VecDeque<OperationalData>, (VecDeque<OperationalData>, LinkError)> {
        let mut unprocessed = VecDeque::new();
        let mut ready = VecDeque::new();
        let mut operations = operations;
        let collect_ready = target_chain == OperationalDataTarget::Destination
            && matches!(self.dst_chain().config(), Ok(ChainConfig::Cardano(_)));

        while let Some(od) = operations.next() {
            match self.delay_elapsed(&od) {
                Ok(elapsed) => {
                    if elapsed {
                        if collect_ready {
                            ready.push_back(od);
                        } else {
                            match self.relay_from_operational_data::<relay_sender::AsyncSender>(
                                od.clone(),
                            ) {
                                Ok(reply) => self.enqueue_pending_tx(reply, od),
                                Err(error)
                                    if self.unordered_channel()
                                        && cardano_proofs::eligible(&od)
                                        && error.unavailable_cardano_proof_height().is_some() =>
                                {
                                    // A later packet can advance the shared client to a
                                    // root that covers this batch on the next worker tick.
                                    debug!(%error, "waiting for a retained Cardano packet proof");
                                    unprocessed.push_back(od);
                                }
                                Err(error) => {
                                    if error.is_retryable_preparation() {
                                        unprocessed.push_back(od);
                                    }
                                    unprocessed.extend(operations);
                                    return Err((unprocessed, error));
                                }
                            }
                        }
                    } else {
                        // The current piece of operational data has not elapsed; add it to the bucket
                        // of unprocessed operational data and continue processing subsequent pieces
                        // of operational data.
                        unprocessed.push_back(od);
                    }
                }
                Err(e) => {
                    // An error occurred when attempting to determine whether the current piece of
                    // operational data has elapsed or not. Add the current piece of data, along with
                    // all of the subsequent pieces of data, to the unprocessed bucket and return it
                    // along with the error that resulted.
                    unprocessed.extend(ready);
                    unprocessed.push_back(od);
                    unprocessed.extend(operations);

                    return Err((unprocessed, e));
                }
            }
        }

        if collect_ready {
            self.reuse_cardano_proof_heights(&mut ready);
            ready = self.pack_cardano_acknowledgements(ready);
        }
        while let Some(od) = ready.pop_front() {
            if self.newer_update_pending(&od) {
                debug!(height = %od.proofs_height, "deferring packet batch for a newer pending client update");
                unprocessed.push_back(od);
                continue;
            }
            match self.relay_from_operational_data::<relay_sender::AsyncSender>(od.clone()) {
                Ok(reply) => self.enqueue_pending_tx(reply, od),
                Err(error)
                    if self.unordered_channel() && error.superseded_cardano_update().is_some() =>
                {
                    // Keep the unsent batch for refresh without stalling later packets.
                    debug!(%error, "waiting for a usable shared client root");
                    unprocessed.push_back(od);
                }
                Err(error) => {
                    if error.is_retryable_preparation() {
                        unprocessed.push_back(od);
                    }
                    unprocessed.extend(ready);
                    return Err((unprocessed, error));
                }
            }
        }

        Ok(unprocessed)
    }

    // The independent packet worker can prepare new proofs during inclusion.
    // Resolve the previous submission before refreshing the queue or signing again.
    pub(crate) fn cardano_submission_busy(&mut self) -> Result<bool, LinkError> {
        let Some(pending) = self.destination_submission.take() else {
            return Ok(false);
        };
        match pending.reply.try_recv() {
            Ok(Ok(reply)) => self.enqueue_pending_tx(reply, pending.operation),
            Ok(Err(error)) => {
                self.prepared_packets = false;
                if error.is_retryable_preparation() || error.superseded_cardano_update().is_some() {
                    self.dst_operational_data.push_front(pending.operation);
                }
                return Err(error);
            }
            Err(crossbeam_channel::TryRecvError::Empty) => {
                self.destination_submission = Some(pending);
                self.prepare_queued_packets();
                return Ok(true);
            }
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                return Err(LinkError::relayer(crate::error::Error::send_tx(
                    "Cardano packet worker stopped before returning a result".into(),
                )));
            }
        }
        Ok(false)
    }

    // Proof construction can overlap inclusion. The normal refresh, client
    // update check and transaction builder still run before each submission.
    fn prepare_queued_packets(&mut self) {
        if self.prepared_packets || self.dst_operational_data.is_empty() {
            return;
        }
        let mut ready = self.dst_operational_data.take();
        self.reuse_cardano_proof_heights(&mut ready);
        self.dst_operational_data
            .replace(self.pack_cardano_acknowledgements(ready));
        self.prepared_packets = true;
    }

    // Only the independent worker on unordered, zero-delay channels dispatches here.
    pub(crate) fn dispatch_cardano_packet(&mut self) -> Result<(), LinkError> {
        if self.destination_submission.is_some() {
            return Ok(());
        }
        if !self.channel.connection_delay.is_zero() || !self.preserve_packet_origin() {
            return self.execute_schedule();
        }
        self.execute_queue(&self.src_operational_data, OperationalDataTarget::Source)?;
        if self.dst_operational_data.is_empty() {
            return Ok(());
        }
        let worker = self.new_worker_path()?;
        self.prepare_queued_packets();
        let mut ready = self.dst_operational_data.take();
        let next = self.select_cardano_packet(&mut ready);
        if next.is_none() || ready.is_empty() {
            self.prepared_packets = false;
        }
        self.dst_operational_data.replace(ready);
        let Some(operation) = next else {
            return Ok(());
        };
        let (sender, reply) = crossbeam_channel::bounded(1);
        let submitted = operation.clone();
        let span = tracing::Span::current();
        let result = std::thread::Builder::new()
            .name("cardano-packet".into())
            .spawn(move || {
                let _guard = span.enter();
                let _ = sender.send(
                    worker.relay_from_operational_data::<relay_sender::AsyncSender>(submitted),
                );
            });
        if let Err(error) = result {
            self.dst_operational_data.push_front(operation);
            return Err(LinkError::channel_route(error.to_string()));
        }
        self.destination_submission = Some(PacketSubmission { operation, reply });
        Ok(())
    }

    pub(crate) fn has_pending_work(&self) -> bool {
        !self.src_operational_data.is_empty()
            || !self.dst_operational_data.is_empty()
            || self.source_submission.is_some()
            || (self.confirm_txes
                && (!self.pending_txs_src.pending_queue.is_empty()
                    || !self.pending_txs_dst.pending_queue.is_empty()))
    }

    pub(crate) fn waiting_only_for_source_submission(&self) -> bool {
        self.source_submission.is_some()
            && self.dst_operational_data.is_empty()
            && self.pending_txs_src.pending_queue.is_empty()
            && self.pending_txs_dst.pending_queue.is_empty()
    }

    /// While there are pending operational data items, this function
    /// performs the relaying of packets corresponding to those
    /// operational data items to both the source and destination chains.
    ///
    /// Read-only preparation failures retain the current item for another attempt.
    /// Submission failures keep their existing reconciliation behavior. Later
    /// unprocessed items are always queued again.
    pub fn execute_schedule(&mut self) -> Result<(), LinkError> {
        if self.independent_source_submission {
            // A failed refund must not prevent already scheduled receives from running.
            if let Err(error) = self.poll_source_submission() {
                warn!(%error, "Cardano refund submission failed independently of destination work");
            }
        } else {
            self.execute_queue(&self.src_operational_data, OperationalDataTarget::Source)?;
        }
        self.execute_queue(
            &self.dst_operational_data,
            OperationalDataTarget::Destination,
        )
    }

    fn execute_queue(
        &self,
        queue: &Queue<OperationalData>,
        target: OperationalDataTarget,
    ) -> Result<(), LinkError> {
        let (mut pending, result) =
            match self.execute_schedule_for_target_chain(queue.take().into_iter(), target) {
                Ok(pending) => (pending, Ok(())),
                Err((pending, error)) => (pending, Err(error)),
            };
        // A retry may have queued a new proof while this batch was being sent.
        pending.extend(queue.take());
        queue.replace(pending);
        result
    }

    fn poll_source_submission(&mut self) -> Result<(), LinkError> {
        if let Some(pending) = self.source_submission.take() {
            match pending.reply.try_recv() {
                Ok(result) => self.enqueue_pending_tx(result?, pending.operation),
                Err(crossbeam_channel::TryRecvError::Empty) => {
                    self.source_submission = Some(pending);
                    return Ok(());
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    return Err(LinkError::relayer(crate::error::Error::send_tx(
                        "Cardano refund worker stopped before returning its submission result"
                            .into(),
                    )));
                }
            }
        }
        // A replacement connection can introduce a delay. Keep rebuilt proofs
        // on the main queue so their new delay is checked on subsequent ticks.
        if !self.channel.connection_delay.is_zero() {
            return self.execute_queue(&self.src_operational_data, OperationalDataTarget::Source);
        }
        let Some(mut operation) = self.src_operational_data.pop_front() else {
            return Ok(());
        };
        // Preserve the receipt for each submitted refund even if a later
        // refund in the clearing batch fails validation or signing.
        if operation.batch.len() > 1 {
            let remaining = operation.batch.split_off(1);
            let mut remainder = operation.clone();
            remainder.batch = remaining;
            self.src_operational_data.push_front(remainder);
        }
        let mut worker = self.new_worker_path()?;
        let (sender, reply) = crossbeam_channel::bounded(1);
        let submitted = operation.clone();
        let span = tracing::Span::current();
        std::thread::spawn(move || {
            let _guard = span.enter();
            let result = worker
                .src_chain()
                .config()
                .map_err(LinkError::relayer)
                .and_then(|config| {
                    let ChainConfig::Cardano(config) = config else {
                        return Err(LinkError::relayer(crate::error::Error::send_tx(
                            "Independent refund worker requires a Cardano source".into(),
                        )));
                    };
                    retry_cardano_refund_preparation(
                        config.accepted_height_timeout,
                        || {
                            worker.refresh_channel_route()?;
                            worker.relay_from_operational_data::<relay_sender::AsyncSender>(
                                submitted.clone(),
                            )
                        },
                        Instant::now,
                        std::thread::sleep,
                    )
                });
            let _ = sender.send(result);
        });
        self.source_submission = Some(PacketSubmission { operation, reply });
        Ok(())
    }

    /// Kicks off the process of relaying pending txs to the source and destination chains.
    ///
    /// See [`Resubmit::from_clear_interval`] for more info about the `resubmit` parameter.
    pub fn process_pending_txs(&self, resubmit: Resubmit) -> RelaySummary {
        if !self.confirm_txes {
            return RelaySummary::empty();
        }

        let mut summary_src = self.process_pending_txs_src(resubmit).unwrap_or_else(|e| {
            error!("error processing pending events in source chain: {}", e);
            RelaySummary::empty()
        });

        let summary_dst = self.process_pending_txs_dst(resubmit).unwrap_or_else(|e| {
            error!(
                "error processing pending events in destination chain: {}",
                e
            );

            RelaySummary::empty()
        });

        summary_src.extend(summary_dst);
        summary_src
    }

    fn process_pending_txs_src(&self, resubmit: Resubmit) -> Result<RelaySummary, LinkError> {
        let do_resubmit = match resubmit {
            Resubmit::Yes => {
                Some(|odata| self.relay_from_operational_data::<relay_sender::AsyncSender>(odata))
            }
            Resubmit::No => None,
        };

        let res = self
            .pending_txs_src
            .process_pending(pending::TIMEOUT, self, do_resubmit)?
            .unwrap_or_else(RelaySummary::empty);

        Ok(res)
    }

    fn process_pending_txs_dst(&self, resubmit: Resubmit) -> Result<RelaySummary, LinkError> {
        let do_resubmit = match resubmit {
            Resubmit::Yes => {
                Some(|odata| self.relay_from_operational_data::<relay_sender::AsyncSender>(odata))
            }
            Resubmit::No => None,
        };

        let res = self
            .pending_txs_dst
            .process_pending(pending::TIMEOUT, self, do_resubmit)?
            .unwrap_or_else(RelaySummary::empty);

        Ok(res)
    }

    /// Refreshes the scheduled batches.
    /// Verifies if any sendPacket messages timed-out. If so, moves them from destination op. data
    /// to source operational data, and adjusts the events and messages accordingly.
    pub fn refresh_schedule(&self) -> Result<(), LinkError> {
        let _span = span!(Level::ERROR, "refresh_schedule").entered();

        // Bail fast if no op. data to refresh
        if self.dst_operational_data.is_empty() {
            return Ok(());
        }

        let dst_status = self
            .dst_chain()
            .query_application_status()
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))?;

        let dst_current_height = dst_status.height;

        // Intermediary data struct to help better manage the transfer from dst. operational data
        // to source operational data.
        let mut all_dst_odata = self.dst_operational_data.clone_vec();

        let checks = self.packet_checks(
            all_dst_odata
                .iter()
                .flat_map(|od| od.batch.iter().map(|msg| &msg.event_with_height)),
            Some(dst_status.height),
        )?;
        let mut timed_out: HashMap<usize, OperationalData> = HashMap::default();

        // For each operational data targeting the destination chain...
        for (odata_pos, odata) in all_dst_odata.iter_mut().enumerate() {
            // ... check each `SendPacket` event, whether it should generate a timeout message
            let mut retain_batch = vec![];

            for gm in odata.batch.iter() {
                let TransitMessage {
                    event_with_height, ..
                } = gm;

                match &event_with_height.event {
                    IbcEvent::SendPacket(event) => {
                        // Catch any SendPacket event that timed-out
                        if self.send_packet_event_handled(event, checks.receives.as_ref())? {
                            debug!(?event, "SendPacket event has already been handled");
                        } else if let Some(new_msg) = self.build_timeout_from_send_packet_event(
                            event,
                            &dst_status,
                            checks.closed,
                        )? {
                            debug!(
                                "found a timed-out message in the operational data: {}",
                                odata.info(),
                            );

                            timed_out
                                .entry(odata_pos)
                                .or_insert_with(|| {
                                    OperationalData::new(
                                        dst_current_height,
                                        OperationalDataTarget::Source,
                                        odata.tracking_id,
                                        self.channel.connection_delay,
                                    )
                                })
                                .push(TransitMessage {
                                    event_with_height: event_with_height.clone(),
                                    msg: new_msg,
                                });
                        } else {
                            // A SendPacket event, but did not time-out yet, retain
                            retain_batch.push(gm.clone());
                        }
                    }
                    IbcEvent::WriteAcknowledgement(event) => {
                        if self.write_ack_event_handled(event, &checks)? {
                            debug!(?event, "WriteAcknowledgement has already been handled");
                        } else {
                            retain_batch.push(gm.clone());
                        }
                    }
                    _ => retain_batch.push(gm.clone()),
                }
            }

            // Update the whole batch, keeping only the relevant ones
            odata.batch = retain_batch;
        }

        // Possibly some op. data became empty (if no events were kept).
        // Retain only the non-empty ones.
        all_dst_odata.retain(|o| !o.batch.is_empty());

        // Replace the original operational data with the updated one
        self.dst_operational_data.replace(all_dst_odata);

        // Handle timed-out events
        if timed_out.is_empty() {
            // Nothing timed out in the meantime
            return Ok(());
        }

        // Schedule new operational data targeting the source chain
        for (_, new_od) in timed_out.into_iter() {
            info!(
                "re-scheduling from new timed-out batch of size {}",
                new_od.batch.len()
            );

            self.schedule_operational_data(new_od)?;
        }

        Ok(())
    }

    /// Adds a new operational data item for this relaying path to process later.
    /// If the relaying path has non-zero packet delays, this method also updates the client on the
    /// target chain with the appropriate headers.
    fn schedule_operational_data(&self, od: OperationalData) -> Result<(), LinkError> {
        let _span = span!(Level::INFO, "schedule", odata = %od.info()).entered();

        if od.batch.is_empty() {
            info!(
                "ignoring operational data for {} because it has no messages",
                od.target
            );
            return Ok(());
        }

        let mut od = od;
        if od.target == OperationalDataTarget::Source {
            if let Some(pending) = &self.source_submission {
                od.batch.retain(|message| {
                    !pending.operation.batch.iter().any(|in_flight| {
                        message.event_with_height.event.packet().is_some()
                            && message.event_with_height.event.packet()
                                == in_flight.event_with_height.event.packet()
                    })
                });
                if od.batch.is_empty() {
                    return Ok(());
                }
            }
        }
        let od = self.prepare_operational_data(od)?;

        match od.target {
            OperationalDataTarget::Source => self.src_operational_data.push_back(od),
            OperationalDataTarget::Destination => self.dst_operational_data.push_back(od),
        };

        Ok(())
    }

    fn prepare_operational_data(
        &self,
        mut od: OperationalData,
    ) -> Result<OperationalData, LinkError> {
        if !od.conn_delay_needed() {
            return Ok(od);
        }
        // Cardano returns no host block height. Its Gateway evaluates the delay
        // against the exact consensus record when the queue is polled.
        match od.target {
            OperationalDataTarget::Source => {
                if let Some(height) =
                    self.update_client_src(od.client_update_height(self)?, od.tracking_id)?
                {
                    od.set_update_height(height);
                    od.set_scheduled_time(self.src_time_at_height(height)?);
                }
            }
            OperationalDataTarget::Destination => {
                if let Some(height) = self.prepare_with_cardano_proof_retry(&mut od, |od| {
                    self.update_client_dst(od.client_update_height(self)?, od.tracking_id)
                })? {
                    od.set_update_height(height);
                    od.set_scheduled_time(self.dst_time_at_height(height)?);
                }
            }
        }
        Ok(od)
    }

    /// Only Cardano-bound proofs use validity bounds for both delay checks.
    /// Re-query after retries or a proof/connection change. Local wall time
    /// cannot establish that the ledger tip has reached the required slot.
    pub(super) fn cardano_delay_remaining(
        &self,
        od: &OperationalData,
    ) -> Result<Option<Duration>, LinkError> {
        if !od.conn_delay_needed() {
            return Ok(None);
        }
        let target = match od.target {
            OperationalDataTarget::Source => self.src_chain().config(),
            OperationalDataTarget::Destination => self.dst_chain().config(),
        }
        .map_err(LinkError::relayer)?;
        if !matches!(target, ChainConfig::Cardano(_)) {
            return Ok(None);
        }
        let proof_height = od.client_update_height(self)?;
        match od.target {
            OperationalDataTarget::Source => {
                self.src_chain()
                    .query_packet_delay(QueryPacketDelayRequest {
                        client_id: self.src_client_id().clone(),
                        connection_id: self.src_connection_id().clone(),
                        proof_height,
                    })
            }
            OperationalDataTarget::Destination => {
                self.dst_chain()
                    .query_packet_delay(QueryPacketDelayRequest {
                        client_id: self.dst_client_id().clone(),
                        connection_id: self.dst_connection_id().clone(),
                        proof_height,
                    })
            }
        }
        .map(Some)
        .map_err(LinkError::relayer)
    }

    fn delay_elapsed(&self, od: &OperationalData) -> Result<bool, LinkError> {
        if let Some(remaining) = self.cardano_delay_remaining(od)? {
            return Ok(remaining.is_zero());
        }
        match od.target {
            OperationalDataTarget::Source => od.has_conn_delay_elapsed(
                &|| self.src_time_latest(),
                &|| self.src_max_block_time(),
                &|| self.src_latest_height(),
            ),
            OperationalDataTarget::Destination => od.has_conn_delay_elapsed(
                &|| self.dst_time_latest(),
                &|| self.dst_max_block_time(),
                &|| self.dst_latest_height(),
            ),
        }
    }

    /// Pulls out the operational elements with elapsed delay period and that can
    /// now be processed.
    pub(crate) fn try_fetch_scheduled_operational_data(
        &self,
    ) -> Result<(VecDeque<OperationalData>, VecDeque<OperationalData>), LinkError> {
        // Extracts elements from a Vec when the predicate returns true.
        // The mutable vector is then updated to the remaining unextracted elements.
        fn partition<T>(
            queue: VecDeque<T>,
            pred: impl Fn(&T) -> Result<bool, LinkError>,
        ) -> Result<(VecDeque<T>, VecDeque<T>), LinkError> {
            let mut true_res = VecDeque::new();
            let mut false_res = VecDeque::new();

            for e in queue.into_iter() {
                if pred(&e)? {
                    true_res.push_back(e);
                } else {
                    false_res.push_back(e);
                }
            }

            Ok((true_res, false_res))
        }

        // Keep both original queues intact if either delay query fails.
        let (elapsed_src_ods, unelapsed_src_ods) =
            partition(self.src_operational_data.clone_vec(), |op| {
                self.delay_elapsed(op)
            })?;
        let (elapsed_dst_ods, unelapsed_dst_ods) =
            partition(self.dst_operational_data.clone_vec(), |op| {
                self.delay_elapsed(op)
            })?;

        self.src_operational_data.replace(unelapsed_src_ods);
        self.dst_operational_data.replace(unelapsed_dst_ods);
        Ok((elapsed_src_ods, elapsed_dst_ods))
    }

    fn restore_src_client(&self) -> ForeignClient<ChainA, ChainB> {
        ForeignClient::restore(
            self.src_client_id().clone(),
            self.src_chain().clone(),
            self.dst_chain().clone(),
        )
    }

    fn restore_dst_client(&self) -> ForeignClient<ChainB, ChainA> {
        ForeignClient::restore(
            self.dst_client_id().clone(),
            self.dst_chain().clone(),
            self.src_chain().clone(),
        )
    }

    // we need fully qualified ChainId to avoid unneeded imports warnings
    fn target_info(
        &self,
        target: OperationalDataTarget,
    ) -> (
        ibc_relayer_types::core::ics24_host::identifier::ChainId, // source chain
        ibc_relayer_types::core::ics24_host::identifier::ChainId, // destination chain
        &ChannelId,
        &PortId,
    ) {
        match target {
            OperationalDataTarget::Source => (
                self.src_chain().id(),
                self.dst_chain().id(),
                self.src_channel_id(),
                self.src_port_id(),
            ),
            OperationalDataTarget::Destination => (
                self.dst_chain().id(),
                self.src_chain().id(),
                self.dst_channel_id(),
                self.dst_port_id(),
            ),
        }
    }

    fn backlog_update(&self, event: &IbcEvent) {
        match event {
            IbcEvent::SendPacket(send_packet_ev) => {
                ibc_telemetry::global().backlog_insert(
                    send_packet_ev.packet.sequence.into(),
                    &self.src_chain().id(),
                    self.src_channel_id(),
                    self.src_port_id(),
                    &self.dst_chain().id(),
                );
            }
            IbcEvent::WriteAcknowledgement(write_ack_ev) => {
                ibc_telemetry::global().backlog_remove(
                    write_ack_ev.packet.sequence.into(),
                    &self.dst_chain().id(),
                    self.dst_channel_id(),
                    self.dst_port_id(),
                    &self.src_chain().id(),
                );
            }
            IbcEvent::TimeoutPacket(timeout_packet) => {
                ibc_telemetry::global().backlog_remove(
                    timeout_packet.packet.sequence.into(),
                    &self.src_chain().id(),
                    self.src_channel_id(),
                    self.src_port_id(),
                    &self.dst_chain().id(),
                );
            }
            _ => {}
        }
    }

    fn record_cleared_send_packet(&self, event_with_height: &IbcEventWithHeight) {
        if let IbcEvent::SendPacket(send_packet_ev) = &event_with_height.event {
            ibc_telemetry::global().send_packet_events(
                send_packet_ev.packet.sequence.into(),
                event_with_height.height.revision_height(),
                &self.src_chain().id(),
                self.src_channel_id(),
                self.src_port_id(),
                &self.dst_chain().id(),
            );
            ibc_telemetry::global().cleared_send_packet_events(
                send_packet_ev.packet.sequence.into(),
                event_with_height.height.revision_height(),
                &self.src_chain().id(),
                self.src_channel_id(),
                self.src_port_id(),
                &self.dst_chain().id(),
            );
        }
    }

    fn record_cleared_acknowledgments<'a>(
        &self,
        events_with_heights: impl Iterator<Item = &'a IbcEventWithHeight>,
    ) {
        for event_with_height in events_with_heights {
            if let IbcEvent::WriteAcknowledgement(write_ack_ev) = &event_with_height.event {
                ibc_telemetry::global().cleared_acknowledgment_events(
                    write_ack_ev.packet.sequence.into(),
                    event_with_height.height.revision_height(),
                    &self.src_chain().id(),
                    self.src_channel_id(),
                    self.src_port_id(),
                    &self.dst_chain().id(),
                );
            }
        }
    }
}

fn cap_packet_clearing_height_to_latest(clear_height: Height, latest_src_height: Height) -> Height {
    // Packet clearing cannot build proofs beyond the source chain's latest queryable height.
    if clear_height > latest_src_height {
        latest_src_height
    } else {
        clear_height
    }
}

fn should_clear_earliest_sequence_only(
    ordered: bool,
    source_is_cardano: bool,
    sequence_count: usize,
) -> bool {
    ordered && source_is_cardano && sequence_count > 1
}

#[tracing::instrument(skip_all)]
fn check_ics20_fields_size(
    data: &[u8],
    memo_limit: Ics20FieldSizeLimit,
    receiver_limit: Ics20FieldSizeLimit,
) -> bool {
    match serde_json::from_slice::<RawPacketData>(data) {
        Ok(packet_data) => {
            match (
                memo_limit.check_field_size(&packet_data.memo),
                receiver_limit.check_field_size(&packet_data.receiver),
            ) {
                (ValidationResult::Valid, ValidationResult::Valid) => true,

                (memo_validity, receiver_validity) => {
                    warn!("found invalid ICS-20 packet data, not relaying packet!");
                    warn!("    ICS-20 memo:     {memo_validity}");
                    warn!("    ICS-20 receiver: {receiver_validity}");

                    false
                }
            }
        }
        Err(e) => {
            trace!("failed to decode ICS20 packet data with error `{e}`");

            true
        }
    }
}

#[cfg(test)]
#[path = "relay_path_delay_test.rs"]
mod delayed_height_tests;

#[cfg(test)]
#[path = "relay_path_route_test.rs"]
mod route_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn height(revision_height: u64) -> Height {
        Height::new(0, revision_height).expect("valid test height")
    }

    #[test]
    fn packet_clearing_height_is_capped_when_ahead_of_latest_source_height() {
        assert_eq!(
            cap_packet_clearing_height_to_latest(height(20), height(10)),
            height(10)
        );
    }

    #[test]
    fn packet_clearing_height_is_unchanged_when_not_ahead_of_latest_source_height() {
        assert_eq!(
            cap_packet_clearing_height_to_latest(height(10), height(10)),
            height(10)
        );
        assert_eq!(
            cap_packet_clearing_height_to_latest(height(5), height(10)),
            height(5)
        );
    }

    #[test]
    fn ordered_cosmos_packet_clearing_keeps_all_sequences() {
        assert!(!should_clear_earliest_sequence_only(true, false, 3));
    }

    #[test]
    fn ordered_cardano_packet_clearing_starts_with_earliest_sequence() {
        assert!(should_clear_earliest_sequence_only(true, true, 3));
    }

    #[test]
    fn unordered_cardano_packet_clearing_keeps_all_sequences() {
        assert!(!should_clear_earliest_sequence_only(false, true, 3));
    }
}
