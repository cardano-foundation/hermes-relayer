use core::time::Duration;
use std::borrow::BorrowMut;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crossbeam_channel::{Receiver, Sender};
use itertools::Itertools;
use moka::sync::Cache;
use tracing::{debug, error, error_span, info, trace, warn};

use ibc_proto::ibc::apps::fee::v1::{IdentifiedPacketFees, QueryIncentivizedPacketRequest};
use ibc_proto::ibc::core::channel::v1::PacketId;
use ibc_relayer_types::applications::ics29_fee::events::IncentivizedPacket;
use ibc_relayer_types::applications::transfer::{Amount, Coin, RawCoin};
use ibc_relayer_types::core::ics04_channel::channel::Ordering;
use ibc_relayer_types::core::ics04_channel::events::WriteAcknowledgement;
use ibc_relayer_types::core::ics04_channel::packet::Sequence;
use ibc_relayer_types::core::ics24_host::identifier::ChannelId;
use ibc_relayer_types::core::ics24_host::identifier::PortId;
use ibc_relayer_types::events::{IbcEvent, IbcEventType};
use ibc_relayer_types::Height;

use crate::chain::handle::ChainHandle;
use crate::chain::requests::QueryHeight;
use crate::config::filter::FeePolicy;
use crate::config::ChainConfig;
use crate::event::source::EventBatch;
use crate::event::IbcEventWithHeight;
use crate::foreign_client::HasExpiredOrFrozenError;
use crate::link::Resubmit;
use crate::link::{error::LinkError, Link};
use crate::object::Packet;
use crate::telemetry;
use crate::util::lock::{LockExt, RwArc};
use crate::util::task::{spawn_background_task, Next, TaskError, TaskHandle};

use super::error::RunError;
use super::WorkerCmd;

const INCENTIVIZED_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const INCENTIVIZED_CACHE_MAX_CAPACITY: u64 = 1000;

// Number of NewBlock consecutive NewBlock events before aborting the
// packet cmd worker.
const IDLE_TIMEOUT_BLOCKS: u64 = 100;

const PACKET_PROOF_RETRY_INTERVAL: Duration = Duration::from_secs(5);

// Cardano emits confirmed events before the corresponding tree is accepted
// for proofs. Keep the command until that tree is available. This gate runs
// before scheduling or submission, so it cannot replay an ambiguous broadcast.
struct PacketProofGate {
    enabled: bool,
    pending: Option<WorkerCmd>,
    retry_at: Instant,
}

impl PacketProofGate {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            pending: None,
            retry_at: Instant::now(),
        }
    }

    fn next<E>(
        &mut self,
        now: Instant,
        next_command: impl FnOnce() -> Option<WorkerCmd>,
        accepted_height: impl FnOnce() -> Result<Height, E>,
    ) -> Result<Option<WorkerCmd>, E> {
        if self.pending.is_some() && now < self.retry_at {
            return Ok(None);
        }
        let Some(command) = self.pending.take().or_else(next_command) else {
            return Ok(None);
        };
        if self.enabled {
            if let WorkerCmd::IbcEvents { batch } = &command {
                let required_height = batch.height;
                // Retain ownership even when the readiness query fails.
                self.pending = Some(command);
                self.retry_at = now + PACKET_PROOF_RETRY_INTERVAL;
                let accepted = accepted_height()?;
                if accepted < required_height {
                    debug!(%accepted, %required_height, "waiting for Cardano packet proof readiness");
                    return Ok(None);
                }
                return Ok(self.pending.take());
            }
        }
        Ok(Some(command))
    }
}

/// Take a bounded snapshot, including block notifications between packet
/// batches. Receiving more commands must never postpone this dispatch.
fn ready_packet_commands(
    first: WorkerCmd,
    pending: &mut VecDeque<WorkerCmd>,
    receiver: &Receiver<WorkerCmd>,
) -> VecDeque<WorkerCmd> {
    let already_queued = receiver.len();
    std::iter::once(first)
        .chain(pending.drain(..))
        .chain(receiver.try_iter().take(already_queued))
        .collect()
}

fn handle_link_error_in_task(e: LinkError) -> TaskError<RunError> {
    if e.is_expired_or_frozen_error() {
        // If the client is expired or frozen, terminate the packet worker
        // as there is no point of relaying further packets.
        TaskError::Fatal(RunError::link(e).into())
    } else {
        TaskError::Ignore(RunError::link(e).into())
    }
}

/// Spawns a packet worker task in the background that handles the work of
/// processing pending txs between `ChainA` and `ChainB`.
pub fn spawn_packet_worker<ChainA: ChainHandle, ChainB: ChainHandle>(
    path: Packet,
    // Mutex is used to prevent race condition between the packet workers
    link: Arc<Mutex<Link<ChainA, ChainB>>>,
    resubmit: Resubmit,
) -> TaskHandle {
    let span = {
        let relay_path = &link.lock().unwrap().a_to_b;
        error_span!(
            "worker.packet",
            src_chain = %relay_path.src_chain().id(),
            src_port = %relay_path.src_port_id(),
            src_channel = %relay_path.src_channel_id(),
            dst_chain = %relay_path.dst_chain().id(),
        )
    };

    let discovery = span.in_scope(|| link.lock().unwrap().a_to_b.separate_cardano_discovery());
    match discovery {
        Ok(Some((a_to_b, rx))) => {
            let mut executor = Link { a_to_b };
            let mut retry = VecDeque::new();
            return spawn_background_task(span, Some(Duration::from_millis(200)), move || {
                executor
                    .a_to_b
                    .collect_cardano_events(&rx, &mut retry)
                    .map_err(handle_link_error_in_task)?;
                if !executor
                    .a_to_b
                    .cardano_submission_busy()
                    .map_err(handle_link_error_in_task)?
                {
                    handle_schedule(&mut executor, &path, resubmit, true)?;
                }
                executor.a_to_b.finish_cardano_pass(!retry.is_empty());
                Ok(Next::Continue)
            });
        }
        Err(error) => warn!(%error, "Using the shared packet worker after discovery setup failed"),
        Ok(None) => {}
    }

    spawn_background_task(span, Some(Duration::from_millis(1000)), move || {
        handle_execute_schedule(&mut link.lock().unwrap(), &path, resubmit)?;
        Ok(Next::Continue)
    })
}

pub fn spawn_packet_cmd_worker<ChainA: ChainHandle, ChainB: ChainHandle>(
    cmd_rx: Receiver<WorkerCmd>,
    // Mutex is used to prevent race condition between the packet workers
    link: Arc<Mutex<Link<ChainA, ChainB>>>,
    mut should_clear_on_start: bool,
    clear_interval: u64,
    clear_limit: usize,
    path: Packet,
) -> TaskHandle {
    let span = {
        let relay_path = &link.lock().unwrap().a_to_b;
        error_span!(
            "worker.packet.cmd",
            src_chain = %relay_path.src_chain().id(),
            src_port = %relay_path.src_port_id(),
            src_channel = %relay_path.src_channel_id(),
            dst_chain = %relay_path.dst_chain().id(),
        )
    };

    let packet_cmd_worker_idle_timeout = if clear_interval > 0 {
        clear_interval * 5
    } else {
        IDLE_TIMEOUT_BLOCKS
    };

    let mut idle_worker_timer = 0;

    let mut proof_gate = PacketProofGate::new(matches!(
        link.lock().unwrap().a_to_b.src_chain().config(),
        Ok(ChainConfig::Cardano(_))
    ));
    let mut route_retry = VecDeque::new();
    spawn_background_task(span, Some(Duration::from_millis(200)), move || {
        let command = proof_gate
            .next(
                Instant::now(),
                || route_retry.pop_front().or_else(|| cmd_rx.try_recv().ok()),
                || link.lock().unwrap().a_to_b.src_latest_height(),
            )
            .map_err(handle_link_error_in_task)?;
        if let Some(cmd) = command {
            let is_new_batch = cmd.is_ibc_events();
            if is_new_batch {
                let refreshed = link.lock().unwrap().a_to_b.refresh_channel_route();
                if let Err(error) = refreshed {
                    // Keep packet work while route discovery is unavailable.
                    route_retry.push_front(cmd);
                    return Err(TaskError::Ignore(RunError::link(error).into()));
                }
            }

            // Try to clear pending packets. At different levels down in `handle_packet_cmd` there
            // are retries mechanisms for MAX_RETRIES (current value hardcoded at 5).
            // If clearing fails after all these retries with ignorable error the task continues
            // (see `handle_link_error_in_task`) and clearing is retried with the next
            // (`NewBlock`) `cmd` that matches the clearing interval.
            {
                let mut link = link.lock().unwrap();
                if is_new_batch
                    && link.a_to_b.channel().ordering == Ordering::Unordered
                    && matches!(
                        link.a_to_b.dst_chain().config(),
                        Ok(ChainConfig::Cardano(_))
                    )
                {
                    let mut commands = ready_packet_commands(cmd, &mut route_retry, &cmd_rx);
                    while let Some(command) = commands.pop_front() {
                        if let WorkerCmd::IbcEvents { batch } = command {
                            if let Err(error) = link.a_to_b.update_schedule(batch) {
                                route_retry.extend(commands);
                                return Err(handle_link_error_in_task(error));
                            }
                        }
                    }
                    handle_execute_schedule(
                        &mut link,
                        &path,
                        Resubmit::from_clear_interval(clear_interval),
                    )?;
                } else {
                    handle_packet_cmd(
                        &mut link,
                        &mut should_clear_on_start,
                        clear_interval,
                        clear_limit,
                        &path,
                        cmd,
                    )?;
                }
            }

            if is_new_batch {
                idle_worker_timer = 0;
                trace!("packet worker processed an event batch, resetting idle timer");
            } else {
                idle_worker_timer += 1;
                trace!("packet worker has not processed an event batch after {idle_worker_timer} blocks, incrementing idle timer");
            }

            if idle_worker_timer > packet_cmd_worker_idle_timeout {
                if link.lock().unwrap().a_to_b.cardano_executor_active() {
                    idle_worker_timer = 0;
                    return Ok(Next::Continue);
                }
                warn!("packet worker has been idle for more than {packet_cmd_worker_idle_timeout} blocks, aborting");

                return Ok(Next::Abort);
            }
        }

        Ok(Next::Continue)
    })
}

pub fn spawn_incentivized_packet_cmd_worker<ChainA: ChainHandle, ChainB: ChainHandle>(
    cmd_rx: Receiver<WorkerCmd>,
    // Mutex is used to prevent race condition between the packet workers
    link: Arc<Mutex<Link<ChainA, ChainB>>>,
    path: Packet,
    fee_filter: FeePolicy,
) -> TaskHandle {
    let span = {
        let relay_path = &link.lock().unwrap().a_to_b;
        error_span!(
            "worker.incentivized.packet.cmd",
            src_chain = %relay_path.src_chain().id(),
            src_port = %relay_path.src_port_id(),
            src_channel = %relay_path.src_channel_id(),
            dst_chain = %relay_path.dst_chain().id(),
        )
    };

    // This Cache will store the IncentivizedPacket observed. They will then be used in order
    // to verify if a SendPacket event is incentivized.
    let incentivized_recv_cache: RwArc<Cache<Sequence, IncentivizedPacket>> = RwArc::new_lock(
        Cache::builder()
            .time_to_live(INCENTIVIZED_CACHE_TTL)
            .max_capacity(INCENTIVIZED_CACHE_MAX_CAPACITY)
            .build(),
    );

    let mut proof_gate = PacketProofGate::new(matches!(
        link.lock().unwrap().a_to_b.src_chain().config(),
        Ok(ChainConfig::Cardano(_))
    ));
    let mut route_retry = None;
    spawn_background_task(span, Some(Duration::from_millis(200)), move || {
        let command = proof_gate
            .next(
                Instant::now(),
                || route_retry.take().or_else(|| cmd_rx.try_recv().ok()),
                || link.lock().unwrap().a_to_b.src_latest_height(),
            )
            .map_err(handle_link_error_in_task)?;
        if let Some(cmd) = command {
            let refreshed = link.lock().unwrap().a_to_b.refresh_channel_route();
            if let Err(error) = refreshed {
                // Keep the command while route discovery is unavailable or
                // only one endpoint has opened on its replacement connection.
                route_retry = Some(cmd);
                return Err(TaskError::Ignore(RunError::link(error).into()));
            }
            handle_incentivized_packet_cmd(
                &mut link.lock().unwrap(),
                &path,
                cmd,
                &incentivized_recv_cache,
                &fee_filter,
            )?;
        }

        Ok(Next::Continue)
    })
}

pub fn spawn_clear_cmd_worker<ChainA: ChainHandle, ChainB: ChainHandle>(
    cmd_rx: Receiver<WorkerCmd>,
    // Mutex is used to prevent race condition between the packet workers
    link: Arc<Mutex<Link<ChainA, ChainB>>>,
    mut should_clear_on_start: bool,
    clear_interval: u64,
    clear_limit: usize,
    clear_cmd_tx: Sender<WorkerCmd>,
) -> TaskHandle {
    let span = {
        let relay_path = &link.lock().unwrap().a_to_b;
        error_span!(
            "worker.clear.cmd",
            src_chain = %relay_path.src_chain().id(),
            src_port = %relay_path.src_port_id(),
            src_channel = %relay_path.src_channel_id(),
            dst_chain = %relay_path.dst_chain().id(),
        )
    };

    let clear_cmd_worker_idle_timeout = if clear_interval > 0 {
        clear_interval * 5
    } else {
        IDLE_TIMEOUT_BLOCKS
    };

    let mut idle_worker_timer = 0;

    let combine_scans = {
        let guard = link.lock().unwrap();
        let path = &guard.a_to_b;
        path.channel().ordering == Ordering::Unordered
            && matches!(path.dst_chain().config(), Ok(ChainConfig::Cardano(_)))
            && matches!(path.src_chain().config(), Ok(ChainConfig::CosmosSdk(_)))
    };
    let mut pending = VecDeque::new();
    spawn_background_task(span, Some(Duration::from_millis(200)), move || {
        if pending.is_empty() {
            pending.extend(cmd_rx.try_recv());
        }
        if !pending.is_empty() {
            let scan = {
                let mut link = link.lock().unwrap();
                if combine_scans {
                    // Snapshot the backlog after acquiring the link. New work
                    // arriving during the scan stays queued for the next tick.
                    pending.extend(cmd_rx.try_iter().take(cmd_rx.len()));
                }
                let scan = clearing_request(
                    &pending,
                    should_clear_on_start,
                    clear_interval,
                    link.a_to_b.channel().ordering,
                );
                if scan.is_some() {
                    // Keep all commands if route discovery fails.
                    link.a_to_b
                        .refresh_channel_route()
                        .map_err(|error| TaskError::Ignore(RunError::link(error).into()))?;
                }
                scan
            };
            let is_new_batch = pending.iter().any(WorkerCmd::is_ibc_events);
            let last_block = pending.iter().rposition(WorkerCmd::is_new_block);
            for (index, cmd) in pending.drain(..).enumerate() {
                // Unordered packet workers only use block commands for idle
                // tracking. Always forward every event batch in order.
                if cmd.is_new_block() && Some(index) != last_block {
                    continue;
                }
                if let Err(e) = clear_cmd_tx.send(cmd) {
                    error!("Failed to forward cmd from clear worker to packet worker. Cause: {e}");
                }
            }
            if let Some(height) = scan {
                info!("packets clearing triggered, looking for packets to clear");
                should_clear_on_start = false;
                link.lock()
                    .unwrap()
                    .a_to_b
                    .schedule_packet_clearing(height, clear_limit)
                    .map_err(handle_link_error_in_task)?;
            }

            if is_new_batch {
                idle_worker_timer = 0;
                trace!("clear worker processed an event batch, resetting idle timer");
            } else {
                idle_worker_timer += 1;
                trace!("clear worker has not processed an event batch after {idle_worker_timer} blocks, incrementing idle timer");
            }

            if idle_worker_timer > clear_cmd_worker_idle_timeout {
                if link.lock().unwrap().a_to_b.cardano_executor_active() {
                    idle_worker_timer = 0;
                    return Ok(Next::Continue);
                }
                warn!("clear worker has been idle for more than {clear_cmd_worker_idle_timeout} blocks, aborting");

                return Ok(Next::Abort);
            }
        }

        Ok(Next::Continue)
    })
}

/// Receives worker commands and handles them accordingly.
///
/// Given an `IbcEvent` command, updates the schedule.
///
/// Given a `ClearPendingPackets` command, clears pending packets.
///
/// Regardless of the incoming command, this method also refreshes and
/// and executes any scheduled operational data that is ready.
fn handle_packet_cmd<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    should_clear_on_start: &mut bool,
    clear_interval: u64,
    clear_limit: usize,
    path: &Packet,
    cmd: WorkerCmd,
) -> Result<(), TaskError<RunError>> {
    // If the channel is Ordered, verify if clearing is required before proceeding
    // to relaying.
    match &cmd {
        WorkerCmd::IbcEvents { batch } if link.a_to_b.channel().ordering == Ordering::Ordered => {
            let lowest_sequence = lowest_sequence(&batch.events);

            let next_sequence = query_next_sequence_receive(
                link.a_to_b.dst_chain(),
                link.a_to_b.dst_port_id(),
                link.a_to_b.dst_channel_id(),
                QueryHeight::Specific(batch.height),
            )
            .ok();

            if *should_clear_on_start || next_sequence < lowest_sequence {
                handle_clear_packet(link, clear_interval, path, Some(batch.height), clear_limit)?;
            }
        }
        _ => {}
    }

    // Handle command-specific task
    if let WorkerCmd::IbcEvents { batch } = cmd {
        handle_update_schedule(link, clear_interval, path, batch)?;
    }

    Ok(())
}

/// Return the clearing height only when this command requires packet clearing.
fn packet_clearing_height(
    cmd: &WorkerCmd,
    should_clear_on_start: bool,
    clear_interval: u64,
    ordering: Ordering,
) -> Option<Option<Height>> {
    match cmd {
        // Clearing for Ordered channels is handled by the packet_cmd_worker
        WorkerCmd::IbcEvents { batch: _batch } if ordering == Ordering::Ordered => None,

        WorkerCmd::IbcEvents { batch } => should_clear_on_start.then_some(Some(batch.height)),

        // Handle the arrival of an event signaling that the
        // source chain has advanced to a new block
        WorkerCmd::NewBlock { height, .. } => (should_clear_on_start
            || should_clear_packets(clear_interval, *height))
        .then_some(Some(*height)),

        WorkerCmd::ClearPendingPackets => Some(None),
    }
}

/// Combine interval triggers into one scan up to the newest queued block.
/// A manual request always asks for the latest available state.
fn clearing_request(
    commands: &VecDeque<WorkerCmd>,
    clear_on_start: bool,
    interval: u64,
    ordering: Ordering,
) -> Option<Option<Height>> {
    let mut requested = None;
    let mut latest = None;
    for cmd in commands {
        if let WorkerCmd::NewBlock { height, .. } = cmd {
            latest = Some(*height);
        }
        match packet_clearing_height(
            cmd,
            clear_on_start && requested.is_none(),
            interval,
            ordering,
        ) {
            Some(None) => return Some(None),
            Some(Some(height)) => requested = Some(height),
            None => {}
        }
    }
    requested.map(|height| Some(latest.unwrap_or(height).max(height)))
}

/// Receives incentivized worker commands and handles them accordingly.
///
/// Given an `IbcEvent` command, filters the SendPacket and WriteAcknowledgment
/// events using the FeesFilters and updates the schedule.
///
/// The incentivized worker does not clear packet, so it only looks for
/// `IbcEvent` commands.
///
/// Regardless of the incoming command, this method also refreshes and
/// and executes any scheduled operational data that is ready.
fn handle_incentivized_packet_cmd<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    path: &Packet,
    cmd: WorkerCmd,
    incentivized_recv_cache: &RwArc<Cache<Sequence, IncentivizedPacket>>,
    fee_filter: &FeePolicy,
) -> Result<(), TaskError<RunError>> {
    // Handle command-specific task
    if let WorkerCmd::IbcEvents { mut batch } = cmd {
        // Iterate through the batch in order to retrieve the IncentivizedPacket
        // which will be used to confirm if a SendPacket event is incentivized.
        for event in batch.events.clone() {
            if let IbcEvent::IncentivizedPacket(packet) = event.event {
                incentivized_recv_cache
                    .acquire_write()
                    .insert(packet.sequence, packet.clone());
            }
            // It is not authorized to filter WriteAcknowledgement at the moment.
            // This is because in order to filter them the worker would need to
            // query the IncentivizedPacket events seen by the worker handling packets
            // from ChainB to ChainA or it would need to query ChainA for incentivized
            // packets.
            // In addition if the WriteAcknowledgment are not relayed, no fees will be paid.
            //IbcEvent::WriteAcknowledgement(ack) => get_incentivized_for_write_acknowledgement(link, ack, event.height.revision_height(), incentivized_ack_cache.clone()),
        }
        filter_batch(batch.borrow_mut(), incentivized_recv_cache, fee_filter);
        handle_update_schedule(link, 0, path, batch)
    } else {
        Ok(())
    }
}

/// It is only possible to filter incentivized packets using the `recv_fee` as criteria.
/// This method is a helper which can be used if filtering using `ack_fee` is added.
/// It queries the chain for incentivized packet information regarding the `WriteAcknowledgement`,
/// and stores this information in a Read/Write Cache.
fn _get_incentivized_for_write_acknowledgement<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    ack: WriteAcknowledgement,
    height: u64,
    incentivized_ack_cache: RwArc<Cache<Sequence, IdentifiedPacketFees>>,
) {
    let dst_chain = link.a_to_b.dst_chain();

    // Build PacketId required for the QueryIncentivizedPacketRequest
    let packet_id = PacketId {
        port_id: ack.packet.source_port.to_string(),
        channel_id: ack.packet.source_channel.to_string(),
        sequence: ack.packet.sequence.into(),
    };

    let request = QueryIncentivizedPacketRequest {
        packet_id: Some(packet_id),
        query_height: height,
    };

    match dst_chain.query_incentivized_packet(request) {
        Ok(ev) => {
            if let Some(identifier_packet_fees) = ev.incentivized_packet {
                if let Some(packet) = &identifier_packet_fees.packet_id {
                    incentivized_ack_cache
                        .acquire_write()
                        .insert(packet.sequence.into(), identifier_packet_fees);
                }
            }
        }
        // If the query failed it could mean that the packet is not incentivized.
        // The error is logged as debug.
        Err(e) => {
            debug!("Query for incentivized packet failed: {e}");
        }
    }
}

/// Using the configured FeesFilter and observed/queried information for
/// incentivized packets, determine if the SendPacket and WriteAcknowledgement events
/// should be relayed or not.
fn filter_batch(
    batch: &mut EventBatch,
    incentivized_recv_cache: &RwArc<Cache<Sequence, IncentivizedPacket>>,
    fee_filter: &FeePolicy,
) {
    batch.events.retain(|e| match &e.event {
        IbcEvent::SendPacket(packet) => incentivized_recv_cache
            .acquire_read()
            .get(&packet.packet.sequence)
            .is_some_and(|incentivized_event| {
                let grouped_amounts =
                    retrieve_all_fees_from_incentivized_packet(incentivized_event);

                fee_filter.should_relay(IbcEventType::SendPacket, &grouped_amounts)
            }),
        _ => true,
    });
}

/// Multiple fees with different denoms can be specified as rewards,
/// in an `IncentivizedPacket`. This method extract all and groups all
/// the fees with the same denom.
fn retrieve_all_fees_from_incentivized_packet(
    incentivized_packet: IncentivizedPacket,
) -> Vec<RawCoin> {
    incentivized_packet
        .total_recv_fee
        .iter()
        .chunk_by(|a| &a.denom)
        .into_iter()
        .map(|(key, group)| {
            let total_amount: Amount = group.map(|v| v.amount).sum::<Amount>();
            Coin::new(key.to_owned(), total_amount)
        })
        .collect()
}

/// Whether or not to clear pending packets at this `step` for some height.
/// If the relayer has been configured to clear packets on start and that has not
/// occurred yet, then packets are cleared.
///
/// If the specified height is reached, then packets are cleared if `clear_interval`
/// is not `0` and if we have reached the interval.
fn should_clear_packets(clear_interval: u64, height: Height) -> bool {
    clear_interval != 0 && height.revision_height() % clear_interval == 0
}

fn handle_update_schedule<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    clear_interval: u64,
    path: &Packet,
    batch: EventBatch,
) -> Result<(), TaskError<RunError>> {
    link.a_to_b
        .update_schedule(batch)
        .map_err(handle_link_error_in_task)?;

    handle_execute_schedule(link, path, Resubmit::from_clear_interval(clear_interval))
}

fn handle_clear_packet<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    clear_interval: u64,
    path: &Packet,
    height: Option<Height>,
    clear_limit: usize,
) -> Result<(), TaskError<RunError>> {
    link.a_to_b
        .schedule_packet_clearing(height, clear_limit)
        .map_err(handle_link_error_in_task)?;

    handle_execute_schedule(link, path, Resubmit::from_clear_interval(clear_interval))
}

pub(crate) fn handle_execute_schedule<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    _path: &Packet,
    resubmit: Resubmit,
) -> Result<(), TaskError<RunError>> {
    handle_schedule(link, _path, resubmit, false)
}

fn handle_schedule<ChainA: ChainHandle, ChainB: ChainHandle>(
    link: &mut Link<ChainA, ChainB>,
    _path: &Packet,
    resubmit: Resubmit,
    independent_cardano: bool,
) -> Result<(), TaskError<RunError>> {
    if !link.a_to_b.has_pending_work() {
        return Ok(());
    }
    // The independent refund worker checks its own route before submitting.
    // Polling its reply must not compete with that worker for chain queries.
    if !link.a_to_b.waiting_only_for_source_submission() {
        link.a_to_b
            .refresh_channel_route()
            .map_err(|error| TaskError::Ignore(RunError::link(error).into()))?;
    }

    link.a_to_b
        .refresh_schedule()
        .map_err(handle_link_error_in_task)?;

    let result = if independent_cardano {
        link.a_to_b.dispatch_cardano_packet()
    } else {
        link.a_to_b.execute_schedule()
    };
    result.map_err(|e| {
        if e.is_expired_or_frozen_error() {
            TaskError::Fatal(RunError::link(e).into())
        } else {
            if e.is_retryable_preparation() {
                warn!(
                    "packet preparation failed, retaining queued work for retry: {}",
                    e
                );
            } else {
                error!("schedule execution encountered error: {}", e);
            }
            TaskError::Ignore(RunError::link(e).into())
        }
    })?;

    let summary = link.a_to_b.process_pending_txs(resubmit);

    if !summary.is_empty() {
        trace!("produced relay summary: {:?}", summary);

        telemetry!(packet_metrics(
            _path,
            &summary,
            &link.a_to_b.path_id.counterparty_channel_id,
            &link.a_to_b.path_id.counterparty_port_id
        ));
    }

    Ok(())
}

fn query_next_sequence_receive<Chain: ChainHandle>(
    chain: &Chain,
    port_id: &PortId,
    channel_id: &ChannelId,
    height: QueryHeight,
) -> Result<Sequence, LinkError> {
    use crate::chain::requests::{IncludeProof, QueryNextSequenceReceiveRequest};

    chain
        .query_next_sequence_receive(
            QueryNextSequenceReceiveRequest {
                port_id: port_id.clone(),
                channel_id: channel_id.clone(),
                height,
            },
            IncludeProof::No,
        )
        .map(|(seq, _height)| seq)
        .map_err(|e| LinkError::query(chain.id(), e))
}

fn lowest_sequence(events: &[IbcEventWithHeight]) -> Option<Sequence> {
    events
        .iter()
        .flat_map(|event| event.event.packet().map(|p| p.sequence))
        .min()
}

use crate::link::RelaySummary;

fn packet_metrics(
    path: &Packet,
    summary: &RelaySummary,
    dst_channel: &ChannelId,
    dst_port: &PortId,
) {
    receive_packet_metrics(path, summary, dst_channel, dst_port);
    acknowledgment_metrics(path, summary, dst_channel, dst_port);
    timeout_metrics(path, summary, dst_channel, dst_port);
}

fn receive_packet_metrics(
    path: &Packet,
    summary: &RelaySummary,
    dst_channel: &ChannelId,
    dst_port: &PortId,
) {
    use ibc_relayer_types::events::IbcEvent::WriteAcknowledgement;

    let count = summary
        .events
        .iter()
        .filter(|e| matches!(e, WriteAcknowledgement(_)))
        .count();

    telemetry!(
        receive_packets_confirmed,
        &path.src_chain_id,
        &path.dst_chain_id,
        &path.src_channel_id,
        dst_channel,
        &path.src_port_id,
        dst_port,
        count as u64,
    );
}

fn acknowledgment_metrics(
    path: &Packet,
    summary: &RelaySummary,
    dst_channel: &ChannelId,
    dst_port: &PortId,
) {
    use ibc_relayer_types::events::IbcEvent::AcknowledgePacket;

    let count = summary
        .events
        .iter()
        .filter(|e| matches!(e, AcknowledgePacket(_)))
        .count();

    telemetry!(
        acknowledgment_packets_confirmed,
        &path.src_chain_id,
        &path.dst_chain_id,
        &path.src_channel_id,
        dst_channel,
        &path.src_port_id,
        dst_port,
        count as u64,
    );
}

fn timeout_metrics(
    path: &Packet,
    summary: &RelaySummary,
    dst_channel: &ChannelId,
    dst_port: &PortId,
) {
    use ibc_relayer_types::events::IbcEvent::TimeoutPacket;
    let count = summary
        .events
        .iter()
        .filter(|e| matches!(e, TimeoutPacket(_)))
        .count();

    telemetry!(
        timeout_packets_confirmed,
        &path.src_chain_id,
        &path.dst_chain_id,
        &path.src_channel_id,
        dst_channel,
        &path.src_port_id,
        dst_port,
        count as u64,
    );
}

#[cfg(test)]
mod ready_command_tests {
    use super::*;
    use crate::chain::tracking::TrackingId;
    use ibc_relayer_types::core::ics24_host::identifier::ChainId;

    fn batch(height: u64) -> WorkerCmd {
        WorkerCmd::IbcEvents {
            batch: EventBatch {
                chain_id: ChainId::from_string("source-0"),
                height: Height::new(0, height).unwrap(),
                tracking_id: TrackingId::new_static("ready-command-test"),
                events: vec![],
            },
        }
    }

    fn block(n: u64) -> WorkerCmd {
        let height = Height::new(0, n).unwrap();
        WorkerCmd::NewBlock {
            height,
            new_block: ibc_relayer_types::core::ics02_client::events::NewBlock::new(height),
        }
    }

    #[test]
    fn overdue_intervals_cover_the_latest_block_and_manual_clears_win() {
        let mut commands = VecDeque::from([block(1500), batch(1537), block(1600), block(1690)]);
        let scan = |commands: &VecDeque<WorkerCmd>| {
            clearing_request(commands, false, 100, Ordering::Unordered)
        };
        assert_eq!(scan(&commands), Some(Some(Height::new(0, 1690).unwrap())));
        assert_eq!(
            clearing_request(&commands, false, 0, Ordering::Unordered),
            None
        );
        commands.push_front(WorkerCmd::ClearPendingPackets);
        assert_eq!(scan(&commands), Some(None));
        assert_eq!(scan(&VecDeque::from([block(1499), batch(1537)])), None);
    }

    #[test]
    fn packet_survives_early_proof_queries_and_dispatches_once_when_ready() {
        let (sender, receiver) = crossbeam_channel::unbounded();
        sender.send(batch(4_904_685)).unwrap();
        let mut gate = PacketProofGate::new(true);
        let start = Instant::now();
        let mut dispatched = Vec::new();
        // Both early heights match the failed live run. No new event or
        // periodic clearing command arrives after the original packet event.
        for (i, height) in [4_904_669, 4_904_679, 4_904_685].into_iter().enumerate() {
            let command = gate
                .next(
                    start + PACKET_PROOF_RETRY_INTERVAL * i as u32,
                    || receiver.try_recv().ok(),
                    || Ok::<_, ()>(Height::new(0, height).unwrap()),
                )
                .unwrap();
            if let Some(WorkerCmd::IbcEvents { batch }) = command {
                dispatched.push(batch.height.revision_height());
            }
            if i < 2 {
                assert!(
                    dispatched.is_empty(),
                    "must not construct or sign before proof readiness"
                );
            }
        }
        assert_eq!(dispatched, vec![4_904_685]);
        assert!(gate
            .next::<()>(
                start + PACKET_PROOF_RETRY_INTERVAL * 3,
                || receiver.try_recv().ok(),
                || panic!("no remaining command should query readiness"),
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn readiness_failure_keeps_packet_and_respects_retry_interval() {
        let mut gate = PacketProofGate::new(true);
        let start = Instant::now();
        let error = gate.next(start, || Some(batch(10)), || Err("unavailable"));
        assert_eq!(error.unwrap_err(), "unavailable");
        assert!(gate
            .next::<&str>(
                start + Duration::from_secs(1),
                || panic!("pending event must stay ahead of later commands"),
                || panic!("readiness queries must be bounded"),
            )
            .unwrap()
            .is_none());
        let ready = gate
            .next(
                start + PACKET_PROOF_RETRY_INTERVAL,
                || panic!("original event must be retained"),
                || Ok::<_, &str>(Height::new(0, 10).unwrap()),
            )
            .unwrap();
        assert!(
            matches!(ready, Some(WorkerCmd::IbcEvents { batch }) if batch.height.revision_height() == 10)
        );
    }

    #[test]
    fn cosmos_events_do_not_wait_for_cardano_proof_readiness() {
        let mut gate = PacketProofGate::new(false);
        assert!(gate
            .next::<()>(
                Instant::now(),
                || Some(batch(10)),
                || panic!("Cosmos events do not need the Cardano readiness query"),
            )
            .unwrap()
            .is_some());
    }

    #[test]
    fn ready_commands_include_existing_batches_across_block_notifications() {
        let (sender, receiver) = crossbeam_channel::unbounded();
        let height = Height::new(0, 12).unwrap();
        sender
            .send(WorkerCmd::NewBlock {
                height,
                new_block: ibc_relayer_types::core::ics02_client::events::NewBlock::new(height),
            })
            .unwrap();
        sender.send(batch(12)).unwrap();
        let mut pending = VecDeque::from([batch(10)]);
        let ready = ready_packet_commands(batch(8), &mut pending, &receiver);
        assert!(pending.is_empty());
        let heights: Vec<_> = ready
            .into_iter()
            .filter_map(|command| match command {
                WorkerCmd::IbcEvents { batch } => Some(batch.height.revision_height()),
                _ => None,
            })
            .collect();
        assert_eq!(heights, vec![8, 10, 12]);
        // Commands arriving after the snapshot are left for the next pass.
        sender.send(batch(13)).unwrap();
        assert_eq!(receiver.len(), 1);
    }

    #[test]
    fn a_single_ready_batch_does_not_wait_for_another_command() {
        let (_sender, receiver) = crossbeam_channel::unbounded();
        let ready = ready_packet_commands(batch(8), &mut VecDeque::new(), &receiver);
        assert_eq!(ready.len(), 1);
    }
}
