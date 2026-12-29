use flex_error::define_error;
use ibc_relayer_types::core::ics02_client::error::Error as Ics02Error;
use ibc_relayer_types::core::ics24_host::identifier::{ChainId, ChannelId, PortId};
use ibc_relayer_types::events::IbcEvent;
use ibc_relayer_types::Height;

use crate::channel::ChannelError;
use crate::connection::ConnectionError;
use crate::error::Error;
use crate::foreign_client::{
    ForeignClientError, ForeignClientErrorDetail, HasExpiredOrFrozenError,
};
use crate::supervisor::Error as SupervisorError;
use crate::transfer::TransferError;

define_error! {
    LinkError {
        Relayer
            [ Error ]
            |_| { "link failed with underlying error" },

        Supervisor
            [ SupervisorError ]
            |_| { "error originating from the supervisor" },

        Initialization
            [ ChannelError ]
            |_| { "link initialization failed during channel counterparty verification" },

        PacketProofsConstructor
            { chain_id: ChainId }
            [ Error ]
            |e| {
                format!("failed to construct packet proofs for chain {0}", e.chain_id)
            },

        Query
            { chain_id: ChainId }
            [ Error ]
            |e| {
                format!("failed during query to chain id {0}", e.chain_id)
            },

        Channel
            [ ChannelError ]
            |_| { "channel error" },

        ChannelNotFound
            {
                port_id: PortId,
                channel_id: ChannelId,
                chain_id: ChainId,
            }
            [ Error ]
            |e| {
                format!("channel {}/{} does not exist on chain {}",
                    e.port_id, e.channel_id, e.chain_id)
            },

        Connection
            [ ConnectionError ]
            |_| { "connection error" },

        Client
            [ ForeignClientError ]
            |_| { "failed during a client operation" },

        Packet
            [ TransferError ]
            |_| { "packet error" },

        OldPacketClearingFailed
            |_| { "clearing of old packets failed" },

        Send
            { event: IbcEvent }
            |e| {
                format!("failed to send message: {0}", e.event)
            },

        MissingChannelId
            { chain_id: ChainId }
            |e| {
                format!("missing channel_id on chain {}", e.chain_id)
            },

        Signer
            {
                chain_id: ChainId
            }
            [ Error ]
            |e| {
                format!("could not retrieve signer from src chain {}", e.chain_id)
            },

        DecrementHeight
            { height: Height }
            [ Ics02Error ]
            |e| {
                format!("Cannot clear packets @height {}, because this height cannot be decremented", e.height)
            },

        UnexpectedEvent
            { event: IbcEvent }
            |e| {
                format!("unexpected query tx response: {}", e.event)
            },

        UpdateClientEventNotFound
            | _ | { "update client event not found in tx response" },

        InvalidChannelState
            {
                channel_id: ChannelId,
                chain_id: ChainId,
            }
            |e| {
                format!("channel {} on chain {} not in open or close state when packets and timeouts can be relayed",
                    e.channel_id, e.chain_id)
            },

        ChannelRoute
            { detail: String }
            |e| { format!("packet route is unavailable: {}", e.detail) },

        ChannelNotOpened
            {
                channel_id: ChannelId,
                chain_id: ChainId,
            }
            |e| {
                format!("connection for channel {} on chain {} is not in open state",
                    e.channel_id, e.chain_id)
            },

        CounterpartyChannelNotFound
            {
                channel_id: ChannelId,
            }
            |e| {
                format!("counterparty channel id not found for {}",
                    e.channel_id)
            },

        NoConnectionHop
            {
                channel_id: ChannelId,
                chain_id: ChainId,
            }
            |e| {
                format!("channel {} on chain {} has no connection hops",
                    e.channel_id, e.chain_id)
            },

        UpdateClientFailed
             |_| { "failed to update client" },
   }
}

impl HasExpiredOrFrozenError for LinkErrorDetail {
    fn is_frozen_error(&self) -> bool {
        match self {
            Self::Client(e) => e.source.is_frozen_error(),
            _ => false,
        }
    }

    fn is_expired_error(&self) -> bool {
        match self {
            Self::Client(e) => e.source.is_expired_error(),
            _ => false,
        }
    }
}

impl HasExpiredOrFrozenError for LinkError {
    fn is_frozen_error(&self) -> bool {
        self.detail().is_frozen_error()
    }

    fn is_expired_error(&self) -> bool {
        self.detail().is_expired_error()
    }
}

impl LinkError {
    pub(super) fn unavailable_cardano_proof_height(&self) -> Option<Height> {
        use ibc_relayer_types::core::ics02_client::client_type::ClientType;

        let LinkErrorDetail::Client(error) = self.detail() else {
            return None;
        };
        let ForeignClientErrorDetail::ProofHeightUnavailable(proof) = &error.source else {
            return None;
        };
        proof
            .client_id
            .as_str()
            .rsplit_once('-')
            .is_some_and(|(prefix, _)| prefix == ClientType::CardanoProbabilistic.as_str())
            .then_some(proof.height)
    }

    pub(super) fn deferred_cardano_receive(
        &self,
    ) -> Option<(
        crate::error::CardanoReceiveBarrier,
        u64,
        &[tendermint_rpc::endpoint::broadcast::tx_sync::Response],
    )> {
        let LinkErrorDetail::Relayer(error) = self.detail() else {
            return None;
        };
        match &error.source {
            crate::error::ErrorDetail::CardanoReceiveDeferred(full) => {
                Some((full.reason, full.sequence, &full.submitted))
            }
            _ => None,
        }
    }

    pub(super) fn superseded_cardano_update(&self) -> Option<Height> {
        let LinkErrorDetail::Client(error) = self.detail() else {
            return None;
        };
        match &error.source {
            ForeignClientErrorDetail::SupersededCardanoUpdate(update) => Some(update.requested),
            _ => None,
        }
    }

    /// No packet has been submitted on these preparation failures.
    pub(crate) fn is_retryable_preparation(&self) -> bool {
        match self.detail() {
            LinkErrorDetail::Query(_) => true,
            LinkErrorDetail::Client(error) => {
                matches!(
                    &error.source,
                    ForeignClientErrorDetail::SourceQuery(_)
                        | ForeignClientErrorDetail::SupersededCardanoUpdate(_)
                        | ForeignClientErrorDetail::ClientQuery(_)
                ) || self.unavailable_cardano_proof_height().is_some()
            }
            _ => false,
        }
    }
}
