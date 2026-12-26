//! Rebuild packet proofs at consensus heights retained by the counterparty.
use super::*;

use ibc_relayer_types::core::ics23_commitment::commitment::CommitmentProofBytes;
use ibc_relayer_types::proofs::Proofs;
use sha2::{Digest, Sha256};

use crate::chain::requests::QueryPacketAcknowledgementRequest;

impl<ChainA: ChainHandle, ChainB: ChainHandle> RelayPath<ChainA, ChainB> {
    /// Retry preparation once, before submitting any packet messages. The
    /// replacement still goes through the normal client and epoch checks.
    pub(super) fn prepare_with_cardano_proof_retry<T>(
        &self,
        operation: &mut OperationalData,
        prepare: impl Fn(&OperationalData) -> Result<T, LinkError>,
    ) -> Result<T, LinkError> {
        use crate::foreign_client::HasExpiredOrFrozenError;

        let (missing, cosmos_source) = match prepare(operation) {
            Err(error)
                if error.unavailable_cardano_proof_height() == Some(operation.proofs_height)
                    && eligible(operation)
                    && matches!(self.src_chain().config(), Ok(ChainConfig::Cardano(_))) =>
            {
                (error, false)
            }
            Err(error)
                if error.superseded_cardano_update()
                    == Some(operation.proofs_height.increment())
                    && self.unordered_channel()
                    && eligible(operation)
                    && matches!(self.src_chain().config(), Ok(ChainConfig::CosmosSdk(_)))
                    && matches!(self.dst_chain().config(), Ok(ChainConfig::Cardano(_))) =>
            {
                (error, true)
            }
            result => return result,
        };
        let source = self
            .src_chain()
            .query_application_status()
            .map_err(|e| LinkError::query(self.src_chain().id(), e))?;
        let Some(minimum) = required_query_height(operation) else {
            return Err(missing);
        };
        if source.height.revision_number() != operation.proofs_height.revision_number()
            || minimum.revision_number() != source.height.revision_number()
            || source.height <= operation.proofs_height
            || source.height < minimum
        {
            return Err(missing);
        }

        // A Cosmos proof at h is authenticated by header h+1. Cardano
        // proofs use the retained height itself.
        let first = minimum.max(operation.proofs_height.increment());
        let first_header = if cosmos_source {
            first.increment()
        } else {
            first
        };
        let retained = match self
            .restore_dst_client()
            .retained_proof_heights(first_header, source.height)
        {
            Ok(heights) => heights,
            Err(error) if error.is_expired_or_frozen_error() => {
                return Err(LinkError::client(error))
            }
            Err(error) => {
                warn!(%error, "could not discover retained Cardano packet roots");
                return Err(missing);
            }
        };
        if retained.is_empty() {
            return Err(missing);
        }
        let destination = self
            .dst_chain()
            .query_application_status()
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))?;
        for header in retained {
            let height = if cosmos_source {
                let Ok(query) = header.decrement() else {
                    continue;
                };
                query
            } else {
                header
            };
            match self.reprove_cardano_operation(operation, height, &destination) {
                Ok(Some(rebuilt)) => {
                    info!(from = %operation.proofs_height, to = %height,
                        "rebuilt Cardano packet proofs at a retained height");
                    *operation = rebuilt;
                    return prepare(operation);
                }
                Ok(None) => {}
                Err(error) => debug!(%error, %height, "could not rebuild Cardano packet proofs"),
            }
        }
        // Preserve the retryable error and original batch for the next worker tick.
        Err(missing)
    }

    pub(super) fn reuse_cardano_proof_heights(&self, operations: &mut VecDeque<OperationalData>) {
        if operations.is_empty()
            || !matches!(self.dst_chain().config(), Ok(ChainConfig::Cardano(_)))
            || !matches!(self.src_chain().config(), Ok(ChainConfig::CosmosSdk(_)))
        {
            return;
        }

        let Some(minimum) = operations
            .iter()
            .filter(|operation| eligible(operation))
            .flat_map(|op| op.batch.iter().map(|msg| msg.event_with_height.height))
            .min()
        else {
            return;
        };
        let Ok(source) = self.src_chain().query_application_status() else {
            return;
        };
        let Ok(available_query_height) = source.height.decrement() else {
            return;
        };
        if available_query_height < minimum {
            return;
        }
        let Ok(destination) = self.dst_chain().query_application_status() else {
            return;
        };
        let client = ForeignClient::restore(
            self.dst_client_id().clone(),
            self.dst_chain().clone(),
            self.src_chain().clone(),
        );
        let Ok(retained) = client.retained_proof_heights(minimum.increment(), source.height) else {
            // Discovery is an optimization. Normal dispatch still applies the
            // existing frozen/expired-client and update checks.
            return;
        };
        // A later send in the same scan must not force earlier unordered
        // packets to wait for another client update. Keep the original proof
        // snapshot on both halves until we have verified replacement leaves.
        if self.unordered_channel() {
            if let Some(header) = retained.iter().max() {
                let mut split = VecDeque::new();
                for mut op in operations.drain(..) {
                    if op.batch.len() > 1 && eligible(&op) && !op.conn_delay_needed() {
                        let (covered, newer): (Vec<_>, Vec<_>) = std::mem::take(&mut op.batch)
                            .into_iter()
                            .partition(|msg| msg.event_with_height.height < *header);
                        if !covered.is_empty() && !newer.is_empty() {
                            let mut ready = op.clone();
                            ready.batch = covered;
                            split.push_back(ready);
                            op.batch = newer;
                        } else {
                            op.batch = if newer.is_empty() { covered } else { newer };
                        }
                    }
                    if !op.batch.is_empty() {
                        split.push_back(op);
                    }
                }
                *operations = split;
            }
        }
        let mut candidates: Vec<_> = retained.into_iter().map(|height| (height, true)).collect();
        candidates.extend(
            client
                .in_flight_update_heights()
                .into_iter()
                .filter(|height| *height >= minimum.increment() && *height <= source.height)
                .map(|height| (height, false)),
        );
        candidates.push((source.height, false));

        let mut selected = vec![false; operations.len()];
        for (header_height, retained) in candidates {
            let Ok(query_height) = header_height.decrement() else {
                continue;
            };
            for (index, operation) in operations.iter_mut().enumerate() {
                if selected[index]
                    || !eligible(operation)
                    || required_query_height(operation).is_none_or(|minimum| {
                        minimum.revision_number() != query_height.revision_number()
                            || minimum > query_height
                    })
                    // A new root would restart a connection delay. Only reuse
                    // a retained root whose own delay has already elapsed.
                    || (operation.conn_delay_needed() && !retained)
                {
                    continue;
                }
                match self.reprove_cardano_operation(operation, query_height, &destination) {
                    Ok(Some(rebuilt)) => {
                        debug!(from = %operation.proofs_height, to = %query_height,
                            retained, "reusing Cardano packet proof height");
                        *operation = rebuilt;
                        selected[index] = true;
                    }
                    Ok(None) => {}
                    Err(error) => debug!(%error, %query_height,
                        "keeping original packet proofs after reuse failed"),
                }
            }
        }
    }

    fn reprove_cardano_operation(
        &self,
        operation: &OperationalData,
        query_height: Height,
        destination: &ChainStatus,
    ) -> Result<Option<OperationalData>, LinkError> {
        let mut rebuilt = operation.clone();
        rebuilt.proofs_height = query_height;
        let cardano_source = matches!(
            self.src_chain().config().map_err(LinkError::relayer)?,
            ChainConfig::Cardano(_)
        );
        // For a Cardano source, recovery runs before the delay is scheduled.
        // For a Cardano destination, the replacement delay must already have elapsed.
        if !cardano_source
            && operation.conn_delay_needed()
            && operation.proofs_height != query_height
            && !self.delay_elapsed(&rebuilt)?
        {
            return Ok(None);
        }

        rebuilt.batch.clear();
        let checks = self.packet_checks(
            operation.batch.iter().map(|msg| &msg.event_with_height),
            None,
        )?;

        for transit in &operation.batch {
            let (value, proof, expected) = match &transit.event_with_height.event {
                IbcEvent::SendPacket(event) => {
                    if event
                        .packet
                        .timed_out(&destination.timestamp, destination.height)
                    {
                        return Ok(None);
                    }
                    if self.send_packet_event_handled(event, checks.receives.as_ref())? {
                        if !cardano_source && self.unordered_channel() {
                            continue;
                        }
                        return Ok(None);
                    }
                    let (value, proof) = self
                        .src_chain()
                        .query_packet_commitment(
                            QueryPacketCommitmentRequest {
                                port_id: event.packet.source_port.clone(),
                                channel_id: event.packet.source_channel.clone(),
                                sequence: event.packet.sequence,
                                height: QueryHeight::Specific(query_height),
                            },
                            IncludeProof::Yes,
                        )
                        .map_err(LinkError::relayer)?;
                    (value, proof, packet_commitment(&event.packet))
                }
                IbcEvent::WriteAcknowledgement(event) => {
                    if self.write_ack_event_handled(event, &checks)? {
                        if !cardano_source && self.unordered_channel() {
                            continue;
                        }
                        return Ok(None);
                    }
                    let (value, proof) = self
                        .src_chain()
                        .query_packet_acknowledgement(
                            QueryPacketAcknowledgementRequest {
                                port_id: event.packet.destination_port.clone(),
                                channel_id: event.packet.destination_channel.clone(),
                                sequence: event.packet.sequence,
                                height: QueryHeight::Specific(query_height),
                            },
                            IncludeProof::Yes,
                        )
                        .map_err(LinkError::relayer)?;
                    // The Cardano gateway returns the acknowledgement bytes.
                    // Cosmos returns the stored commitment to those bytes.
                    let expected = if cardano_source {
                        event.ack.clone()
                    } else {
                        Sha256::digest(&event.ack).to_vec()
                    };
                    (value, proof, expected)
                }
                _ => return Ok(None),
            };
            // A height that covers an event may still have no leaf, for example
            // after commitment deletion or a rollback. Never relabel an old proof.
            let Some(proof) = proof.filter(|_| value == expected) else {
                return Ok(None);
            };
            let proofs = Proofs::new(
                CommitmentProofBytes::try_from(proof).map_err(|error| {
                    LinkError::relayer(crate::error::Error::malformed_proof(error))
                })?,
                None,
                None,
                None,
                None,
                rebuilt.client_update_height(self)?,
            )
            .map_err(|error| LinkError::relayer(crate::error::Error::malformed_proof(error)))?;
            let signer = self.dst_signer()?;
            let msg = match &transit.event_with_height.event {
                IbcEvent::SendPacket(event) => {
                    MsgRecvPacket::new(event.packet.clone(), proofs, signer).to_any()
                }
                IbcEvent::WriteAcknowledgement(event) => MsgAcknowledgement::new(
                    event.packet.clone(),
                    event.ack.clone().into(),
                    proofs,
                    signer,
                )
                .to_any(),
                _ => unreachable!(),
            };
            rebuilt.batch.push(TransitMessage {
                event_with_height: transit.event_with_height.clone(),
                msg,
            });
        }
        Ok((!rebuilt.batch.is_empty()).then_some(rebuilt))
    }

    /// Give the Cardano adapter all compatible ready ACKs in one request. It
    /// chooses independent lane pairs using the pinned signing policy.
    pub(super) fn pack_cardano_acknowledgements(
        &self,
        operations: VecDeque<OperationalData>,
    ) -> VecDeque<OperationalData> {
        if !self.unordered_channel()
            || !matches!(self.dst_chain().config(), Ok(ChainConfig::Cardano(_)))
        {
            return operations;
        }
        let mut packed: VecDeque<OperationalData> = VecDeque::new();
        for operation in operations {
            if successful_acknowledgements(&operation) {
                if let Some(group) = packed.iter_mut().find(|group| {
                    group.proofs_height == operation.proofs_height
                        && successful_acknowledgements(group)
                }) {
                    group.batch.extend(operation.batch);
                    continue;
                }
            }
            packed.push_back(operation);
        }
        packed
    }
}

pub(super) fn eligible(operation: &OperationalData) -> bool {
    operation.target == OperationalDataTarget::Destination
        && !operation.batch.is_empty()
        && operation.batch.iter().all(|transit| {
            matches!(
                transit.event_with_height.event,
                IbcEvent::SendPacket(_) | IbcEvent::WriteAcknowledgement(_)
            )
        })
}

fn required_query_height(operation: &OperationalData) -> Option<Height> {
    operation
        .batch
        .iter()
        .map(|transit| transit.event_with_height.height)
        .max()
}

fn successful_acknowledgements(operation: &OperationalData) -> bool {
    eligible(operation)
        && operation.batch.iter().all(|transit| {
            matches!(&transit.event_with_height.event,
                IbcEvent::WriteAcknowledgement(event) if event.ack == b"{\"result\":\"AQ==\"}")
        })
}

fn packet_commitment(packet: &Packet) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(packet.timeout_timestamp.nanoseconds().to_be_bytes());
    let height = packet.timeout_height.commitment_revision_number();
    hash.update(height.to_be_bytes());
    hash.update(
        packet
            .timeout_height
            .commitment_revision_height()
            .to_be_bytes(),
    );
    hash.update(Sha256::digest(&packet.data));
    hash.finalize().to_vec()
}

#[cfg(test)]
#[path = "cardano_proofs_test.rs"]
mod tests;
