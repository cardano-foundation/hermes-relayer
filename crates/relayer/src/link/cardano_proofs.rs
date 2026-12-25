//! Rebuild packet proofs at consensus heights retained by the counterparty.
use super::*;

use ibc_relayer_types::core::ics23_commitment::commitment::CommitmentProofBytes;
use ibc_relayer_types::proofs::Proofs;
use sha2::{Digest, Sha256};

use crate::chain::requests::QueryPacketAcknowledgementRequest;

// These reads are common to all candidates within one preparation pass.
// Nothing is carried over to the next pass or trusted at submission time.
struct ProofSnapshot {
    destination: ChainStatus,
    signer: Signer,
    checks: PacketChecks,
    cardano_source: bool,
}

impl<ChainA: ChainHandle, ChainB: ChainHandle> RelayPath<ChainA, ChainB> {
    /// Start the next receive's confirmation window while the previous batch
    /// is busy. The hint never supplies the proof or bypasses packet checks.
    pub(super) fn prepare_receive_root(
        &mut self,
        event: IbcEventWithHeight,
    ) -> Result<(), LinkError> {
        let IbcEvent::SendPacket(ref send) = event.event else {
            return Ok(());
        };
        self.refresh_channel_route()?;
        if !self.preserve_packet_origin() || !self.channel.connection_delay.is_zero() {
            return Ok(());
        }
        let client = self.restore_dst_client();
        let (state, _) = client.validated_client_state().map_err(LinkError::client)?;
        if state.latest_height().revision_number() != event.height.revision_number()
            || state.latest_height() > event.height
        {
            return Ok(());
        }
        let destination = self
            .dst_chain()
            .query_application_status()
            .map_err(|e| LinkError::query(self.dst_chain().id(), e))?;
        if send
            .packet
            .timed_out(&destination.timestamp, destination.height)
            || !check_ics20_fields_size(
                &send.packet.data,
                self.max_memo_size,
                self.max_receiver_size,
            )
            || self.channel_closed(QueryHeight::Specific(destination.height))?
            || self
                .query_unreceived(vec![send.packet.sequence])?
                .is_empty()
        {
            return Ok(());
        }
        let tip = self.src_latest_height()?;
        if tip < event.height || tip.revision_number() != event.height.revision_number() {
            return Ok(());
        }
        let header = tip.max(event.height.increment());
        let (leaf, _) = self
            .src_chain()
            .query_packet_commitment(
                QueryPacketCommitmentRequest {
                    port_id: self.src_port_id().clone(),
                    channel_id: self.src_channel_id().clone(),
                    sequence: send.packet.sequence,
                    height: QueryHeight::Specific(tip),
                },
                IncludeProof::No,
            )
            .map_err(LinkError::relayer)?;
        if leaf != packet_commitment(&send.packet)
            || client
                .in_flight_update_heights()
                .iter()
                .any(|h| *h > event.height)
        {
            return Ok(());
        }
        info!(%header, "preparing Cardano client update for a queued receive");
        client
            .wait_and_build_update_client_for_proof(header)
            .map_err(LinkError::client)?;
        Ok(())
    }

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
        let snapshot = ProofSnapshot {
            destination,
            signer: self.dst_signer()?,
            checks: self
                .packet_checks(operation.batch.iter().map(|m| &m.event_with_height), None)?,
            cardano_source: !cosmos_source,
        };
        for header in retained {
            let height = if cosmos_source {
                let Ok(query) = header.decrement() else {
                    continue;
                };
                query
            } else {
                header
            };
            match self.reprove_cardano_operation(operation, height, &snapshot) {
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
                    if eligible(&op) && !op.conn_delay_needed() {
                        let (covered, newer): (Vec<_>, Vec<_>) = op
                            .batch
                            .into_iter()
                            .partition(|msg| msg.event_with_height.height < *header);
                        op.batch = covered;
                        if !op.batch.is_empty() {
                            split.push_back(op.clone());
                        }
                        op.batch = newer;
                    }
                    if !op.batch.is_empty() {
                        split.push_back(op);
                    }
                }
                *operations = split;
            }
        }
        let unordered_packets = self.unordered_channel()
            && operations
                .iter()
                .all(|op| eligible(op) && !op.conn_delay_needed());
        let Ok(checks) = self.packet_checks(
            operations
                .iter()
                .filter(|op| eligible(op))
                .flat_map(|op| op.batch.iter().map(|m| &m.event_with_height)),
            None,
        ) else {
            return;
        };
        let Ok(signer) = self.dst_signer() else {
            return;
        };
        let snapshot = ProofSnapshot {
            destination,
            signer,
            checks,
            cardano_source: false,
        };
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
        let mut accepted = BTreeSet::new();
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
                match self.reprove_cardano_operation(operation, query_height, &snapshot) {
                    Ok(Some(rebuilt)) => {
                        debug!(from = %operation.proofs_height, to = %query_height,
                            retained, "reusing Cardano packet proof height");
                        *operation = rebuilt;
                        selected[index] = true;
                        if retained {
                            accepted.insert(query_height);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => debug!(%error, %query_height,
                        "keeping original packet proofs after reuse failed"),
                }
            }
        }
        if unordered_packets && !accepted.is_empty() {
            operations
                .make_contiguous()
                .sort_by_key(|op| !accepted.contains(&op.proofs_height));
        }
    }

    /// Another channel may have started a higher update while we were
    /// fetching proofs. Let the next pass rebuild against that root. A lock
    /// only signals work in progress and cannot authorize packet submission.
    pub(super) fn newer_update_pending(&self, operation: &OperationalData) -> bool {
        if !self.unordered_channel() || !eligible(operation) || operation.conn_delay_needed() {
            return false;
        }
        let client = self.restore_dst_client();
        let target = operation.proofs_height.increment();
        client
            .in_flight_update_heights()
            .into_iter()
            .any(|h| h.revision_number() == target.revision_number() && h > target)
            && client
                .retained_proof_heights(target, target)
                .is_ok_and(|v| v.is_empty())
    }

    /// A pending update can take minutes. Never spend the acknowledgement
    /// turn waiting on it when another packet has an accepted root. This one
    /// height listing only affects priority. Assembly still checks the client,
    /// trusting period and exact proof height before submission.
    pub(super) fn select_cardano_packet(
        &mut self,
        queue: &mut VecDeque<OperationalData>,
    ) -> Option<OperationalData> {
        let first = queue.front()?.proofs_height;
        let client = self.restore_dst_client();
        let pending = client.in_flight_update_heights();
        if pending.is_empty() && queue.iter().all(|op| op.proofs_height == first) {
            return next_packet(queue, &mut self.receive_streak);
        }
        let Ok(heights) = client.fetch_consensus_state_heights() else {
            return next_packet(queue, &mut self.receive_streak);
        };
        let retained: BTreeSet<_> = heights.into_iter().collect();
        let covered = |op: &OperationalData| retained.contains(&op.proofs_height.increment());
        let any_covered = queue.iter().any(covered);
        let (mut ready, mut waiting): (VecDeque<_>, VecDeque<_>) =
            queue.drain(..).partition(|op| {
                let target = op.proofs_height.increment();
                covered(op)
                    || !eligible(op)
                    || (!any_covered
                        && !pending.iter().any(|h| {
                            h.revision_number() == target.revision_number() && *h > target
                        }))
            });
        let selected = next_packet(&mut ready, &mut self.receive_streak);
        ready.append(&mut waiting);
        *queue = ready;
        selected
    }

    fn reprove_cardano_operation(
        &self,
        operation: &OperationalData,
        query_height: Height,
        snapshot: &ProofSnapshot,
    ) -> Result<Option<OperationalData>, LinkError> {
        let mut rebuilt = operation.clone();
        rebuilt.proofs_height = query_height;
        let cardano_source = snapshot.cardano_source;
        let destination = &snapshot.destination;
        let checks = &snapshot.checks;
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
        let header = if cardano_source {
            query_height
        } else {
            query_height.increment()
        };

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
                    if self.write_ack_event_handled(event, checks)? {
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
                header,
            )
            .map_err(|error| LinkError::relayer(crate::error::Error::malformed_proof(error)))?;
            let signer = snapshot.signer.clone();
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
        // A large acknowledgement batch can occupy the sole writer for many
        // blocks. Within this snapshot serve receives sharing its proof first.
        if self.channel.connection_delay.is_zero() {
            for group in packed
                .make_contiguous()
                .chunk_by_mut(|a, b| a.proofs_height == b.proofs_height)
            {
                if group
                    .iter()
                    .all(|op| eligible(op) && !op.conn_delay_needed())
                {
                    group.sort_by_key(successful_acknowledgements);
                }
            }
        }
        packed
    }
}

// Keep consecutive receives on the same proof together until the next
// possible change of priority. The endpoint still builds, checks and signs
// each receive separately. Always yield after one acknowledgement pair.
pub(super) fn next_packet(
    ready: &mut VecDeque<OperationalData>,
    receive_streak: &mut usize,
) -> Option<OperationalData> {
    const MAX_RECEIVES: usize = 4;
    let receive = |op: &OperationalData| {
        eligible(op)
            && op
                .batch
                .iter()
                .all(|msg| matches!(msg.event_with_height.event, IbcEvent::SendPacket(_)))
    };
    let prefix = ready.iter().take_while(|op| {
        !op.conn_delay_needed() && (receive(op) || successful_acknowledgements(op))
    });
    let ack = prefix.clone().position(successful_acknowledgements);
    let recv = prefix.clone().position(receive);
    let index = if *receive_streak >= MAX_RECEIVES {
        ack.or(recv)
    } else {
        recv.or(ack)
    }
    .unwrap_or(0);
    let mut next = ready.remove(index)?;
    let size = if Some(index) == recv {
        let limit = if ack.is_some() {
            MAX_RECEIVES - *receive_streak
        } else {
            MAX_RECEIVES
        };
        // An acknowledgement can arrive while these receives are being
        // submitted. Count them even when the queue has no acknowledgement yet.
        *receive_streak = (*receive_streak + next.batch.len().min(limit)).min(MAX_RECEIVES);
        limit
    } else if Some(index) == ack {
        *receive_streak = 0;
        2
    } else {
        return Some(next);
    };
    if next.batch.len() > size {
        let remaining = next.batch.split_off(size);
        let mut rest = next.clone();
        rest.batch = remaining;
        ready.insert(index, rest);
    }
    Some(next)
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
