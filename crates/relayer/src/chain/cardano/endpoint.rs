//! Cardano ChainEndpoint implementation for Hermes
//!
//! This module implements the ChainEndpoint trait required by Hermes for custom chain support.

use super::config::CardanoConfig;
use super::gateway_client::{
    BuiltIbcTx, BuiltIbcTxKind, GatewayClient, TxSubmitResponse, UnsignedTx,
    MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH,
};
use super::generated::ibc::core::types::v1::{QueryBlockResultsResponse, QueryBlockSearchResponse};
use super::intent_executor::{ExecutorPolicy, PendingBatches};
use super::signing_key_pair::CardanoSigningKeyPair;
use super::signing_policy::{
    SigningIntent, SigningPolicyLimits, TendermintSessionAction, TransactionSigningPolicy,
    ValidatedTendermintSessionAction,
};
use super::transaction_evaluator::{
    validate_key_only_transaction, BatchStatus, OgmiosTransactionEvaluator,
};
use super::utxo_resolver::{
    transaction_consumes_output_from, KupoInputResolver, TrustedUtxoOverlay,
};

use ibc_relayer_types::clients::ics08_cardano_probabilistic::misbehaviour::Misbehaviour as ProbabilisticMisbehaviour;

use crate::account::Balance;
use crate::chain::client::ClientSettings;
use crate::chain::cosmos::version::Specs as CosmosSpecs;
use crate::chain::endpoint::{ChainEndpoint, ChainStatus, HealthCheck, HostStateHeartbeatOutcome};
use crate::chain::handle::Subscription;
use crate::chain::requests::{
    CrossChainQueryRequest, IncludeProof, QueryChannelClientStateRequest, QueryChannelRequest,
    QueryChannelsRequest, QueryClientConnectionsRequest, QueryClientStateRequest,
    QueryClientStatesRequest, QueryConnectionChannelsRequest, QueryConnectionRequest,
    QueryConnectionsRequest, QueryConsensusStateHeightsRequest, QueryConsensusStateRequest,
    QueryHeight, QueryHostConsensusStateRequest, QueryNextSequenceReceiveRequest,
    QueryPacketAcknowledgementRequest, QueryPacketAcknowledgementsRequest,
    QueryPacketCommitmentRequest, QueryPacketCommitmentsRequest, QueryPacketDelayRequest,
    QueryPacketEventDataRequest, QueryPacketReceiptRequest, QueryTxRequest,
    QueryUnreceivedAcksRequest, QueryUnreceivedPacketsRequest, QueryUpgradedClientStateRequest,
    QueryUpgradedConsensusStateRequest,
};
use crate::chain::tracking::TrackedMsgs;
use crate::chain::version::Specs;
use crate::client_state::{AnyClientState, IdentifiedAnyClientState};
use crate::config::{ChainConfig, Error as ConfigError};
use crate::consensus_state::AnyConsensusState;
use crate::denom::DenomTrace;
use crate::error::Error;
use crate::event::IbcEventWithHeight;
use crate::keyring::KeyRing;
use crate::misbehaviour::{AnyMisbehaviour, MisbehaviourEvidence};
use ibc_proto::ibc::core::channel::v1::{
    QueryNextSequenceReceiveResponse, QueryPacketAcknowledgementResponse,
    QueryPacketCommitmentResponse, QueryPacketReceiptResponse,
};
use ibc_relayer_types::core::ics02_client::events::UpdateClient;
use ibc_relayer_types::core::ics02_client::header::{AnyHeader, Header as IbcHeader};
use ibc_relayer_types::core::ics03_connection::connection::{
    ConnectionEnd, IdentifiedConnectionEnd,
};
use ibc_relayer_types::core::ics04_channel::channel::{
    ChannelEnd, IdentifiedChannelEnd, State as ChannelState, UpgradeState,
};
use ibc_relayer_types::core::ics04_channel::packet::{PacketMsgType, Sequence};
use ibc_relayer_types::core::ics04_channel::upgrade::{ErrorReceipt, Upgrade};
use ibc_relayer_types::core::ics23_commitment::commitment::{
    CommitmentPrefix, CommitmentProofBytes,
};
use ibc_relayer_types::core::ics23_commitment::merkle::MerkleProof;
use ibc_relayer_types::core::ics24_host::identifier::{
    ChainId, ChannelId, ClientId, ConnectionId, PortId,
};
use ibc_relayer_types::proofs::Proofs;
use ibc_relayer_types::signer::Signer;
use ibc_relayer_types::Height as ICSHeight;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tendermint_rpc::endpoint::broadcast::tx_sync::Response as TxResponse;
use tokio::runtime::Runtime as TokioRuntime;

const MAX_TENDERMINT_UPDATE_STEPS: usize = 100;
const MAX_TENDERMINT_UPDATE_REBUILD_PHASES: usize = 3;
const MAX_TENDERMINT_UPDATE_TOTAL_TRANSACTIONS: usize = 300;

struct PolicyValidatedSignedTransaction {
    transaction: super::signer::SignedTransaction,
    staged_action: Option<ValidatedTendermintSessionAction>,
}

#[derive(Clone, Copy)]
enum SubmissionMode {
    Commit,
    CheckTx,
}

impl SubmissionMode {
    async fn confirmation_height<F, Fut>(
        self,
        response: &TxSubmitResponse,
        intent: &SigningIntent,
        wait_for_acceptance: F,
    ) -> Result<ICSHeight, Error>
    where
        F: FnOnce(ICSHeight) -> Fut,
        Fut: std::future::Future<Output = Result<ICSHeight, Error>>,
    {
        let included = response.height.ok_or_else(|| {
            Error::send_tx(format!("No inclusion height for {}", response.tx_hash))
        })?;
        tracing::info!(
            "Transaction submitted: {} at height {}",
            response.tx_hash,
            included
        );
        // Receives and successful acknowledgements can build on included lane
        // state. Proof queries still require an accepted Cardano height.
        let inclusion_suffices = match self {
            Self::Commit => intent.uses_packet_lanes(),
            Self::CheckTx => {
                intent.is_transfer_receive() || intent.is_successful_transfer_acknowledgement()
            }
        };
        if inclusion_suffices {
            return Ok(included);
        }
        let accepted = wait_for_acceptance(included).await?;
        if accepted != included {
            tracing::info!(
                "Transaction {} inclusion height {} is now certified at {}",
                response.tx_hash,
                included,
                accepted
            );
        }
        Ok(accepted)
    }
}

/// Cardano light block (placeholder)
#[derive(Debug, Clone)]
pub struct CardanoLightBlock {
    pub header: Option<AnyHeader>,
    pub height: ICSHeight,
    pub host_state_nft_policy_id: Vec<u8>,
    pub host_state_nft_token_name: Vec<u8>,
}

// CardanoSigningKeyPair is now defined in signing_key_pair.rs
// From<CardanoSigningKeyPair> for AnySigningKeyPair is implemented in ibc-relayer/src/keyring/any_signing_key_pair.rs

/// Cardano ChainEndpoint implementation
pub struct CardanoChainEndpoint {
    config: CardanoConfig,
    rt: Arc<TokioRuntime>,
    gateway_client: GatewayClient,
    witness_gateway_client: Option<GatewayClient>,
    signing_policy: TransactionSigningPolicy,
    input_resolver: KupoInputResolver,
    transaction_evaluator: OgmiosTransactionEvaluator,
    keyring: KeyRing<CardanoSigningKeyPair>,
    signer_address: String,
    event_source_cmd: Option<crate::event::source::TxEventSourceCmd>,
    stop_intent_executor: Arc<AtomicBool>,
    intent_executor_policy: ExecutorPolicy,
    pending_new_client_consensus_states: Mutex<HashMap<u64, AnyConsensusState>>,
    pending_executor_batches: PendingBatches,
    mithril_stake_polls: super::mithril_stake::MithrilStakePolls,
}

impl Drop for CardanoChainEndpoint {
    fn drop(&mut self) {
        self.stop_intent_executor.store(true, Ordering::Relaxed);
    }
}

fn gateway_query_height(query_height: QueryHeight) -> Option<ICSHeight> {
    match query_height {
        QueryHeight::Latest => None,
        QueryHeight::Specific(height) => Some(height),
    }
}

async fn packet_acknowledgements_from_gateway(
    gateway: &GatewayClient,
    request: QueryPacketAcknowledgementsRequest,
) -> Result<(Vec<Sequence>, ICSHeight), Error> {
    // Query packet acknowledgements from Gateway
    let response_bytes = gateway
        .query_packet_acknowledgements(
            request.port_id.as_ref(),
            request.channel_id.as_ref(),
            request
                .packet_commitment_sequences
                .iter()
                .map(|sequence| (*sequence).into())
                .collect(),
            request.pagination,
        )
        .await
        .map_err(|e| Error::query(format!("Failed to query packet acknowledgements: {}", e)))?;

    // Decode the response
    use ibc_proto::ibc::core::channel::v1::QueryPacketAcknowledgementsResponse;
    use prost::Message;

    let response =
        QueryPacketAcknowledgementsResponse::decode(&response_bytes[..]).map_err(|e| {
            Error::query(format!(
                "Failed to decode packet acknowledgements response: {}",
                e
            ))
        })?;

    // Extract sequences from acknowledgements
    let sequences: Vec<Sequence> = response
        .acknowledgements
        .iter()
        .map(|ack| Sequence::from(ack.sequence))
        .collect();

    // Extract height from response
    let height = response
        .height
        .ok_or_else(|| Error::query("No height in packet acknowledgements response".to_string()))?;

    let ics_height = ICSHeight::new(height.revision_number, height.revision_height)
        .map_err(|e| Error::query(format!("Invalid height: {}", e)))?;

    Ok((sequences, ics_height))
}

fn assert_gateway_proof_height(
    context: &str,
    response_proof_height: Option<ibc_proto::ibc::core::client::v1::Height>,
    expected_height: Option<ICSHeight>,
) -> Result<(), Error> {
    let Some(expected_height) = expected_height else {
        return Ok(());
    };

    let proof_height = response_proof_height.ok_or_else(|| {
        Error::query(format!(
            "Gateway {context} response missing proof_height for requested height {expected_height}"
        ))
    })?;

    if proof_height.revision_number != expected_height.revision_number()
        || proof_height.revision_height != expected_height.revision_height()
    {
        return Err(Error::query(format!(
            "Gateway {context} proof height mismatch: requested {}, got {}-{}",
            expected_height, proof_height.revision_number, proof_height.revision_height
        )));
    }

    Ok(())
}

fn assert_submitted_tx_hash(expected: &str, actual: &str) -> Result<(), Error> {
    if !expected.eq_ignore_ascii_case(actual) {
        return Err(Error::send_tx(format!(
            "transaction hash mismatch: Hermes signed {expected}, service reported {actual}"
        )));
    }
    Ok(())
}

fn next_tendermint_update_step(
    kind: BuiltIbcTxKind,
    completed_steps: usize,
) -> Result<Option<usize>, Error> {
    if kind != BuiltIbcTxKind::LegacyTendermintUpdateStep {
        return Ok(None);
    }

    if completed_steps >= MAX_TENDERMINT_UPDATE_STEPS {
        return Err(Error::send_tx(format!(
            "Tendermint client update exceeded the strict limit of {MAX_TENDERMINT_UPDATE_STEPS} intermediate transactions; the Gateway did not return a final unmarked transaction"
        )));
    }

    Ok(Some(completed_steps + 1))
}

fn ensure_intermediate_has_no_events(response: &TxSubmitResponse) -> Result<(), Error> {
    if !response.events.is_empty() {
        return Err(Error::send_tx(format!(
            "Tree-neutral Tendermint transaction {} produced {} IBC events; staged session transactions must not produce IBC events",
            response.tx_hash,
            response.events.len()
        )));
    }
    // A submit-only response intentionally has no inclusion height. Do not
    // synthesize one or require confirmation for intermediate chain links.
    Ok(())
}

fn ensure_tendermint_phase_budget(
    kind: BuiltIbcTxKind,
    rebuild_after_submission: bool,
    completed_rebuild_phases: usize,
    completed_transactions: usize,
    phase_transactions: usize,
) -> Result<(), Error> {
    if kind == BuiltIbcTxKind::TendermintUpdateChain
        && phase_transactions > MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH
    {
        return Err(Error::send_tx(format!(
            "Tendermint update phase exceeds the strict limit of {} transactions",
            MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH
        )));
    }
    if kind == BuiltIbcTxKind::TendermintUpdateChain
        && phase_transactions
            > MAX_TENDERMINT_UPDATE_TOTAL_TRANSACTIONS.saturating_sub(completed_transactions)
    {
        return Err(Error::send_tx(format!(
            "Tendermint update phases exceed the strict total limit of {MAX_TENDERMINT_UPDATE_TOTAL_TRANSACTIONS} transactions"
        )));
    }
    if kind == BuiltIbcTxKind::TendermintUpdateChain
        && rebuild_after_submission
        && completed_rebuild_phases >= MAX_TENDERMINT_UPDATE_REBUILD_PHASES
    {
        return Err(Error::send_tx(format!(
            "Tendermint update exceeded the strict limit of {MAX_TENDERMINT_UPDATE_REBUILD_PHASES} confirmed rebuild phases"
        )));
    }
    Ok(())
}

fn ensure_tendermint_phase_actions(
    kind: BuiltIbcTxKind,
    rebuild_after_submission: bool,
    actions: &[ValidatedTendermintSessionAction],
) -> Result<(), Error> {
    match kind {
        BuiltIbcTxKind::ReceiveNoop | BuiltIbcTxKind::AcknowledgementNoop => {
            return Err(Error::send_tx(
                "A packet no-op cannot authorize a client update".into(),
            ));
        }
        BuiltIbcTxKind::Singleton => {
            if !actions.is_empty() {
                return Err(Error::send_tx(
                    "singleton transaction unexpectedly used staged Tendermint authorization"
                        .to_string(),
                ));
            }
        }
        BuiltIbcTxKind::LegacyTendermintUpdateStep => {
            if actions.len() != 1 || actions[0].action.is_finalization() {
                return Err(Error::send_tx(
                    "legacy Tendermint update marker must contain one tree-neutral staged transaction"
                        .to_string(),
                ));
            }
        }
        BuiltIbcTxKind::TendermintUpdateChain if !rebuild_after_submission => {
            if actions.len() != 1 || !actions[0].action.is_finalization() {
                return Err(Error::send_tx(
                    "final Tendermint update phase must contain exactly one finalization transaction"
                        .to_string(),
                ));
            }
        }
        BuiltIbcTxKind::TendermintUpdateChain => {
            let mut initialized = false;
            let mut advancing = false;
            let mut active_token_name: Option<&[u8]> = None;
            for action in actions {
                match action.action {
                    TendermintSessionAction::Cancel if !initialized && !advancing => {}
                    TendermintSessionAction::Initialize if !initialized && !advancing => {
                        initialized = true;
                        active_token_name = Some(&action.token_name);
                    }
                    TendermintSessionAction::Advance => {
                        if active_token_name
                            .is_some_and(|expected| expected != action.token_name.as_slice())
                        {
                            return Err(Error::send_tx(
                                "Tendermint verification links use different session NFTs"
                                    .to_string(),
                            ));
                        }
                        active_token_name = Some(&action.token_name);
                        advancing = true;
                    }
                    TendermintSessionAction::Cancel => {
                        return Err(Error::send_tx(
                            "Tendermint session cancellation must precede initialization and verification"
                                .to_string(),
                        ));
                    }
                    TendermintSessionAction::Initialize => {
                        return Err(Error::send_tx(
                            "Tendermint update phase contains more than one initialization or initializes after verification"
                                .to_string(),
                        ));
                    }
                    TendermintSessionAction::Finalize
                    | TendermintSessionAction::FinalizeMisbehaviour => {
                        return Err(Error::send_tx(
                            "tree-neutral Tendermint update phase contains a finalization transaction"
                                .to_string(),
                        ));
                    }
                }
            }
            if actions.is_empty() {
                return Err(Error::send_tx(
                    "tree-neutral Tendermint update phase contains no transactions".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn should_rebuild_after_submission(
    kind: BuiltIbcTxKind,
    rebuild_after_submission: bool,
    final_response: &TxSubmitResponse,
) -> Result<bool, Error> {
    if !rebuild_after_submission {
        return Ok(false);
    }
    if kind != BuiltIbcTxKind::TendermintUpdateChain {
        return Err(Error::send_tx(
            "Gateway requested rebuild after a non-chain transaction".to_string(),
        ));
    }
    ensure_intermediate_has_no_events(final_response)?;
    Ok(true)
}

fn ensure_completed_tendermint_chain_has_update_event(
    staged_update_started: bool,
    final_response: &TxSubmitResponse,
) -> Result<(), Error> {
    if staged_update_started
        && !final_response.events.iter().any(|event| {
            matches!(
                event.event_type.as_str(),
                "update_client" | "client_misbehaviour"
            )
        })
    {
        return Err(Error::send_tx(format!(
            "Final Tendermint update transaction {} returned no update_client event or client_misbehaviour event",
            final_response.tx_hash
        )));
    }

    Ok(())
}
fn validate_trace_registry_prelude(
    requested: bool,
    _message_type_url: &str,
    _kind: BuiltIbcTxKind,
    _transaction_count: usize,
    _rebuild_after_submission: bool,
    _already_completed: bool,
) -> Result<(), Error> {
    if requested {
        return Err(Error::send_tx(
            "Voucher registration must be paid for separately by the registrant".to_string(),
        ));
    }
    Ok(())
}

fn expected_upgrade_absence(
    message: &str,
    port_id: &str,
    channel_id: &str,
    height: Option<ICSHeight>,
) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(message) else {
        return false;
    };
    let error = &value["error"];
    error["code"] == "CHANNEL_UPGRADE_NOT_FOUND"
        && error["details"]["port_id"] == port_id
        && error["details"]["channel_id"] == channel_id
        && height.is_some_and(|height| {
            height.revision_number() == 0
                && error["details"]["proof_height"].as_str()
                    == Some(height.revision_height().to_string().as_str())
        })
}

fn upgrade_query_present(
    response: Result<ibc_proto::ibc::core::channel::v1::QueryUpgradeResponse, super::error::Error>,
    port_id: &str,
    channel_id: &str,
    height: Option<ICSHeight>,
) -> Result<bool, Error> {
    match response {
        Ok(response) => {
            assert_gateway_proof_height("query_upgrade", response.proof_height, height)?;
            if response.upgrade.is_none() || response.proof.is_empty() {
                return Err(Error::query(
                    "Gateway returned a missing or stale channel upgrade".to_string(),
                ));
            }
            let upgrade = response.upgrade.expect("checked above");
            ibc_relayer_types::core::ics04_channel::upgrade::Upgrade::try_from(upgrade).map_err(
                |error| Error::query(format!("Malformed Gateway channel upgrade: {error}")),
            )?;
            Ok(true)
        }
        Err(super::error::Error::GatewayStatus {
            code: tonic::Code::NotFound,
            message,
        }) if expected_upgrade_absence(&message, port_id, channel_id, height) => Ok(false),
        Err(error) => Err(Error::query(format!(
            "Cannot determine channel upgrade state: {error}"
        ))),
    }
}

impl CardanoChainEndpoint {
    /// The Gateway reports a channel with an upgrade in progress as OPEN, like
    /// ibc-go. As for Cosmos chains, Hermes treats it as upgrading when an
    /// upgrade exists. Only transfer channels can upgrade on Cardano.
    async fn mark_upgrading(
        &self,
        port_id: &str,
        channel_id: &str,
        height: Option<ICSHeight>,
        channel: &mut ChannelEnd,
    ) -> Result<(), Error> {
        if port_id != "transfer" || !channel.is_open() {
            return Ok(());
        }
        if height.is_none() {
            return Err(Error::query(
                "Cannot discover channel upgrade state without a channel snapshot height"
                    .to_string(),
            ));
        }
        let response = self
            .gateway_client
            .query_upgrade(port_id, channel_id, height)
            .await;
        if upgrade_query_present(response, port_id, channel_id, height)? {
            channel.state = ChannelState::Open(UpgradeState::Upgrading);
        }
        Ok(())
    }

    async fn resolve_signing_intent_denom(&self, intent: &mut SigningIntent) -> Result<(), Error> {
        let Some(hash) = intent.unresolved_ibc_denom_hash().map(str::to_owned) else {
            return Ok(());
        };

        let resolved = self
            .gateway_client
            .query_denom(&hash)
            .await
            .map_err(|error| {
                Error::send_tx(format!(
                    "Failed to resolve ICS-20 denomination ibc/{hash}: {error}"
                ))
            })?;
        intent
            .resolve_ibc_denom(&resolved.full_denom())
            .map_err(|error| {
                Error::send_tx(format!(
                    "Failed to verify ICS-20 denomination ibc/{hash}: {error}"
                ))
            })
    }

    /// Sign a transaction using the keyring (private helper method)
    async fn sign_transaction_helper(
        &self,
        unsigned_cbor_hex: &str,
        intent: &SigningIntent,
        overlay: &TrustedUtxoOverlay,
    ) -> Result<PolicyValidatedSignedTransaction, Error> {
        use super::signer;

        // Convert hex to bytes
        let unsigned_tx_bytes = hex::decode(unsigned_cbor_hex)
            .map_err(|e| Error::send_tx(format!("Failed to decode unsigned tx hex: {}", e)))?;

        // Resolve values and independently evaluate the exact candidate before
        // loading private key material. Neither trust decision depends on the
        // Gateway that built the transaction.
        let (mut resolved_inputs, _) = tokio::try_join!(
            async {
                self.input_resolver
                    .resolve_unsigned_transaction_with_overlay(&unsigned_tx_bytes, overlay)
                    .await
                    .map_err(|error| {
                        Error::send_tx(format!(
                            "Failed trusted UTxO resolution before signing: {error}"
                        ))
                    })
            },
            async {
                if intent.is_transfer_admission() {
                    Ok(Vec::new())
                } else {
                    self.transaction_evaluator
                        .evaluate_unsigned_transaction_with_overlay(&unsigned_tx_bytes, overlay)
                        .await
                        .map_err(|error| {
                            Error::send_tx(format!(
                                "Failed trusted phase-2 evaluation before signing: {error}"
                            ))
                        })
                }
            }
        )?;
        if intent.is_compaction() {
            let (references, clock) = tokio::try_join!(
                async {
                    if intent.is_funded_compaction() {
                        self.input_resolver
                            .compaction_references(&unsigned_tx_bytes)
                            .await
                    } else {
                        Ok(Default::default())
                    }
                },
                self.transaction_evaluator.compaction_clock()
            )
            .map_err(|e| Error::send_tx(e.to_string()))?;
            resolved_inputs.references = references;
            resolved_inputs.compaction_clock = Some(clock);
        }
        if intent.is_transfer_admission() {
            validate_key_only_transaction(&unsigned_tx_bytes, &resolved_inputs).map_err(
                |error| Error::send_tx(format!("Invalid key-only user intent: {error}")),
            )?;
        }

        let staged_action = if intent.is_staged_tendermint() {
            Some(
                self.signing_policy
                    .staged_tendermint_action(&unsigned_tx_bytes, &resolved_inputs)
                    .map_err(|error| {
                        Error::send_tx(format!(
                            "Failed to classify staged Tendermint transaction: {error}"
                        ))
                    })?,
            )
        } else {
            None
        };

        // Get signing key from keyring
        let key = self
            .keyring
            .get_key(&self.config.key_name)
            .map_err(Error::key_base)?;

        let cardano_keyring = key
            .get_cardano_keyring()
            .map_err(|e| Error::send_tx(format!("Failed to get CardanoKeyring: {}", e)))?;

        // Sign the transaction
        let signed_tx = signer::sign_transaction(
            &unsigned_tx_bytes,
            &cardano_keyring,
            &self.signer_address,
            &self.signing_policy,
            intent,
            &resolved_inputs,
        )
        .map_err(|e| Error::send_tx(format!("Failed to sign transaction: {}", e)))?;

        Ok(PolicyValidatedSignedTransaction {
            transaction: signed_tx,
            staged_action,
        })
    }

    /// Submit the exact signed envelope through trusted Ogmios, then give the
    /// Gateway only its body hash so it can verify inclusion and finalize the
    /// matching pending IBC state update.
    async fn submit_and_observe_signed_transaction(
        &self,
        signed_tx: &super::signer::SignedTransaction,
    ) -> Result<TxSubmitResponse, Error> {
        self.submit_signed_transaction(signed_tx, false).await?;
        self.observe_signed_transaction(signed_tx, false).await
    }

    async fn observe_signed_transaction(
        &self,
        signed_tx: &super::signer::SignedTransaction,
        allow_untracked: bool,
    ) -> Result<TxSubmitResponse, Error> {
        let response = self
            .gateway_client
            .observe_tx(&signed_tx.tx_hash, allow_untracked)
            .await
            .map_err(|error| {
                Error::send_tx(format!(
                    "Gateway could not verify and finalize transaction {}: {error}",
                    signed_tx.tx_hash
                ))
            })?;
        assert_submitted_tx_hash(&signed_tx.tx_hash, &response.tx_hash)?;
        if response.height.is_none() {
            return Err(Error::send_tx(format!(
                "Gateway finalized transaction {} without a confirmed inclusion height",
                signed_tx.tx_hash
            )));
        }
        Ok(response)
    }

    async fn sign_submit_until_included(
        &self,
        unsigned_tx: &super::gateway_client::UnsignedTx,
        intent: &SigningIntent,
    ) -> Result<(TxSubmitResponse, ICSHeight), Error> {
        let signed = self
            .sign_transaction_helper(
                &unsigned_tx.cbor_hex,
                intent,
                &TrustedUtxoOverlay::default(),
            )
            .await?;
        self.submit_signed_transaction(&signed.transaction, false)
            .await?;
        let response = self
            .observe_signed_transaction(&signed.transaction, true)
            .await?;
        let height = response
            .height
            .ok_or_else(|| Error::send_tx("Missing inclusion height".into()))?;
        Ok((response, height))
    }

    async fn complete_funded_intent(
        &self,
        original: &SigningIntent,
        port: &str,
        channel: &str,
        hash: &str,
    ) -> Result<TxSubmitResponse, Error> {
        let mut last_error = String::new();
        // Rebuild from included state after a competing spend or rollback. Never
        // create another funded intent here, because its inclusion may be ambiguous.
        for _ in 0..32 {
            let result = async {
                let built = self
                    .gateway_client
                    .build_packet_batch(&self.signer_address, port, channel, hash)
                    .await
                    .map_err(|e| Error::send_tx(e.to_string()))?;
                match built.stage.as_str() {
                    "included" => {
                        if built.included_tx_hash.is_empty() {
                            return Err(Error::send_tx("Missing consuming transaction".into()));
                        }
                        let response = self
                            .gateway_client
                            .observe_tx(&built.included_tx_hash, true)
                            .await
                            .map_err(|e| Error::send_tx(e.to_string()))?;
                        assert_submitted_tx_hash(&built.included_tx_hash, &response.tx_hash)?;
                        Ok(Some(response))
                    }
                    "initialize" | "send" | "compact" => {
                        let mut intent = SigningIntent::packet_batch(
                            original,
                            hash,
                            built.stage == "initialize",
                        )
                        .map_err(|e| Error::send_tx(e.to_string()))?;
                        if built.stage == "compact" {
                            intent = intent
                                .compaction()
                                .map_err(|e| Error::send_tx(e.to_string()))?;
                        }
                        let unsigned = super::gateway_client::UnsignedTx::from_packet_batch(&built)
                            .map_err(|error| Error::send_tx(error.to_string()))?;
                        let (response, _) =
                            self.sign_submit_until_included(&unsigned, &intent).await?;
                        Ok(if built.stage == "send" {
                            Some(response)
                        } else {
                            None
                        })
                    }
                    stage => Err(Error::send_tx(format!(
                        "Funded intent cannot advance in stage {stage}"
                    ))),
                }
            }
            .await;
            match result {
                Ok(Some(response)) => return Ok(response),
                Ok(None) => continue,
                Err(error) => last_error = error.to_string(),
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        Err(Error::send_tx(format!("Funded intent {hash} remains pending. Resume this intent rather than funding it again: {last_error}")))
    }

    async fn submit_signed_transaction(
        &self,
        signed_tx: &super::signer::SignedTransaction,
        has_prior_dependency: bool,
    ) -> Result<(), Error> {
        let submitted_hash = self
            .transaction_evaluator
            .submit_signed_transaction_with_prior_dependency(&signed_tx.cbor, has_prior_dependency)
            .await
            .map_err(|error| {
                Error::send_tx(format!(
                    "Failed to submit exact signed transaction through trusted Ogmios: {error}"
                ))
            })?;
        assert_submitted_tx_hash(&signed_tx.tx_hash, &submitted_hash)?;
        Ok(())
    }

    /// The input slice is work already available in this submission request.
    /// Never wait for another packet to form an acknowledgement batch.
    async fn submit_ready_ibc_message(
        &self,
        messages: &mut [ibc_proto::google::protobuf::Any],
        mode: SubmissionMode,
    ) -> Result<Option<(usize, TxSubmitResponse, ICSHeight)>, Error> {
        if let Some((partner, intent)) = self.signing_policy.ready_acknowledgement_batch(
            messages,
            &self.signer_address,
            self.config.network_id,
        ) {
            messages[1..=partner].rotate_right(1);
            use prost::Message;
            let request = super::generated::ibc::core::channel::v1::MsgAcknowledgement::decode(
                messages[0].value.as_slice(),
            )
            .map_err(|error| Error::send_tx(error.to_string()))?;
            let packet = request
                .packet
                .ok_or_else(|| Error::send_tx("missing packet".into()))?;
            let built = self
                .gateway_client
                .build_acknowledgement_batch(
                    &self.signer_address,
                    &packet.source_port,
                    &packet.source_channel,
                    messages[..2]
                        .iter()
                        .map(|message| message.value.clone())
                        .collect(),
                )
                .await;
            if let Ok(batch) = built {
                if batch.stage == "acknowledge" {
                    let unsigned = UnsignedTx::from_packet_batch(&batch)
                        .map_err(|error| Error::send_tx(error.to_string()))?;
                    // A policy rejection or an ambiguous broadcast propagates.
                    // Only a failed Gateway build can fall back to singletons.
                    let (response, _) = self.sign_submit_until_included(&unsigned, &intent).await?;
                    let height = mode
                        .confirmation_height(&response, &intent, |h| {
                            self.wait_for_gateway_accepted_height(h)
                        })
                        .await?;
                    return Ok(Some((2, response, height)));
                }
            }
            // Build failure is pre-broadcast. Older Gateways and transactions
            // beyond their limits keep the existing singleton path.
        }
        let message = messages
            .first()
            .ok_or_else(|| Error::send_tx("empty ready batch".into()))?;
        let Some((response, intent)) = self
            .submit_ibc_message_until_final(&message.type_url, &message.value)
            .await?
        else {
            return Ok(None);
        };
        let height = mode
            .confirmation_height(&response, &intent, |h| {
                self.wait_for_gateway_accepted_height(h)
            })
            .await?;
        Ok(Some((1, response, height)))
    }

    /// Submit one logical IBC message. A staged Tendermint update may return
    /// multiple bounded transaction phases. Every candidate is validated and
    /// submitted through trusted local services. The Gateway receives only the
    /// final body hash needed to observe and finalize the phase.
    async fn submit_ibc_message_until_final(
        &self,
        message_type_url: &str,
        message_value: &[u8],
    ) -> Result<Option<(TxSubmitResponse, SigningIntent)>, Error> {
        let expected_signer = self.get_signer()?.to_string();
        let mut direct_signing_intent = SigningIntent::ibc(
            message_type_url,
            message_value,
            &expected_signer,
            self.config.network_id,
        )
        .map_err(|error| Error::send_tx(format!("Failed to authorize signing intent: {error}")))?;
        self.resolve_signing_intent_denom(&mut direct_signing_intent)
            .await?;

        if direct_signing_intent.uses_packet_lanes() {
            let Some(included) = submit_packet_with_maintenance(
                &direct_signing_intent,
                || {
                    self.gateway_client
                        .build_ibc_tx(message_type_url, message_value.to_vec())
                },
                |unsigned, intent| async move {
                    self.sign_submit_until_included(&unsigned, &intent)
                        .await
                        .map(|(response, _)| response)
                },
            )
            .await?
            else {
                return Ok(None);
            };
            if message_type_url == "/ibc.applications.transfer.v1.MsgTransfer" {
                let request: ibc_proto::ibc::applications::transfer::v1::MsgTransfer =
                    prost::Message::decode(message_value)
                        .map_err(|e| Error::send_tx(e.to_string()))?;
                let completed = self
                    .complete_funded_intent(
                        &direct_signing_intent,
                        &request.source_port,
                        &request.source_channel,
                        &included.tx_hash,
                    )
                    .await?;
                return Ok(Some((completed, direct_signing_intent)));
            }
            return Ok(Some((included, direct_signing_intent)));
        }

        let mut completed_steps = 0usize;
        let mut completed_chain_transactions = 0usize;
        let mut completed_rebuild_phases = 0usize;
        let mut staged_update_started = false;
        let mut trace_registry_prelude_completed = false;

        loop {
            let built = self
                .gateway_client
                .build_ibc_tx(message_type_url, message_value.to_vec())
                .await
                .map_err(|e| {
                    if completed_steps == 0 {
                        Error::send_tx(format!("Failed to build transaction: {e}"))
                    } else {
                        Error::send_tx(format!(
                            "Failed to build transaction after {completed_steps} completed Tendermint update steps: {e}"
                        ))
                    }
                })?;

            let trace_registry_prelude = built
                .transactions
                .iter()
                .any(|transaction| transaction.description.starts_with("TraceRegistryPrelude "));
            validate_trace_registry_prelude(
                trace_registry_prelude,
                message_type_url,
                built.kind,
                built.transactions.len(),
                built.rebuild_after_submission,
                trace_registry_prelude_completed,
            )?;

            ensure_tendermint_phase_budget(
                built.kind,
                built.rebuild_after_submission,
                completed_rebuild_phases,
                completed_chain_transactions,
                built.transactions.len(),
            )?;

            let legacy_step_number = next_tendermint_update_step(built.kind, completed_steps)?;
            let total = built.transactions.len();
            if total == 0 {
                return Err(Error::send_tx(
                    "Gateway returned an empty transaction set".to_string(),
                ));
            }

            if built.kind != BuiltIbcTxKind::Singleton {
                staged_update_started = true;
            }

            let staged_signing_intent = if built.kind == BuiltIbcTxKind::Singleton {
                None
            } else {
                Some(
                    SigningIntent::staged_tendermint_update(
                        message_type_url,
                        message_value,
                        &expected_signer,
                        self.config.network_id,
                    )
                    .map_err(|error| {
                        Error::send_tx(format!(
                            "Failed to authorize staged Tendermint signing intent: {error}"
                        ))
                    })?,
                )
            };
            let prelude_signing_intent = if trace_registry_prelude {
                Some(
                    SigningIntent::trace_registry_prelude(
                        message_value,
                        &expected_signer,
                        self.config.network_id,
                    )
                    .map_err(|error| {
                        Error::send_tx(format!(
                            "Failed to authorize trace-registry prelude: {error}"
                        ))
                    })?,
                )
            } else {
                None
            };
            let phase_signing_intent = prelude_signing_intent
                .as_ref()
                .or(staged_signing_intent.as_ref())
                .unwrap_or(&direct_signing_intent);

            let mut overlay = TrustedUtxoOverlay::new();
            let mut signed_transactions: Vec<super::signer::SignedTransaction> =
                Vec::with_capacity(total);
            let mut staged_actions = Vec::with_capacity(total);
            for (index, transaction) in built.transactions.iter().enumerate() {
                tracing::debug!("Built unsigned tx: {}", transaction.description);
                let unsigned_tx_bytes = hex::decode(&transaction.cbor_hex).map_err(|error| {
                    Error::send_tx(format!(
                        "Failed to decode transaction {}/{}: {error}",
                        index + 1,
                        total
                    ))
                })?;
                if let Some(previous) = signed_transactions.last() {
                    if !transaction_consumes_output_from(&unsigned_tx_bytes, &previous.tx_hash)
                        .map_err(|error| {
                            Error::send_tx(format!(
                                "Failed to verify dependency for transaction {}/{}: {error}",
                                index + 1,
                                total
                            ))
                        })?
                    {
                        return Err(Error::send_tx(format!(
                            "Transaction {}/{} does not consume an output of the immediately preceding transaction",
                            index + 1,
                            total
                        )));
                    }
                }
                let validated = self
                    .sign_transaction_helper(&transaction.cbor_hex, phase_signing_intent, &overlay)
                    .await?;
                overlay
                    .extend_from_validated_transaction(
                        &unsigned_tx_bytes,
                        &validated.transaction.tx_hash,
                    )
                    .map_err(|error| {
                        Error::send_tx(format!(
                            "Failed to extend trusted UTxO overlay after transaction {}/{}: {error}",
                            index + 1,
                            total
                        ))
                    })?;
                if let Some(action) = validated.staged_action {
                    staged_actions.push(action);
                }
                signed_transactions.push(validated.transaction);
            }

            ensure_tendermint_phase_actions(
                built.kind,
                built.rebuild_after_submission,
                &staged_actions,
            )?;

            for (index, signed_tx) in signed_transactions.iter().enumerate() {
                self.submit_signed_transaction(signed_tx, index > 0).await?;
                tracing::info!(
                    "Trusted node accepted transaction {}/{} ({})",
                    index + 1,
                    total,
                    signed_tx.tx_hash
                );
            }

            let final_signed_transaction = signed_transactions.last().ok_or_else(|| {
                Error::send_tx("Gateway transaction set had no final transaction".to_string())
            })?;
            let final_response = self
                .observe_signed_transaction(final_signed_transaction, trace_registry_prelude)
                .await?;
            let included_height = final_response.height.ok_or_else(|| {
                Error::send_tx(format!(
                    "No height in final transaction response for {}",
                    final_response.tx_hash
                ))
            })?;
            tracing::info!(
                "Observed final transaction {} at height {} after {} intermediates",
                final_response.tx_hash,
                included_height,
                total - 1
            );

            if trace_registry_prelude {
                ensure_intermediate_has_no_events(&final_response)?;
                self.wait_for_gateway_accepted_height(included_height)
                    .await?;
                trace_registry_prelude_completed = true;
                continue;
            }

            if let Some(step_number) = legacy_step_number {
                ensure_intermediate_has_no_events(&final_response)?;
                completed_steps = step_number;
                tracing::info!(
                    "Confirmed legacy Tendermint update step {}/{} as transaction {}; rebuilding the original message",
                    completed_steps,
                    MAX_TENDERMINT_UPDATE_STEPS,
                    final_response.tx_hash
                );
                continue;
            }

            if built.kind == BuiltIbcTxKind::TendermintUpdateChain {
                completed_chain_transactions += total;
            }
            if should_rebuild_after_submission(
                built.kind,
                built.rebuild_after_submission,
                &final_response,
            )? {
                completed_rebuild_phases += 1;
                tracing::info!(
                    "Confirmed tree-neutral Tendermint phase boundary ({} total submitted transactions across {} phases); rebuilding the original MsgUpdateClient",
                    completed_chain_transactions,
                    completed_rebuild_phases
                );
                continue;
            }

            ensure_completed_tendermint_chain_has_update_event(
                staged_update_started,
                &final_response,
            )?;

            return Ok(Some((final_response, direct_signing_intent)));
        }
    }

    async fn execute_pending_intents(&self, stop: &AtomicBool) {
        use ibc_proto::ibc::core::channel::v1::QueryChannelsResponse;
        use prost::Message;
        self.intent_executor_policy
            .run(
                self.config.packet_executor_concurrency,
                || async {
                    let bytes = tokio::time::timeout(std::time::Duration::from_secs(210), self.gateway_client.query_channels())
                        .await.map_err(|_| Error::query("Gateway channel discovery timed out".into()))?
                        .map_err(|error| Error::query(error.to_string()))?;
                    QueryChannelsResponse::decode(bytes.as_slice())
                        .map(|response| response.channels)
                        .map_err(|error| Error::query(error.to_string()))
                },
                |channel| async move {
                    tokio::time::timeout(std::time::Duration::from_secs(240), self.execute_channel_batch(&channel))
                        .await.map_err(|_| Error::send_tx(format!("Funded batch attempt timed out on {channel}, retaining any signed transaction for reconciliation")))?
                },
                |channel, error| tracing::warn!(?channel, %error, "Funded request executor will retry"),
                || stop.load(Ordering::Relaxed),
            )
            .await;
    }

    async fn reconcile_executor_batch(
        &self,
        channel: &str,
        signed: &super::signer::SignedTransaction,
    ) -> Result<bool, Error> {
        match self
            .transaction_evaluator
            .batch_status(&signed.cbor, |input, slot, tx| {
                let guard = self.signing_policy.shared_batch_guard(tx, &input);
                self.input_resolver.competing_batch_spend(
                    input,
                    &self.signer_address,
                    guard,
                    &signed.tx_hash,
                    slot,
                )
            })
            .await
        {
            Ok(BatchStatus::Rebuild) => {
                tracing::info!(%channel, tx_hash = %signed.tx_hash, "Expired funded batch was not included and can be rebuilt");
                return Ok(false);
            }
            Ok(BatchStatus::Live) => {
                if let Err(error) = self.submit_signed_transaction(signed, false).await {
                    tracing::warn!(%channel, tx_hash = %signed.tx_hash, %error,
                        "Reconciling funded batch after submission error");
                }
            }
            Ok(BatchStatus::ObserveOnly) => {}
            Err(error) => tracing::warn!(%channel, tx_hash = %signed.tx_hash, %error,
                "Unable to prove batch expiry, retaining signed bytes and reconciling inclusion"),
        }
        let response = self.observe_signed_transaction(signed, true).await?;
        tracing::info!(%channel, tx_hash = %response.tx_hash, "Funded request batch included");
        Ok(true)
    }

    async fn execute_channel_batch(&self, channel: &str) -> Result<bool, Error> {
        self.pending_executor_batches
            .execute(
                channel,
                || self.build_executor_batch(channel),
                |signed| async move { self.reconcile_executor_batch(channel, &signed).await },
            )
            .await
    }

    async fn build_executor_batch(
        &self,
        channel: &str,
    ) -> Result<Option<super::signer::SignedTransaction>, Error> {
        // The Gateway reserves spending and collateral inputs across builds.
        // Busy shared inputs fail this channel and enter its existing backoff.
        let batch = self
            .gateway_client
            .build_packet_batch(&self.signer_address, "transfer", channel, "")
            .await
            .map_err(|error| Error::send_tx(error.to_string()))?;
        if batch.stage == "idle" {
            return Ok(None);
        }
        if !matches!(batch.stage.as_str(), "send" | "initialize" | "compact") {
            return Err(Error::send_tx("unexpected executor batch stage".into()));
        }
        let hash = batch
            .intent_tx_hashes
            .first()
            .ok_or_else(|| Error::send_tx("batch has no funded request".into()))?;
        let mut intent =
            SigningIntent::funded_batch("transfer", channel, hash, batch.stage == "initialize")
                .map_err(|error| Error::send_tx(error.to_string()))?;
        if batch.stage == "compact" {
            intent = intent
                .compaction()
                .map_err(|e| Error::send_tx(e.to_string()))?;
        }
        let unsigned = super::gateway_client::UnsignedTx::from_packet_batch(&batch)
            .map_err(|error| Error::send_tx(error.to_string()))?;
        tracing::info!(%channel, stage = %batch.stage,
            intents = batch.intent_tx_hashes.len(), "Executing funded request batch");
        let signed = self
            .sign_transaction_helper(&unsigned.cbor_hex, &intent, &TrustedUtxoOverlay::default())
            .await?
            .transaction;
        Ok(Some(signed))
    }

    fn spawn_intent_executor(&self) -> Result<(), Error> {
        if !self.intent_executor_policy.enabled() {
            return Ok(());
        }
        // Use the configured relayer signer and the same pinned script, fee,
        // collateral and trusted-node evaluation policy as ordinary relay work.
        let mut executor =
            Self::bootstrap(ChainConfig::Cardano(self.config.clone()), self.rt.clone())?;
        executor.intent_executor_policy = self.intent_executor_policy.clone();
        let stop = self.stop_intent_executor.clone();
        std::thread::spawn(move || {
            executor
                .rt
                .block_on(executor.execute_pending_intents(&stop));
        });
        Ok(())
    }

    /// Initialize the event source for monitoring Cardano chain events
    fn init_event_source(&mut self) -> Result<crate::event::source::TxEventSourceCmd, Error> {
        use super::event_source::CardanoEventSource;
        use std::thread;
        use std::time::Duration;

        tracing::info!("Initializing Cardano event source with polling");

        // Get poll interval from config (default 5 seconds)
        let poll_interval = self
            .config
            .event_poll_interval
            .unwrap_or_else(|| Duration::from_secs(5));

        let (event_source, monitor_tx) = CardanoEventSource::new(
            self.config.id.clone(),
            self.gateway_client.clone(),
            poll_interval,
            self.config.event_replay_window,
            self.rt.clone(),
        )
        .map_err(Error::event_source)?;

        self.spawn_intent_executor()?;
        thread::spawn(move || event_source.run());

        tracing::info!(
            "Event source initialized, polling every {:?}",
            poll_interval
        );

        Ok(monitor_tx)
    }

    fn query_packet_commitment_response(
        &self,
        port_id: &PortId,
        channel_id: &ChannelId,
        sequence: Sequence,
        height: ICSHeight,
    ) -> Result<QueryPacketCommitmentResponse, Error> {
        self.rt.block_on(async {
            let response_bytes = self
                .gateway_client
                .query_packet_commitment(
                    port_id.as_ref(),
                    channel_id.as_ref(),
                    sequence.into(),
                    Some(height),
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query packet commitment: {}", e)))?;

            prost::Message::decode(&response_bytes[..]).map_err(|e| {
                Error::query(format!(
                    "Failed to decode packet commitment response: {}",
                    e
                ))
            })
        })
    }

    fn query_packet_acknowledgement_response(
        &self,
        port_id: &PortId,
        channel_id: &ChannelId,
        sequence: Sequence,
        height: ICSHeight,
    ) -> Result<QueryPacketAcknowledgementResponse, Error> {
        self.rt.block_on(async {
            let response_bytes = self
                .gateway_client
                .query_packet_acknowledgement(
                    port_id.as_ref(),
                    channel_id.as_ref(),
                    sequence.into(),
                    Some(height),
                )
                .await
                .map_err(|e| {
                    Error::query(format!("Failed to query packet acknowledgement: {}", e))
                })?;

            prost::Message::decode(&response_bytes[..]).map_err(|e| {
                Error::query(format!(
                    "Failed to decode packet acknowledgement response: {}",
                    e
                ))
            })
        })
    }

    fn query_packet_receipt_response(
        &self,
        port_id: &PortId,
        channel_id: &ChannelId,
        sequence: Sequence,
        height: ICSHeight,
    ) -> Result<QueryPacketReceiptResponse, Error> {
        self.rt.block_on(async {
            let response_bytes = self
                .gateway_client
                .query_packet_receipt(
                    port_id.as_ref(),
                    channel_id.as_ref(),
                    sequence.into(),
                    Some(height),
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query packet receipt: {}", e)))?;

            prost::Message::decode(&response_bytes[..]).map_err(|e| {
                Error::query(format!("Failed to decode packet receipt response: {}", e))
            })
        })
    }

    fn query_next_sequence_receive_response(
        &self,
        port_id: &PortId,
        channel_id: &ChannelId,
        height: ICSHeight,
    ) -> Result<QueryNextSequenceReceiveResponse, Error> {
        self.rt.block_on(async {
            let response_bytes = self
                .gateway_client
                .query_next_sequence_receive(port_id.as_ref(), channel_id.as_ref(), Some(height))
                .await
                .map_err(|e| {
                    Error::query(format!("Failed to query next sequence receive: {}", e))
                })?;

            prost::Message::decode(&response_bytes[..]).map_err(|e| {
                Error::query(format!(
                    "Failed to decode next sequence receive response: {}",
                    e
                ))
            })
        })
    }

    /// Wait until the Gateway's "latest height" has caught up to (or passed) a specific
    /// Cardano transaction inclusion height.
    ///
    /// Why this exists:
    /// - After trusted Ogmios submission, the Gateway reports the transaction
    ///   inclusion height from `db-sync`'s `block_no`.
    /// - Separately, for Cardano↔Cosmos IBC, the Cosmos-side light client only accepts
    ///   heuristically accepted Cardano block numbers.
    ///
    /// If Hermes proceeds immediately after inclusion, it may query proofs at a height that the
    /// Cosmos-side client has not yet been updated to, or worse: it may receive proofs that are
    /// valid for a newer on-chain HostState root but are being verified against an older accepted
    /// root. That shows up as "proof does not match ibc_state_root".
    ///
    /// To avoid this class of race, we treat "commit" for Cardano transactions as "included AND
    /// accepted by the Gateway".
    async fn wait_for_gateway_accepted_height(
        &self,
        included_height: ICSHeight,
    ) -> Result<ICSHeight, Error> {
        let poll_interval = self.config.accepted_height_poll_interval;
        let timeout = self.config.accepted_height_timeout;
        let log_interval = self.config.accepted_height_wait_log_interval;
        let start = tokio::time::Instant::now();
        let mut last_logged_elapsed = std::time::Duration::from_secs(0);
        let mut last_latest_height: Option<u64> = None;

        loop {
            let latest = match self.gateway_client.query_latest_height().await {
                Ok(latest) => latest,
                Err(e) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(Error::query(format!(
                            "timed out waiting for Gateway accepted height >= {} because \
                             query_latest_height kept failing: {}",
                            included_height, e,
                        )));
                    }

                    let should_log = elapsed.saturating_sub(last_logged_elapsed) >= log_interval;
                    if should_log {
                        let remaining = timeout.saturating_sub(elapsed);
                        tracing::warn!(
                            "Waiting for Gateway accepted height: latest-height query unavailable \
                             while waiting for >= {}: {}, elapsed={}s, remaining={}s",
                            included_height,
                            e,
                            elapsed.as_secs(),
                            remaining.as_secs(),
                        );
                        last_logged_elapsed = elapsed;
                    }

                    tokio::time::sleep(poll_interval).await;
                    continue;
                }
            };

            if latest.revision_number() != included_height.revision_number() {
                return Err(Error::query(format!(
                    "gateway returned revision_number={} but expected revision_number={}",
                    latest.revision_number(),
                    included_height.revision_number()
                )));
            }

            if latest.revision_height() >= included_height.revision_height() {
                return Ok(latest);
            }

            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return Err(Error::send_tx(format!(
                    "timed out waiting for Gateway-accepted height >= {} (latest={}). \
                     Note: for Cardano, Height.revision_height is a block number, not a slot.",
                    included_height, latest,
                )));
            }

            let latest_height = latest.revision_height();
            let required_height = included_height.revision_height();
            let missing_blocks = required_height.saturating_sub(latest_height);

            let latest_changed = last_latest_height
                .map(|prev| prev != latest_height)
                .unwrap_or(true);
            let should_log =
                latest_changed || elapsed.saturating_sub(last_logged_elapsed) >= log_interval;

            if should_log {
                let remaining = timeout.saturating_sub(elapsed);
                let log_msg = format!(
                    "Waiting for Gateway accepted height: need >= {} (missing {} blocks), have {}, elapsed={}s, remaining={}s",
                    included_height,
                    missing_blocks,
                    latest,
                    elapsed.as_secs(),
                    remaining.as_secs(),
                );

                if remaining <= log_interval {
                    tracing::warn!("{log_msg}");
                } else {
                    tracing::info!("{log_msg}");
                }

                last_logged_elapsed = elapsed;
            }

            last_latest_height = Some(latest_height);
            tokio::time::sleep(poll_interval).await;
        }
    }
}

impl ChainEndpoint for CardanoChainEndpoint {
    type LightBlock = CardanoLightBlock;
    type Header = AnyHeader;
    type ConsensusState = AnyConsensusState;
    type ClientState = AnyClientState;
    type Time = i64; // Unix timestamp
    type SigningKeyPair = CardanoSigningKeyPair;

    fn id(&self) -> &ChainId {
        &self.config.id
    }

    fn config(&self) -> ChainConfig {
        ChainConfig::Cardano(self.config.clone())
    }

    fn set_packet_execution_enabled(&mut self, enabled: bool) {
        self.intent_executor_policy =
            ExecutorPolicy::new(enabled, self.config.packet_filter.channel_policy.clone());
    }

    fn bootstrap(config: ChainConfig, rt: Arc<TokioRuntime>) -> Result<Self, Error> {
        tracing::info!("Bootstrapping Cardano chain endpoint");

        // Extract Cardano-specific config
        let cardano_config: CardanoConfig = match config {
            ChainConfig::Cardano(config) => config,
            _ => {
                tracing::error!("Invalid config type provided to Cardano bootstrap");
                return Err(Error::config(ConfigError::wrong_type()));
            }
        };

        tracing::info!(
            "Initializing Cardano endpoint for chain: {}, gateway: {}",
            cardano_config.id,
            cardano_config.gateway_url
        );

        let bridge_manifest_path =
            cardano_config
                .bridge_manifest_path
                .as_ref()
                .ok_or_else(|| {
                    tracing::error!(
                "Cardano bridge_manifest_path is required to authorize Gateway-built transactions"
            );
                    Error::config(ConfigError::wrong_type())
                })?;
        let signing_policy = TransactionSigningPolicy::load(
            bridge_manifest_path,
            cardano_config.network_id,
            SigningPolicyLimits {
                max_fee_lovelace: cardano_config.max_tx_fee_lovelace,
                max_total_collateral_lovelace: cardano_config.max_total_collateral_lovelace,
                max_tx_size_bytes: cardano_config.max_tx_size_bytes,
                max_external_output_lovelace: cardano_config.max_external_output_lovelace,
                max_total_protocol_output_lovelace: cardano_config
                    .max_total_protocol_output_lovelace,
                max_wallet_lovelace_top_up: cardano_config.max_wallet_lovelace_top_up,
                max_packet_lane_initialization_lovelace: cardano_config
                    .max_packet_lane_initialization_lovelace,
                max_validity_interval_slots: cardano_config.max_validity_interval_slots,
            },
        )
        .map_err(|error| {
            tracing::error!("Failed to initialize Cardano transaction signing policy: {error}");
            Error::config(ConfigError::wrong_type())
        })?;

        let input_resolver = KupoInputResolver::from_config(&cardano_config).map_err(|error| {
            tracing::error!("Failed to initialize trusted Cardano UTxO resolver: {error}");
            Error::config(ConfigError::wrong_type())
        })?;
        let transaction_evaluator = OgmiosTransactionEvaluator::from_config(&cardano_config)
            .map_err(|error| {
                tracing::error!(
                    "Failed to initialize trusted Cardano transaction evaluator: {error}"
                );
                Error::config(ConfigError::wrong_type())
            })?;

        // Initialize Gateway client (async operation, so use rt.block_on)
        let gateway_client = rt
            .block_on(GatewayClient::new_with_security(
                cardano_config.gateway_url.clone(),
                cardano_config.gateway_tls_ca_file.clone(),
                cardano_config.gateway_auth_token_file.clone(),
            ))
            .map_err(|e| {
                tracing::error!("Failed to initialize Gateway client: {}", e);
                Error::config(ConfigError::wrong_type())
            })?;

        tracing::info!("Gateway client initialized successfully");

        let witness_gateway_client =
            if let Some(witness_url) = cardano_config.misbehaviour_witness_gateway_url.as_ref() {
                tracing::info!(
                    "Initializing Cardano misbehaviour witness Gateway: {}",
                    witness_url
                );
                Some(
                    rt.block_on(GatewayClient::new_with_security(
                        witness_url.clone(),
                        cardano_config
                            .misbehaviour_witness_gateway_tls_ca_file
                            .clone(),
                        cardano_config
                            .misbehaviour_witness_gateway_auth_token_file
                            .clone(),
                    ))
                    .map_err(|e| {
                        tracing::error!(
                            "Failed to initialize Cardano misbehaviour witness Gateway: {}",
                            e
                        );
                        Error::config(ConfigError::wrong_type())
                    })?,
                )
            } else {
                tracing::warn!(
                    "Cardano misbehaviour witness Gateway not configured; using primary Gateway. \
                     This only detects local inconsistencies and is not an independent witness."
                );
                None
            };

        // Initialize keyring
        // Note: Cardano uses "addr" as account prefix (similar to how Cosmos uses prefixes)
        let keyring: KeyRing<CardanoSigningKeyPair> = KeyRing::new(
            cardano_config.key_store_type,
            "addr", // Cardano address prefix
            &cardano_config.id,
            &cardano_config.key_store_folder,
        )
        .map_err(Error::key_base)?;

        // Cache only the public address. This avoids cloning or re-deriving secret
        // key material once to authorize the request and again to sign its result.
        let signer_address = {
            let key = keyring
                .get_key(&cardano_config.key_name)
                .map_err(Error::key_base)?;
            let cardano_keyring = key.get_cardano_keyring().map_err(Error::key_base)?;
            cardano_keyring.address(cardano_config.network_id)
        };

        tracing::info!("Keyring initialized successfully");

        let endpoint = Self {
            intent_executor_policy: ExecutorPolicy::new(
                false,
                cardano_config.packet_filter.channel_policy.clone(),
            ),
            config: cardano_config,
            rt,
            gateway_client,
            witness_gateway_client,
            signing_policy,
            input_resolver,
            transaction_evaluator,
            keyring,
            signer_address,
            stop_intent_executor: Arc::new(AtomicBool::new(false)),
            event_source_cmd: None, // Initialized lazily on first subscribe() call
            pending_new_client_consensus_states: Mutex::new(HashMap::new()),
            pending_executor_batches: PendingBatches::default(),
            mithril_stake_polls: Default::default(),
        };

        tracing::info!("Cardano chain endpoint bootstrap complete");
        Ok(endpoint)
    }

    fn shutdown(self) -> Result<(), Error> {
        self.stop_intent_executor.store(true, Ordering::Relaxed);
        tracing::info!("Shutting down Cardano chain endpoint");
        Ok(())
    }

    fn health_check(&mut self) -> Result<HealthCheck, Error> {
        match self.rt.block_on(self.gateway_client.query_latest_height()) {
            Ok(height) => {
                tracing::debug!(
                    "Cardano Gateway latest-height health probe succeeded at {}",
                    height
                );
                Ok(HealthCheck::Healthy)
            }
            Err(latest_height_error) => {
                tracing::warn!(
                    "Gateway latest-height probe failed during Cardano health-check: {}. Latest height is required for Cardano relayer operation.",
                    latest_height_error
                );

                let client_states_result = self
                    .rt
                    .block_on(self.gateway_client.query_clients())
                    .map(|_| ());

                match &client_states_result {
                    Ok(()) => {
                        tracing::warn!(
                            "Cardano Gateway client-states probe succeeded, but endpoint remains unhealthy because latest-height failed."
                        )
                    }
                    Err(client_states_error) => {
                        tracing::warn!(
                            "Cardano Gateway client-states probe also failed during health-check: {}",
                            client_states_error
                        )
                    }
                }

                Ok(HealthCheck::Unhealthy(Box::new(
                    cardano_latest_height_unhealthy_error(
                        &latest_height_error,
                        client_states_result,
                    ),
                )))
            }
        }
    }

    fn subscribe(&mut self) -> Result<Subscription, Error> {
        if self.event_source_cmd.is_none() {
            self.event_source_cmd = Some(self.init_event_source()?);
        }

        let event_source_cmd = self.event_source_cmd.as_ref().ok_or_else(|| {
            Error::event_source(crate::event::source::Error::collect_events_failed(
                "Cardano event source command missing after initialization".to_string(),
            ))
        })?;

        let subscription = event_source_cmd.subscribe().map_err(Error::event_source)?;
        Ok(subscription)
    }

    fn keybase(&self) -> &KeyRing<Self::SigningKeyPair> {
        &self.keyring
    }

    fn keybase_mut(&mut self) -> &mut KeyRing<Self::SigningKeyPair> {
        &mut self.keyring
    }

    fn get_signer(&self) -> Result<Signer, Error> {
        Signer::from_str(&self.signer_address).map_err(|e| {
            Error::key_base(crate::keyring::errors::Error::invalid_mnemonic(
                anyhow::anyhow!("Invalid signer address: {e}"),
            ))
        })
    }

    fn get_key(&self) -> Result<Self::SigningKeyPair, Error> {
        // Get the signing key pair from keyring
        self.keyring
            .get_key(&self.config.key_name)
            .map_err(Error::key_base)
    }

    fn version_specs(&self) -> Result<Specs, Error> {
        // TODO: Return Cardano version info
        // Return empty Cosmos specs for now (Cardano doesn't use Cosmos SDK)
        Ok(Specs::Cosmos(CosmosSpecs {
            cosmos_sdk: None,
            ibc_go: None,
            consensus: None,
        }))
    }

    fn fork_for_packet_submissions(&self) -> Result<Option<Self>, Error> {
        // Do not subscribe this endpoint or start another funded-intent executor.
        Self::bootstrap(ChainConfig::Cardano(self.config.clone()), self.rt.clone()).map(Some)
    }

    fn send_messages_and_wait_commit(
        &mut self,
        mut tracked_msgs: TrackedMsgs,
    ) -> Result<Vec<IbcEventWithHeight>, Error> {
        tracing::info!(
            "send_messages_and_wait_commit: processing {} messages",
            tracked_msgs.msgs.len()
        );

        // Block on async operations using the runtime
        self.rt.block_on(async {
            let mut all_events = Vec::new();
            let mut funded = Vec::new();
            let transfers_only = tracked_msgs
                .msgs
                .iter()
                .all(|msg| msg.type_url == "/ibc.applications.transfer.v1.MsgTransfer");
            // Admit every transfer before waiting for any counterparty evidence.
            for msg in tracked_msgs.msgs.iter().filter(|msg| {
                transfers_only && msg.type_url == "/ibc.applications.transfer.v1.MsgTransfer"
            }) {
                let request: ibc_proto::ibc::applications::transfer::v1::MsgTransfer =
                    prost::Message::decode(msg.value.as_slice())
                        .map_err(|e| Error::send_tx(e.to_string()))?;
                let mut intent = SigningIntent::ibc(
                    &msg.type_url,
                    &msg.value,
                    &self.signer_address,
                    self.config.network_id,
                )
                .map_err(|e| Error::send_tx(e.to_string()))?;
                self.resolve_signing_intent_denom(&mut intent).await?;
                let unsigned = self
                    .gateway_client
                    .build_ibc_tx(&msg.type_url, msg.value.clone())
                    .await
                    .map_err(|e| Error::send_tx(e.to_string()))?;
                let (included, _) = self
                    .sign_submit_until_included(
                        unsigned.transactions.first().ok_or_else(|| {
                            Error::send_tx("Missing funded intent transaction".into())
                        })?,
                        &intent,
                    )
                    .await?;
                funded.push((
                    intent,
                    request.source_port,
                    request.source_channel,
                    included.tx_hash,
                ));
            }
            let mut completed_batches = std::collections::HashSet::new();
            for (intent, port, channel, hash) in funded {
                let response = self
                    .complete_funded_intent(&intent, &port, &channel, &hash)
                    .await?;
                if !completed_batches.insert(response.tx_hash.clone()) {
                    continue;
                }
                let height = response
                    .height
                    .ok_or_else(|| Error::send_tx("Missing batch inclusion height".into()))?;
                let events = response
                    .events
                    .into_iter()
                    .map(|event| super::generated::ibc::cardano::v1::Event {
                        r#type: event.event_type,
                        attributes: event
                            .attributes
                            .into_iter()
                            .map(|(key, value)| {
                                super::generated::ibc::cardano::v1::EventAttribute { key, value }
                            })
                            .collect(),
                    })
                    .collect();
                let events = super::event_parser::parse_events(events, height)
                    .map_err(|e| Error::send_tx(e.to_string()))?;
                all_events.extend(
                    events
                        .into_iter()
                        .map(|event| IbcEventWithHeight::new(event, height)),
                );
            }

            let mut message_index = 0;
            while !transfers_only && message_index < tracked_msgs.msgs.len() {
                tracing::debug!(
                    "Processing message type: {:?}",
                    tracked_msgs.msgs[message_index].type_url
                );

                // Build, sign, and submit. Tendermint header updates repeat this
                // operation while the Gateway returns an intermediate marker.
                let Some((consumed, tx_response, event_height)) = self
                    .submit_ready_ibc_message(
                        &mut tracked_msgs.msgs[message_index..],
                        SubmissionMode::Commit,
                    )
                    .await?
                else {
                    message_index += 1;
                    continue;
                };
                message_index += consumed;

                let tx_hash = tx_response.tx_hash.clone();
                let event_count = tx_response.events.len();

                if event_count == 0 {
                    tracing::warn!("Transaction {} produced no gateway events", tx_hash);
                } else {
                    tracing::info!(
                        "Transaction {} produced {} gateway events",
                        tx_hash,
                        event_count
                    );
                    tracing::debug!(
                        "Gateway events for {}: {:?}",
                        tx_hash,
                        tx_response
                            .events
                            .iter()
                            .map(|event| event.event_type.as_str())
                            .collect::<Vec<_>>()
                    );
                }

                // Log all events for debugging
                for event in &tx_response.events {
                    tracing::debug!(
                        "Gateway event: type={} attributes={:?}",
                        event.event_type,
                        event.attributes
                    );
                }

                // Convert custom IbcEvent to proto Event format for parsing
                let proto_events: Vec<super::generated::ibc::cardano::v1::Event> = tx_response
                    .events
                    .into_iter()
                    .map(|e| super::generated::ibc::cardano::v1::Event {
                        r#type: e.event_type,
                        attributes: e
                            .attributes
                            .into_iter()
                            .map(
                                |(k, v)| super::generated::ibc::cardano::v1::EventAttribute {
                                    key: k,
                                    value: v,
                                },
                            )
                            .collect(),
                    })
                    .collect();

                // Parse Gateway events into Hermes IbcEvent types
                let parsed_events = super::event_parser::parse_events(proto_events, event_height)
                    .map_err(|e| {
                    tracing::warn!(
                        "Failed to parse IBC events from transaction {} at {}: {}",
                        tx_hash,
                        event_height,
                        e
                    );
                    Error::send_tx(format!("Failed to parse events: {}", e))
                })?;

                if parsed_events.is_empty() {
                    tracing::warn!(
                        "Parsed 0 IBC events from transaction {} at {}",
                        tx_hash,
                        event_height
                    );
                } else {
                    tracing::info!(
                        "Parsed {} IBC events from transaction {}",
                        parsed_events.len(),
                        tx_hash
                    );
                }

                // Wrap events with height
                let events_with_height: Vec<IbcEventWithHeight> = parsed_events
                    .into_iter()
                    .map(|event| IbcEventWithHeight::new(event, event_height))
                    .collect();

                // Add parsed events to result
                all_events.extend(events_with_height);
            }

            Ok(all_events)
        })
    }

    fn send_messages_and_wait_check_tx(
        &mut self,
        mut tracked_msgs: TrackedMsgs,
    ) -> Result<Vec<TxResponse>, Error> {
        tracing::info!(
            "send_messages_and_wait_check_tx: processing {} messages",
            tracked_msgs.msgs.len()
        );

        if tracked_msgs.msgs.is_empty() {
            return Ok(vec![]);
        }

        self.rt.block_on(async {
            use bytes::Bytes;
            use tendermint::abci::Code;
            use tendermint::Hash;

            let mut responses = Vec::with_capacity(tracked_msgs.msgs.len());

            let mut message_index = 0;
            while message_index < tracked_msgs.msgs.len() {
                let Some((consumed, tx_response, _)) = self
                    .submit_ready_ibc_message(
                        &mut tracked_msgs.msgs[message_index..],
                        SubmissionMode::CheckTx,
                    )
                    .await
                    .map_err(|error| match error.detail() {
                        // Preserve the inclusion receipts for the successful prefix.
                        // A deferral only describes the next unsigned receive.
                        crate::error::ErrorDetail::CardanoReceiveDeferred(full) => {
                            Error::cardano_receive_deferred(
                                full.reason,
                                full.sequence,
                                std::mem::take(&mut responses),
                            )
                        }
                        _ => error,
                    })?
                else {
                    message_index += 1;
                    continue;
                };
                message_index += consumed;

                let hash = match Hash::from_str(&tx_response.tx_hash.to_ascii_uppercase()) {
                    Ok(h) => h,
                    Err(e) => {
                        tracing::warn!(
                            "failed to parse tx hash `{}` as Tendermint hash: {e}",
                            tx_response.tx_hash
                        );
                        Hash::None
                    }
                };

                responses.push(TxResponse {
                    codespace: String::new(),
                    code: Code::Ok,
                    data: Bytes::new(),
                    log: format!("submitted tx {}", tx_response.tx_hash),
                    hash,
                });
            }

            Ok(responses)
        })
    }

    fn submit_host_state_heartbeat(&mut self) -> Result<HostStateHeartbeatOutcome, Error> {
        let signer = self.get_signer()?.to_string();
        let signing_intent = SigningIntent::heartbeat(&signer, &signer, self.config.network_id)
            .map_err(|error| {
                Error::send_tx(format!(
                    "Failed to authorize heartbeat signing intent: {error}"
                ))
            })?;

        self.rt.block_on(async {
            let build = self
                .gateway_client
                .build_host_state_heartbeat(&signer)
                .await
                .map_err(|e| {
                    Error::send_tx(format!("Failed to build HostState heartbeat: {e}"))
                })?;

            if !build.heartbeat_required {
                return Ok(HostStateHeartbeatOutcome::NotRequired {
                    current_epoch: build.current_epoch,
                    host_state_epoch: build.host_state_epoch,
                    next_check_delay_ms: build.next_check_delay_ms,
                });
            }

            let unsigned_tx = build.unsigned_tx.ok_or_else(|| {
                Error::send_tx(format!(
                    "Gateway requires a HostState heartbeat for epoch {} but returned no unsigned transaction",
                    build.current_epoch
                ))
            })?;
            let overlay = TrustedUtxoOverlay::new();
            let signed_tx = self
                .sign_transaction_helper(&unsigned_tx.cbor_hex, &signing_intent, &overlay)
                .await?;
            let response = self
                .submit_and_observe_signed_transaction(&signed_tx.transaction)
                .await?;

            Ok(HostStateHeartbeatOutcome::Submitted {
                tx_hash: response.tx_hash,
                height: response.height,
                current_epoch: build.current_epoch,
                previous_host_state_epoch: build.host_state_epoch,
                next_check_delay_ms: build.next_check_delay_ms,
            })
        })
    }

    fn verify_header(
        &mut self,
        trusted: ICSHeight,
        target: ICSHeight,
        client_state: &AnyClientState,
    ) -> Result<Self::LightBlock, Error> {
        // Hermes uses `verify_header()` as part of its generic client update workflow.
        //
        // For Tendermint clients, this verifies signatures and header continuity off-chain.
        // For Cardano, we rely on on-chain verification in the Cosmos-side Cardano light client
        // implementation (the chain rejects invalid headers and proofs for the active client type).
        //
        // To keep Hermes functional without coupling it to the full verification stack
        // (which is already implemented in the on-chain client), we treat this as a best-effort
        // fetch + structural validation step:
        // - fetch the Cardano header for `target` from the Gateway
        // - return it as a CardanoLightBlock so the relayer can proceed
        //
        // TODO: Implement optional off-chain verification to avoid broadcasting invalid headers and
        // wasting fees, and to enable richer relayer-side diagnostics.
        if self
            .pending_new_client_consensus_states
            .lock()
            .expect("pending_new_client_consensus_states poisoned")
            .contains_key(&target.revision_height())
        {
            let (host_state_nft_policy_id, host_state_nft_token_name) = match client_state {
                AnyClientState::Probabilistic(state) => (
                    state.host_state_nft_policy_id.clone(),
                    state.host_state_nft_token_name.clone(),
                ),
                _ => {
                    return Err(Error::query(
                        "Cardano verify_header requires a Cardano client state".to_string(),
                    ))
                }
            };

            return Ok(CardanoLightBlock {
                header: None,
                height: target,
                host_state_nft_policy_id,
                host_state_nft_token_name,
            });
        }

        let effective_trusted = normalize_header_query_trusted_height(trusted, target)?;
        tracing::info!(
            "Cardano verify_header querying Gateway header with trusted={} effective_trusted={} target={}",
            trusted,
            effective_trusted,
            target
        );
        let mut header = self
            .rt
            .block_on(self.gateway_client.query_header_for_client(
                effective_trusted,
                target,
                client_state,
            ))
            .map_err(|e| {
                Error::query(format!("failed to query Cardano header from Gateway: {e}"))
            })?;

        bind_probabilistic_pool_metadata(&mut header, client_state)?;

        let (host_state_nft_policy_id, host_state_nft_token_name) = match client_state {
            AnyClientState::Probabilistic(state) => (
                state.host_state_nft_policy_id.clone(),
                state.host_state_nft_token_name.clone(),
            ),
            _ => {
                return Err(Error::query(
                    "Cardano verify_header requires a Cardano client state".to_string(),
                ))
            }
        };

        Ok(CardanoLightBlock {
            header: Some(header),
            height: target,
            host_state_nft_policy_id,
            host_state_nft_token_name,
        })
    }

    fn check_misbehaviour(
        &mut self,
        update: &UpdateClient,
        client_state: &AnyClientState,
        challenge_context: Option<Vec<u8>>,
    ) -> Result<Option<MisbehaviourEvidence>, Error> {
        let Some(submitted_header) = submitted_cardano_update_header(
            update,
            self.config.require_update_event_headers_for_misbehaviour,
        )?
        else {
            return Ok(None);
        };

        let target_height = submitted_header.height();
        let witness_gateway_client = self
            .witness_gateway_client
            .as_ref()
            .unwrap_or(&self.gateway_client);
        if self.witness_gateway_client.is_none() {
            tracing::warn!(
                "Cardano misbehaviour witness Gateway not configured; using primary Gateway for client {} at height {}. \
                 This only detects local inconsistencies and is not an independent witness.",
                update.client_id(),
                target_height
            );
        }

        let witness_header = self.rt.block_on(query_cardano_witness_header(
            witness_gateway_client,
            submitted_header,
            challenge_context,
        ))?;

        cardano_misbehaviour_evidence(update, submitted_header, witness_header, client_state)
    }

    fn query_balance(&self, key_name: Option<&str>, denom: Option<&str>) -> Result<Balance, Error> {
        let denom = denom.unwrap_or("lovelace"); // Cardano's base unit
        let key_name = key_name.unwrap_or(&self.config.key_name);

        Err(Error::query(format!(
            "Cardano balance query is not implemented (key={key_name}, denom={denom}); requires Gateway UTXO/balance query support"
        )))
    }

    fn query_all_balances(&self, key_name: Option<&str>) -> Result<Vec<Balance>, Error> {
        let key_name = key_name.unwrap_or(&self.config.key_name);
        Err(Error::query(format!(
            "Cardano all-balances query is not implemented (key={key_name}); requires Gateway UTXO/balance query support"
        )))
    }

    fn query_denom_trace(&self, hash: String) -> Result<DenomTrace, Error> {
        let resolved = self
            .rt
            .block_on(self.gateway_client.query_denom(&hash))
            .map_err(|error| {
                Error::query(format!(
                    "Gateway failed to resolve ICS-20 denomination {hash}: {error}"
                ))
            })?;

        Ok(DenomTrace {
            path: resolved.path,
            base_denom: resolved.base_denom,
        })
    }

    fn query_commitment_prefix(&self) -> Result<CommitmentPrefix, Error> {
        // Cardano uses "ibc" as commitment prefix
        CommitmentPrefix::try_from(b"ibc".to_vec())
            .map_err(|e| Error::query(format!("invalid commitment prefix for Cardano: {e}")))
    }

    fn build_client_maintenance_header(
        &mut self,
        client_state: &AnyClientState,
    ) -> Result<Option<AnyHeader>, Error> {
        let AnyClientState::Probabilistic(state) = client_state else {
            return Ok(None);
        };
        let header = self
            .rt
            .block_on(self.gateway_client.query_maintenance_header(state))
            .map_err(|error| {
                Error::query(format!("Gateway checkpoint maintenance failed: {error}"))
            })?;
        let Some(mut header) = header else {
            return Ok(None);
        };
        bind_probabilistic_pool_metadata(&mut header, client_state)?;
        Ok(Some(header))
    }

    fn query_mithril_stake_certificates(
        &mut self,
        mithril_epoch: u64,
    ) -> Result<Option<ibc_proto::google::protobuf::Any>, Error> {
        let now = std::time::Instant::now();
        if !self.mithril_stake_polls.due(mithril_epoch, now) {
            return Ok(None);
        }
        let message = self
            .rt
            .block_on(
                self.gateway_client
                    .query_mithril_stake_certificates(mithril_epoch),
            )
            .map_err(|error| {
                Error::query(format!(
                    "Gateway Mithril stake certificates failed: {error}"
                ))
            })?;
        self.mithril_stake_polls
            .record(mithril_epoch, now, message.is_some());
        let Some(message) = message else {
            return Ok(None);
        };
        super::mithril_stake::validate_client_message(message)
            .map(Some)
            .map_err(|error| Error::query(format!("Gateway Mithril stake certificates: {error}")))
    }

    fn query_application_status(&self) -> Result<ChainStatus, Error> {
        self.rt
            .block_on(self.gateway_client.query_application_status())
            .map_err(|error| Error::query(format!("Gateway application status failed: {error}")))
    }

    fn query_clients(
        &self,
        _request: QueryClientStatesRequest,
    ) -> Result<Vec<IdentifiedAnyClientState>, Error> {
        tracing::debug!("Querying all clients");

        // Block on async operation
        self.rt.block_on(async {
            // Query clients from Gateway
            let response_bytes = self.gateway_client
                .query_clients()
                .await
                .map_err(|e| Error::query(format!("Failed to query clients: {}", e)))?;

            // Decode the response
            use prost::Message;
            use ibc_proto::ibc::core::client::v1::QueryClientStatesResponse;

            let response = QueryClientStatesResponse::decode(&response_bytes[..])
                .map_err(|e| Error::query(format!("Failed to decode clients response: {}", e)))?;

            // Convert proto client states to domain types, filtering out unsupported types
            let clients: Vec<IdentifiedAnyClientState> = response
                .client_states
                .into_iter()
                .filter_map(|cs| {
                    IdentifiedAnyClientState::try_from(cs.clone())
                        .map_err(|e| {
                            let (client_type, client_id) = (
                                if let Some(client_state) = &cs.client_state {
                                    client_state.type_url.clone()
                                } else {
                                    "None".to_string()
                                },
                                &cs.client_id
                            );
                            tracing::warn!(
                                "Encountered unsupported client type `{}` while scanning client `{}`, skipping the client",
                                client_type, client_id
                            );
                            tracing::debug!("Failed to parse client state. Error: {}", e);
                        })
                        .ok()
                })
                .collect();

            Ok(clients)
        })
    }

    fn query_client_state(
        &self,
        request: QueryClientStateRequest,
        include_proof: IncludeProof,
    ) -> Result<(AnyClientState, Option<MerkleProof>), Error> {
        tracing::debug!("Querying client state for: {}", request.client_id);
        let gateway_height = gateway_query_height(request.height);

        let response = self
            .rt
            .block_on(self.gateway_client.query_client_state_with_proof(
                request.client_id.as_str(),
                gateway_height,
                include_proof == IncludeProof::Yes,
            ))
            .map_err(|e| {
                tracing::error!("Failed to query client state: {}", e);
                Error::query(format!("Gateway query_client_state failed: {}", e))
            })?;

        assert_gateway_proof_height("query_client_state", response.proof_height, gateway_height)?;

        let client_state_any = response
            .client_state
            .ok_or_else(|| Error::query("No client_state in response".to_string()))?;

        let any_client_state: AnyClientState = AnyClientState::try_from(client_state_any.clone())
            .map_err(|e| {
            Error::query(format!(
                "Failed to decode client state {}: {e}",
                client_state_any.type_url
            ))
        })?;

        let proof = if include_proof == IncludeProof::Yes && !response.proof.is_empty() {
            use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
            use prost::Message;

            let raw_proof = RawMerkleProof::decode(&response.proof[..])
                .map_err(|e| Error::query(format!("Failed to decode proof: {e}")))?;
            Some(MerkleProof::from(raw_proof))
        } else {
            None
        };

        Ok((any_client_state, proof))
    }

    fn query_consensus_state(
        &self,
        request: QueryConsensusStateRequest,
        include_proof: IncludeProof,
    ) -> Result<(AnyConsensusState, Option<MerkleProof>), Error> {
        tracing::debug!(
            "Querying consensus state for client: {} at height: {:?}",
            request.client_id,
            request.consensus_height
        );
        let gateway_height = gateway_query_height(request.query_height);

        let response = self
            .rt
            .block_on(self.gateway_client.query_consensus_state_with_proof(
                request.client_id.as_str(),
                request.consensus_height,
                gateway_height,
                include_proof == IncludeProof::Yes,
            ))
            .map_err(|e| {
                tracing::error!("Failed to query consensus state: {}", e);
                Error::query(format!("Gateway query_consensus_state failed: {}", e))
            })?;

        assert_gateway_proof_height(
            "query_consensus_state",
            response.proof_height,
            gateway_height,
        )?;

        let consensus_state_any = response
            .consensus_state
            .ok_or_else(|| Error::query("No consensus_state in response".to_string()))?;

        let any_consensus_state: AnyConsensusState =
            AnyConsensusState::try_from(consensus_state_any.clone()).map_err(|e| {
                Error::query(format!(
                    "Failed to decode consensus state {}: {e}",
                    consensus_state_any.type_url
                ))
            })?;

        let proof = if include_proof == IncludeProof::Yes && !response.proof.is_empty() {
            use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
            use prost::Message;

            let raw_proof = RawMerkleProof::decode(&response.proof[..])
                .map_err(|e| Error::query(format!("Failed to decode proof: {e}")))?;
            Some(MerkleProof::from(raw_proof))
        } else {
            None
        };

        Ok((any_consensus_state, proof))
    }

    fn query_consensus_state_heights(
        &self,
        request: QueryConsensusStateHeightsRequest,
    ) -> Result<Vec<ICSHeight>, Error> {
        tracing::debug!(
            "Querying consensus state heights for client: {}",
            request.client_id
        );

        self.rt.block_on(async {
            let grpc_request: ibc_proto::ibc::core::client::v1::QueryConsensusStateHeightsRequest =
                request.clone().into();

            let heights_response = self
                .gateway_client
                .query_consensus_state_heights(grpc_request)
                .await;

            let consensus_state_heights = match heights_response {
                Ok(res) => res.consensus_state_heights,
                Err(heights_err) => {
                    // Some chains do not implement `ConsensusStateHeights`; fall back to
                    // `ConsensusStates` and extract the heights.
                    let states_request: ibc_proto::ibc::core::client::v1::QueryConsensusStatesRequest =
                        ibc_proto::ibc::core::client::v1::QueryConsensusStatesRequest {
                            client_id: request.client_id.to_string(),
                            pagination: request.pagination.map(|p| p.into()),
                        };

                    let states = self
                        .gateway_client
                        .query_consensus_states(states_request)
                        .await
                        .map_err(|states_err| {
                            Error::query(format!(
                                "Failed to query consensus state heights ({heights_err}) and fallback consensus states ({states_err})"
                            ))
                        })?;

                    states
                        .consensus_states
                        .into_iter()
                        .filter_map(|cs| cs.height)
                        .collect()
                }
            };

            let mut heights: Vec<_> = consensus_state_heights
                .into_iter()
                .filter_map(|h| {
                    ICSHeight::new(h.revision_number, h.revision_height)
                        .map_err(|e| {
                            tracing::warn!(
                                "Failed to parse consensus state height {}-{}: {}",
                                h.revision_number,
                                h.revision_height,
                                e
                            );
                        })
                        .ok()
                })
                .collect();

            heights.sort_unstable();

            Ok(heights)
        })
    }

    fn query_upgraded_client_state(
        &self,
        _request: QueryUpgradedClientStateRequest,
    ) -> Result<(AnyClientState, MerkleProof), Error> {
        Err(Error::query(
            "Cardano upgraded client state query is not implemented".to_string(),
        ))
    }

    fn query_upgraded_consensus_state(
        &self,
        _request: QueryUpgradedConsensusStateRequest,
    ) -> Result<(AnyConsensusState, MerkleProof), Error> {
        Err(Error::query(
            "Cardano upgraded consensus state query is not implemented".to_string(),
        ))
    }

    fn query_connections(
        &self,
        _request: QueryConnectionsRequest,
    ) -> Result<Vec<IdentifiedConnectionEnd>, Error> {
        tracing::debug!("Querying all connections");

        // Block on async operation
        self.rt.block_on(async {
            // Query connections from Gateway
            let response_bytes = self
                .gateway_client
                .query_connections()
                .await
                .map_err(|e| Error::query(format!("Failed to query connections: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::connection::v1::QueryConnectionsResponse;
            use prost::Message;

            let response = QueryConnectionsResponse::decode(&response_bytes[..]).map_err(|e| {
                Error::query(format!("Failed to decode connections response: {}", e))
            })?;

            // Convert proto connections to domain types, filtering out parsing errors
            let connections: Vec<IdentifiedConnectionEnd> = response
                .connections
                .into_iter()
                .filter_map(|co| {
                    IdentifiedConnectionEnd::try_from(co.clone())
                        .map_err(|e| {
                            tracing::warn!(
                                "Connection with ID {} failed parsing. Error: {}",
                                co.id,
                                e
                            );
                        })
                        .ok()
                })
                .collect();

            Ok(connections)
        })
    }

    fn query_client_connections(
        &self,
        request: QueryClientConnectionsRequest,
    ) -> Result<Vec<ConnectionId>, Error> {
        tracing::debug!("Querying connections for client: {}", request.client_id);

        // Block on async operation
        self.rt.block_on(async {
            // Query client connections from Gateway
            let response_bytes = self
                .gateway_client
                .query_client_connections(&request.client_id.to_string())
                .await
                .map_err(|e| {
                    // If not found, return empty list
                    if e.to_string().contains("NotFound") {
                        return Error::query("Client connections not found".to_string());
                    }
                    Error::query(format!("Failed to query client connections: {}", e))
                })?;

            // Decode the response
            use ibc_proto::ibc::core::connection::v1::QueryClientConnectionsResponse;
            use prost::Message;
            use std::str::FromStr;

            let response =
                QueryClientConnectionsResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode client connections response: {}",
                        e
                    ))
                })?;

            // Parse connection_paths strings into ConnectionId instances
            let connection_ids: Vec<ConnectionId> = response
                .connection_paths
                .iter()
                .filter_map(|id| {
                    ConnectionId::from_str(id)
                        .map_err(|e| {
                            tracing::warn!(
                                "Connection with ID {} failed parsing. Error: {}",
                                id,
                                e
                            );
                        })
                        .ok()
                })
                .collect();

            Ok(connection_ids)
        })
    }

    fn query_connection(
        &self,
        request: QueryConnectionRequest,
        include_proof: IncludeProof,
    ) -> Result<(ConnectionEnd, Option<MerkleProof>), Error> {
        tracing::info!("Querying connection: {:?}", request.connection_id);
        let gateway_height = gateway_query_height(request.height);

        // Block on async operation
        self.rt.block_on(async {
            // Query connection from Gateway
            let response_bytes = self
                .gateway_client
                .query_connection_with_proof(
                    &request.connection_id.to_string(),
                    gateway_height,
                    include_proof == IncludeProof::Yes,
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query connection: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::connection::v1::QueryConnectionResponse;
            use prost::Message;

            let response = QueryConnectionResponse::decode(&response_bytes[..]).map_err(|e| {
                Error::query(format!("Failed to decode connection response: {}", e))
            })?;
            assert_gateway_proof_height("query_connection", response.proof_height, gateway_height)?;

            let connection_end = response
                .connection
                .ok_or_else(|| Error::query("No connection in response".to_string()))?;

            // Convert proto ConnectionEnd to domain ConnectionEnd
            let connection = ConnectionEnd::try_from(connection_end)
                .map_err(|e| Error::query(format!("Failed to parse ConnectionEnd: {}", e)))?;

            // Parse proof if requested
            let proof = if matches!(include_proof, IncludeProof::Yes) {
                if !response.proof.is_empty() {
                    use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
                    let raw_proof = RawMerkleProof::decode(&response.proof[..])
                        .map_err(|e| Error::query(format!("Failed to decode proof: {}", e)))?;
                    Some(MerkleProof::from(raw_proof))
                } else {
                    None
                }
            } else {
                None
            };

            Ok((connection, proof))
        })
    }

    fn query_connection_channels(
        &self,
        request: QueryConnectionChannelsRequest,
    ) -> Result<Vec<IdentifiedChannelEnd>, Error> {
        tracing::debug!(
            "Querying channels for connection: {}",
            request.connection_id
        );

        // Block on async operation
        self.rt.block_on(async {
            // Query connection channels from Gateway
            let response_bytes = self
                .gateway_client
                .query_connection_channels(&request.connection_id.to_string())
                .await
                .map_err(|e| Error::query(format!("Failed to query connection channels: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryConnectionChannelsResponse;
            use prost::Message;

            let response =
                QueryConnectionChannelsResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode connection channels response: {}",
                        e
                    ))
                })?;

            let channel_height = response
                .height
                .and_then(|height| ICSHeight::try_from(height).ok());
            if channel_height.is_none() {
                return Err(Error::query(
                    "Gateway channel listing has no valid snapshot height".to_string(),
                ));
            }
            // Convert proto channels to domain types, filtering out parsing errors
            let channels: Vec<IdentifiedChannelEnd> = response
                .channels
                .into_iter()
                .filter_map(|ch| {
                    IdentifiedChannelEnd::try_from(ch.clone())
                        .map_err(|e| {
                            tracing::warn!(
                                "Channel with port {} and ID {} failed parsing. Error: {}",
                                ch.port_id,
                                ch.channel_id,
                                e
                            );
                        })
                        .ok()
                })
                .collect();
            let mut channels = channels;
            for channel in channels.iter_mut() {
                self.mark_upgrading(
                    channel.port_id.as_ref(),
                    channel.channel_id.as_ref(),
                    channel_height,
                    &mut channel.channel_end,
                )
                .await?;
            }

            Ok(channels)
        })
    }

    fn query_channels(
        &self,
        _request: QueryChannelsRequest,
    ) -> Result<Vec<IdentifiedChannelEnd>, Error> {
        tracing::debug!("Querying all channels");

        // Block on async operation
        self.rt.block_on(async {
            // Query channels from Gateway
            let response_bytes = self
                .gateway_client
                .query_channels()
                .await
                .map_err(|e| Error::query(format!("Failed to query channels: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryChannelsResponse;
            use prost::Message;

            let response = QueryChannelsResponse::decode(&response_bytes[..])
                .map_err(|e| Error::query(format!("Failed to decode channels response: {}", e)))?;

            let channel_height = response
                .height
                .and_then(|height| ICSHeight::try_from(height).ok());
            if channel_height.is_none() {
                return Err(Error::query(
                    "Gateway channel listing has no valid snapshot height".to_string(),
                ));
            }
            // Convert proto channels to domain types, filtering out parsing errors
            let channels: Vec<IdentifiedChannelEnd> = response
                .channels
                .into_iter()
                .filter_map(|ch| {
                    IdentifiedChannelEnd::try_from(ch.clone())
                        .map_err(|e| {
                            tracing::warn!(
                                "Channel with port {} and ID {} failed parsing. Error: {}",
                                ch.port_id,
                                ch.channel_id,
                                e
                            );
                        })
                        .ok()
                })
                .collect();
            let mut channels = channels;
            for channel in channels.iter_mut() {
                self.mark_upgrading(
                    channel.port_id.as_ref(),
                    channel.channel_id.as_ref(),
                    channel_height,
                    &mut channel.channel_end,
                )
                .await?;
            }

            Ok(channels)
        })
    }

    fn query_channel(
        &self,
        request: QueryChannelRequest,
        include_proof: IncludeProof,
    ) -> Result<(ChannelEnd, Option<MerkleProof>), Error> {
        tracing::info!(
            "Querying channel: port={}, channel={}",
            request.port_id,
            request.channel_id
        );
        let gateway_height = gateway_query_height(request.height);

        // Block on async operation
        self.rt.block_on(async {
            // Query channel from Gateway
            let response_bytes = self
                .gateway_client
                .query_channel_with_proof(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    gateway_height,
                    include_proof == IncludeProof::Yes,
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query channel: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryChannelResponse;
            use prost::Message;

            let response = QueryChannelResponse::decode(&response_bytes[..])
                .map_err(|e| Error::query(format!("Failed to decode channel response: {}", e)))?;
            assert_gateway_proof_height("query_channel", response.proof_height, gateway_height)?;

            let channel_height = response
                .proof_height
                .and_then(|height| ICSHeight::try_from(height).ok());
            let channel_proto = response
                .channel
                .ok_or_else(|| Error::query("No channel in response".to_string()))?;

            // Convert proto Channel to domain ChannelEnd
            let mut channel = ChannelEnd::try_from(channel_proto)
                .map_err(|e| Error::query(format!("Failed to parse ChannelEnd: {}", e)))?;
            self.mark_upgrading(
                request.port_id.as_ref(),
                request.channel_id.as_ref(),
                channel_height,
                &mut channel,
            )
            .await?;

            // Parse proof if requested
            let proof = if matches!(include_proof, IncludeProof::Yes) {
                if !response.proof.is_empty() {
                    use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
                    let raw_proof = RawMerkleProof::decode(&response.proof[..])
                        .map_err(|e| Error::query(format!("Failed to decode proof: {}", e)))?;
                    Some(MerkleProof::from(raw_proof))
                } else {
                    None
                }
            } else {
                None
            };

            Ok((channel, proof))
        })
    }

    fn query_channel_client_state(
        &self,
        request: QueryChannelClientStateRequest,
    ) -> Result<Option<IdentifiedAnyClientState>, Error> {
        tracing::debug!(
            "Querying channel client state: port={}, channel={}",
            request.port_id,
            request.channel_id
        );

        self.rt.block_on(async {
            let response_bytes = self
                .gateway_client
                .query_channel_client_state(request.port_id.as_ref(), request.channel_id.as_ref())
                .await
                .map_err(|e| Error::query(format!("Failed to query channel client state: {e}")))?;

            use ibc_proto::ibc::core::channel::v1::QueryChannelClientStateResponse;
            use prost::Message;

            let response =
                QueryChannelClientStateResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode channel client state response: {e}"
                    ))
                })?;

            let identified = response
                .identified_client_state
                .and_then(|ics| IdentifiedAnyClientState::try_from(ics).ok());

            Ok(identified)
        })
    }

    fn query_packet_commitment(
        &self,
        request: QueryPacketCommitmentRequest,
        include_proof: IncludeProof,
    ) -> Result<(Vec<u8>, Option<MerkleProof>), Error> {
        tracing::info!(
            "Querying packet commitment: port={}, channel={}, sequence={}",
            request.port_id,
            request.channel_id,
            request.sequence
        );
        let gateway_height = gateway_query_height(request.height);

        // Block on async operation
        self.rt.block_on(async {
            // Query packet commitment from Gateway
            let response_bytes = self
                .gateway_client
                .query_packet_commitment(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    request.sequence.into(),
                    gateway_height,
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query packet commitment: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryPacketCommitmentResponse;
            use prost::Message;

            let response =
                QueryPacketCommitmentResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode packet commitment response: {}",
                        e
                    ))
                })?;
            assert_gateway_proof_height(
                "query_packet_commitment",
                response.proof_height,
                gateway_height,
            )?;

            // Parse proof if requested
            let proof = if matches!(include_proof, IncludeProof::Yes) {
                if !response.proof.is_empty() {
                    use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
                    let raw_proof = RawMerkleProof::decode(&response.proof[..])
                        .map_err(|e| Error::query(format!("Failed to decode proof: {}", e)))?;
                    Some(MerkleProof::from(raw_proof))
                } else {
                    None
                }
            } else {
                None
            };

            Ok((response.commitment, proof))
        })
    }

    fn query_packet_commitments(
        &self,
        request: QueryPacketCommitmentsRequest,
    ) -> Result<(Vec<Sequence>, ICSHeight), Error> {
        tracing::info!(
            "Querying packet commitments: port={}, channel={}",
            request.port_id,
            request.channel_id
        );

        // Block on async operation
        self.rt.block_on(async {
            // Query packet commitments from Gateway
            let response_bytes = self
                .gateway_client
                .query_packet_commitments(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    request.pagination,
                    gateway_query_height(request.query_height),
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query packet commitments: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryPacketCommitmentsResponse;
            use prost::Message;

            let response =
                QueryPacketCommitmentsResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode packet commitments response: {}",
                        e
                    ))
                })?;

            // Extract sequences from packet_states
            let sequences: Vec<Sequence> = response
                .commitments
                .iter()
                .map(|state| Sequence::from(state.sequence))
                .collect();

            // Extract height from response
            let height = response.height.ok_or_else(|| {
                Error::query("No height in packet commitments response".to_string())
            })?;

            let ics_height = ICSHeight::new(height.revision_number, height.revision_height)
                .map_err(|e| Error::query(format!("Invalid height: {}", e)))?;

            Ok((sequences, ics_height))
        })
    }

    fn query_packet_receipt(
        &self,
        request: QueryPacketReceiptRequest,
        include_proof: IncludeProof,
    ) -> Result<(Vec<u8>, Option<MerkleProof>), Error> {
        tracing::info!(
            "Querying packet receipt: port={}, channel={}, sequence={}",
            request.port_id,
            request.channel_id,
            request.sequence
        );
        let gateway_height = gateway_query_height(request.height);

        // Block on async operation
        self.rt.block_on(async {
            // Query packet receipt from Gateway
            let response_bytes = self
                .gateway_client
                .query_packet_receipt(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    request.sequence.into(),
                    gateway_height,
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query packet receipt: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryPacketReceiptResponse;
            use prost::Message;

            let response =
                QueryPacketReceiptResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!("Failed to decode packet receipt response: {}", e))
                })?;
            assert_gateway_proof_height(
                "query_packet_receipt",
                response.proof_height,
                gateway_height,
            )?;

            // The receipt is a boolean - convert to bytes
            let receipt_bytes = if response.received {
                vec![1u8]
            } else {
                vec![0u8]
            };

            // Parse proof if requested
            let proof = if matches!(include_proof, IncludeProof::Yes) {
                if !response.proof.is_empty() {
                    use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
                    let raw_proof = RawMerkleProof::decode(&response.proof[..])
                        .map_err(|e| Error::query(format!("Failed to decode proof: {}", e)))?;
                    Some(MerkleProof::from(raw_proof))
                } else {
                    None
                }
            } else {
                None
            };

            Ok((receipt_bytes, proof))
        })
    }

    fn query_unreceived_packets(
        &self,
        request: QueryUnreceivedPacketsRequest,
    ) -> Result<Vec<Sequence>, Error> {
        tracing::info!(
            "Querying unreceived packets: port={}, channel={}",
            request.port_id,
            request.channel_id
        );

        // Block on async operation
        self.rt.block_on(async {
            // Query unreceived packets from Gateway
            let response_bytes = self
                .gateway_client
                .query_unreceived_packets(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    request
                        .packet_commitment_sequences
                        .iter()
                        .map(|s| (*s).into())
                        .collect(),
                )
                .await
                .map_err(|e| Error::query(format!("Failed to query unreceived packets: {}", e)))?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryUnreceivedPacketsResponse;
            use prost::Message;

            let response =
                QueryUnreceivedPacketsResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode unreceived packets response: {}",
                        e
                    ))
                })?;

            // Extract sequences from response
            let sequences: Vec<Sequence> = response
                .sequences
                .iter()
                .map(|s| Sequence::from(*s))
                .collect();

            Ok(sequences)
        })
    }

    fn query_packet_acknowledgement(
        &self,
        request: QueryPacketAcknowledgementRequest,
        include_proof: IncludeProof,
    ) -> Result<(Vec<u8>, Option<MerkleProof>), Error> {
        tracing::info!(
            "Querying packet acknowledgement: port={}, channel={}, sequence={}",
            request.port_id,
            request.channel_id,
            request.sequence
        );
        let gateway_height = gateway_query_height(request.height);

        // Block on async operation
        self.rt.block_on(async {
            // Query packet acknowledgement from Gateway
            let response_bytes = self
                .gateway_client
                .query_packet_acknowledgement(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    request.sequence.into(),
                    gateway_height,
                )
                .await
                .map_err(|e| {
                    Error::query(format!("Failed to query packet acknowledgement: {}", e))
                })?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryPacketAcknowledgementResponse;
            use prost::Message;

            let response = QueryPacketAcknowledgementResponse::decode(&response_bytes[..])
                .map_err(|e| {
                    Error::query(format!(
                        "Failed to decode packet acknowledgement response: {}",
                        e
                    ))
                })?;
            assert_gateway_proof_height(
                "query_packet_acknowledgement",
                response.proof_height,
                gateway_height,
            )?;

            // Parse proof if requested
            let proof = if matches!(include_proof, IncludeProof::Yes) {
                if !response.proof.is_empty() {
                    use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
                    let raw_proof = RawMerkleProof::decode(&response.proof[..])
                        .map_err(|e| Error::query(format!("Failed to decode proof: {}", e)))?;
                    Some(MerkleProof::from(raw_proof))
                } else {
                    None
                }
            } else {
                None
            };

            Ok((response.acknowledgement, proof))
        })
    }

    fn query_packet_acknowledgements(
        &self,
        request: QueryPacketAcknowledgementsRequest,
    ) -> Result<(Vec<Sequence>, ICSHeight), Error> {
        self.rt.block_on(packet_acknowledgements_from_gateway(
            &self.gateway_client,
            request,
        ))
    }

    fn query_unreceived_acknowledgements(
        &self,
        request: QueryUnreceivedAcksRequest,
    ) -> Result<Vec<Sequence>, Error> {
        tracing::info!(
            "Querying unreceived acknowledgements: port={}, channel={}",
            request.port_id,
            request.channel_id
        );

        // Block on async operation
        self.rt.block_on(async {
            // Query unreceived acknowledgements from Gateway
            let response_bytes = self
                .gateway_client
                .query_unreceived_acknowledgements(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    request
                        .packet_ack_sequences
                        .iter()
                        .map(|s| (*s).into())
                        .collect(),
                )
                .await
                .map_err(|e| {
                    Error::query(format!(
                        "Failed to query unreceived acknowledgements: {}",
                        e
                    ))
                })?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryUnreceivedAcksResponse;
            use prost::Message;

            let response =
                QueryUnreceivedAcksResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!("Failed to decode unreceived acks response: {}", e))
                })?;

            // Extract sequences from response
            let sequences: Vec<Sequence> = response
                .sequences
                .iter()
                .map(|s| Sequence::from(*s))
                .collect();

            Ok(sequences)
        })
    }

    fn query_next_sequence_receive(
        &self,
        request: QueryNextSequenceReceiveRequest,
        include_proof: IncludeProof,
    ) -> Result<(Sequence, Option<MerkleProof>), Error> {
        tracing::info!(
            "Querying next sequence receive: port={}, channel={}",
            request.port_id,
            request.channel_id
        );
        let gateway_height = gateway_query_height(request.height);

        // Block on async operation
        self.rt.block_on(async {
            // Query next sequence receive from Gateway
            let response_bytes = self
                .gateway_client
                .query_next_sequence_receive(
                    request.port_id.as_ref(),
                    request.channel_id.as_ref(),
                    gateway_height,
                )
                .await
                .map_err(|e| {
                    Error::query(format!("Failed to query next sequence receive: {}", e))
                })?;

            // Decode the response
            use ibc_proto::ibc::core::channel::v1::QueryNextSequenceReceiveResponse;
            use prost::Message;

            let response =
                QueryNextSequenceReceiveResponse::decode(&response_bytes[..]).map_err(|e| {
                    Error::query(format!(
                        "Failed to decode next sequence receive response: {}",
                        e
                    ))
                })?;
            assert_gateway_proof_height(
                "query_next_sequence_receive",
                response.proof_height,
                gateway_height,
            )?;

            let sequence = Sequence::from(response.next_sequence_receive);

            // Parse proof if requested
            let proof = if matches!(include_proof, IncludeProof::Yes) {
                if !response.proof.is_empty() {
                    use ibc_proto::ibc::core::commitment::v1::MerkleProof as RawMerkleProof;
                    let raw_proof = RawMerkleProof::decode(&response.proof[..])
                        .map_err(|e| Error::query(format!("Failed to decode proof: {}", e)))?;
                    Some(MerkleProof::from(raw_proof))
                } else {
                    None
                }
            } else {
                None
            };

            Ok((sequence, proof))
        })
    }

    fn query_txs(&self, _request: QueryTxRequest) -> Result<Vec<IbcEventWithHeight>, Error> {
        use crate::chain::requests::{QueryHeight, QueryTxRequest};
        use ibc_relayer_types::events::WithBlockDataType;

        match _request {
            QueryTxRequest::Transaction(tx) => {
                self.rt.block_on(async {
                    let response = self
                        .gateway_client
                        .query_transaction_by_hash(tx.0.to_string())
                        .await
                        .map_err(|e| Error::query(format!("Failed to query transaction by hash: {e}")))?;

                    let height = ICSHeight::new(0, response.height)
                        .map_err(|e| Error::query(format!("Invalid tx height {}: {e}", response.height)))?;

                    let proto_events: Vec<super::generated::ibc::cardano::v1::Event> = response
                        .events
                        .into_iter()
                        .map(|e| super::generated::ibc::cardano::v1::Event {
                            r#type: e.r#type,
                            attributes: e
                                .event_attribute
                                .into_iter()
                                .map(|a| super::generated::ibc::cardano::v1::EventAttribute {
                                    key: a.key,
                                    value: a.value,
                                })
                                .collect(),
                        })
                        .collect();

                    let parsed_events = super::event_parser::parse_events(proto_events, height)
                        .map_err(|e| Error::query(format!("Failed to parse tx events: {e}")))?;

                    Ok(parsed_events
                        .into_iter()
                        .map(|ev| IbcEventWithHeight::new(ev, height))
                        .collect())
                })
            }

            QueryTxRequest::Client(request) => {
                self.rt.block_on(async {
                    const LOOKBACK_WINDOW: u64 = 50;

                    let filter_events = |height: ICSHeight,
                                         proto_events: Vec<super::generated::ibc::cardano::v1::Event>|
                     -> Result<Vec<IbcEventWithHeight>, Error> {
                        let parsed_events = super::event_parser::parse_events(proto_events, height)
                            .map_err(|e| Error::query(format!("Failed to parse tx events: {e}")))?;

                        Ok(parsed_events
                            .into_iter()
                            .filter(|ev| match (&request.event_id, ev) {
                                (
                                    WithBlockDataType::CreateClient,
                                    ibc_relayer_types::events::IbcEvent::CreateClient(e),
                                ) => e.client_id() == &request.client_id
                                    && e.0.consensus_height == request.consensus_height,
                                (
                                    WithBlockDataType::UpdateClient,
                                    ibc_relayer_types::events::IbcEvent::UpdateClient(e),
                                ) => e.common.client_id == request.client_id
                                    && e.common.consensus_height == request.consensus_height,
                                _ => false,
                            })
                            .map(|ev| IbcEventWithHeight::new(ev, height))
                            .collect())
                    };

                    match request.query_height {
                        QueryHeight::Specific(h) => {
                            let target_height_u64 = h.revision_height();

                            let response = self
                                .gateway_client
                                .query_block_results(target_height_u64)
                                .await
                                .map_err(|e| Error::query(format!("Failed to query block results: {e}")))?;

                            let block_results = response
                                .block_results
                                .ok_or_else(|| Error::query("No block_results in response".to_string()))?;

                            let height = match block_results.height {
                                Some(h) => ICSHeight::new(h.revision_number, h.revision_height)
                                    .map_err(|e| {
                                        Error::query(format!("Invalid height in block results: {e}"))
                                    })?,
                                None => ICSHeight::new(0, target_height_u64).map_err(|e| {
                                    Error::query(format!(
                                        "Invalid fallback height {target_height_u64} in block results: {e}"
                                    ))
                                })?,
                            };

                            let proto_events: Vec<super::generated::ibc::cardano::v1::Event> = block_results
                                .txs_results
                                .into_iter()
                                .flat_map(|tx| tx.events)
                                .map(|e| super::generated::ibc::cardano::v1::Event {
                                    r#type: e.r#type,
                                    attributes: e
                                        .event_attribute
                                        .into_iter()
                                        .map(|a| super::generated::ibc::cardano::v1::EventAttribute {
                                            key: a.key,
                                            value: a.value,
                                        })
                                        .collect(),
                                })
                                .collect();

                            filter_events(height, proto_events)
                        }
                        QueryHeight::Latest => {
                            let latest = self
                                .gateway_client
                                .query_latest_height()
                                .await
                                .map_err(|e| Error::query(format!("Failed to query latest height: {e}")))?;

                            let latest_h = latest.revision_height();
                            let since_h = latest_h.saturating_sub(LOOKBACK_WINDOW);
                            let since_h = since_h.max(1);
                            let since_height = ICSHeight::new(0, since_h)
                                .map_err(|e| Error::query(format!("Invalid since height {since_h}: {e}")))?;

                            let response = self
                                .gateway_client
                                .query_events(since_height)
                                .await
                                .map_err(|e| Error::query(format!("Failed to query events: {e}")))?;

                            let mut out = Vec::new();
                            for block in response.events {
                                let height = ICSHeight::new(0, block.height)
                                    .map_err(|e| Error::query(format!("Invalid block height {}: {e}", block.height)))?;

                                let proto_events: Vec<super::generated::ibc::cardano::v1::Event> = block
                                    .events
                                    .into_iter()
                                    .flat_map(|tx| tx.events)
                                    .map(|e| super::generated::ibc::cardano::v1::Event {
                                        r#type: e.r#type,
                                        attributes: e
                                            .event_attribute
                                            .into_iter()
                                            .map(|a| super::generated::ibc::cardano::v1::EventAttribute {
                                                key: a.key,
                                                value: a.value,
                                            })
                                            .collect(),
                                    })
                                    .collect();

                                out.extend(filter_events(height, proto_events)?);
                            }

                            Ok(out)
                        }
                    }
                })
            }
        }
    }

    fn query_packet_events(
        &self,
        request: QueryPacketEventDataRequest,
    ) -> Result<Vec<IbcEventWithHeight>, Error> {
        self.rt.block_on(packet_events_from_blocks(
            &request,
            |seq: Sequence| {
                self.gateway_client.query_block_search_all(
                    request.source_channel_id.to_string(),
                    request.destination_channel_id.to_string(),
                    seq.to_string(),
                    50,
                )
            },
            |height| self.gateway_client.query_block_results(height),
        ))
    }

    fn query_packet_delay(
        &self,
        request: QueryPacketDelayRequest,
    ) -> Result<std::time::Duration, Error> {
        self.rt
            .block_on(self.gateway_client.query_packet_delay(request))
            .map_err(|e| Error::query(format!("Cardano packet delay query failed: {e}")))
    }

    fn query_host_consensus_state(
        &self,
        _request: QueryHostConsensusStateRequest,
    ) -> Result<Self::ConsensusState, Error> {
        Err(Error::query(
            "Cardano host consensus state query is not implemented".to_string(),
        ))
    }

    fn query_client_initialization(
        &self,
        height: u64,
        sequence: u32,
        commitment: Vec<u8>,
    ) -> Result<crate::chain::endpoint::ClientInitialization, Error> {
        let response = self
            .rt
            .block_on(
                self.gateway_client
                    .query_new_client(height, sequence, commitment),
            )
            .map_err(|e| Error::query(format!("Gateway client initialization failed: {e}")))?;
        let convert = |value: prost_types::Any| ibc_proto::google::protobuf::Any {
            type_url: value.type_url,
            value: value.value,
        };
        let client_state = response
            .client_state
            .ok_or_else(|| Error::query("Initial client state is missing".into()))?;
        let consensus_state = response
            .consensus_state
            .ok_or_else(|| Error::query("Initial consensus state is missing".into()))?;
        Ok(crate::chain::endpoint::ClientInitialization {
            client_state: AnyClientState::try_from(convert(client_state))
                .map_err(|e| Error::query(e.to_string()))?,
            consensus_state: AnyConsensusState::try_from(convert(consensus_state))
                .map_err(|e| Error::query(e.to_string()))?,
            message: response
                .initialization_message
                .map(|raw| AnyHeader::try_from(convert(raw)))
                .transpose()
                .map_err(|e| Error::query(e.to_string()))?,
        })
    }

    fn build_client_state(
        &self,
        height: ICSHeight,
        _settings: ClientSettings,
    ) -> Result<Self::ClientState, Error> {
        tracing::info!("Building Cardano client state at height {:?}", height);

        let response = self
            .rt
            .block_on(
                self.gateway_client
                    .query_new_client(height.revision_height(), 0, vec![]),
            )
            .map_err(|e| Error::query(format!("Gateway query_new_client failed: {e}")))?;

        if let Some(raw_consensus_state) = response.consensus_state.clone() {
            let any = ibc_proto::google::protobuf::Any {
                type_url: raw_consensus_state.type_url,
                value: raw_consensus_state.value,
            };

            let consensus_state = AnyConsensusState::try_from(any).map_err(
                |e: ibc_relayer_types::core::ics02_client::error::Error| {
                    Error::query(format!(
                        "Failed to decode Cardano consensus state from query_new_client: {e}"
                    ))
                },
            )?;

            self.pending_new_client_consensus_states
                .lock()
                .expect("pending_new_client_consensus_states poisoned")
                .insert(height.revision_height(), consensus_state);
        }

        let raw_any = response
            .client_state
            .ok_or_else(|| Error::query("No client_state in NewClient response".to_string()))?;

        let any = ibc_proto::google::protobuf::Any {
            type_url: raw_any.type_url,
            value: raw_any.value,
        };

        any.try_into()
            .map_err(|e: ibc_relayer_types::core::ics02_client::error::Error| {
                Error::query(format!("Failed to decode Cardano client state: {e}"))
            })
    }

    fn build_packet_proofs(
        &self,
        packet_type: PacketMsgType,
        port_id: PortId,
        channel_id: ChannelId,
        sequence: Sequence,
        height: ICSHeight,
    ) -> Result<Proofs, Error> {
        let (maybe_packet_proof, channel_proof, proof_height) = match packet_type {
            PacketMsgType::Recv => {
                let response =
                    self.query_packet_commitment_response(&port_id, &channel_id, sequence, height)?;
                (
                    decode_optional_merkle_proof(&response.proof, "packet commitment")?,
                    None,
                    proof_height_from_response(response.proof_height, height, "packet commitment")?,
                )
            }
            PacketMsgType::Ack => {
                let response = self.query_packet_acknowledgement_response(
                    &port_id,
                    &channel_id,
                    sequence,
                    height,
                )?;
                (
                    decode_optional_merkle_proof(&response.proof, "packet acknowledgement")?,
                    None,
                    proof_height_from_response(
                        response.proof_height,
                        height,
                        "packet acknowledgement",
                    )?,
                )
            }
            PacketMsgType::TimeoutUnordered => {
                let response =
                    self.query_packet_receipt_response(&port_id, &channel_id, sequence, height)?;
                (
                    decode_optional_merkle_proof(&response.proof, "packet receipt")?,
                    None,
                    proof_height_from_response(response.proof_height, height, "packet receipt")?,
                )
            }
            PacketMsgType::TimeoutOrdered => {
                let response =
                    self.query_next_sequence_receive_response(&port_id, &channel_id, height)?;
                (
                    decode_optional_merkle_proof(&response.proof, "next sequence receive")?,
                    None,
                    proof_height_from_response(
                        response.proof_height,
                        height,
                        "next sequence receive",
                    )?,
                )
            }
            PacketMsgType::TimeoutOnCloseUnordered => {
                let response =
                    self.query_packet_receipt_response(&port_id, &channel_id, sequence, height)?;
                let proof_height =
                    proof_height_from_response(response.proof_height, height, "packet receipt")?;
                let channel_proof = self
                    .query_channel(
                        QueryChannelRequest {
                            port_id: port_id.clone(),
                            channel_id: channel_id.clone(),
                            height: QueryHeight::Specific(proof_height),
                        },
                        IncludeProof::Yes,
                    )?
                    .1
                    .map(CommitmentProofBytes::try_from)
                    .transpose()
                    .map_err(Error::malformed_proof)?;

                (
                    decode_optional_merkle_proof(&response.proof, "packet receipt")?,
                    channel_proof,
                    proof_height,
                )
            }
            PacketMsgType::TimeoutOnCloseOrdered => {
                let response =
                    self.query_next_sequence_receive_response(&port_id, &channel_id, height)?;
                let proof_height = proof_height_from_response(
                    response.proof_height,
                    height,
                    "next sequence receive",
                )?;
                let channel_proof = self
                    .query_channel(
                        QueryChannelRequest {
                            port_id: port_id.clone(),
                            channel_id: channel_id.clone(),
                            height: QueryHeight::Specific(proof_height),
                        },
                        IncludeProof::Yes,
                    )?
                    .1
                    .map(CommitmentProofBytes::try_from)
                    .transpose()
                    .map_err(Error::malformed_proof)?;

                (
                    decode_optional_merkle_proof(&response.proof, "next sequence receive")?,
                    channel_proof,
                    proof_height,
                )
            }
        };

        let Some(packet_proof) = maybe_packet_proof else {
            return Err(Error::queried_proof_not_found());
        };

        // Cardano Gateway proof heights follow accepted HostState anchors, not packet event heights.
        Proofs::new(
            CommitmentProofBytes::try_from(packet_proof).map_err(Error::malformed_proof)?,
            None,
            None,
            None,
            channel_proof,
            proof_height,
        )
        .map_err(Error::malformed_proof)
    }

    fn build_consensus_state(
        &self,
        light_block: Self::LightBlock,
    ) -> Result<Self::ConsensusState, Error> {
        let header_height = light_block.height.revision_height();
        if let Some(consensus_state) = self
            .pending_new_client_consensus_states
            .lock()
            .expect("pending_new_client_consensus_states poisoned")
            .remove(&header_height)
        {
            return Ok(consensus_state);
        }

        let header = light_block.header.ok_or_else(|| {
            Error::query("missing Cardano header while building consensus state".to_string())
        })?;

        match header {
            AnyHeader::Probabilistic(_) => Err(Error::query(
                "Probabilistic creation requires the source initialization query".to_owned(),
            )),
            AnyHeader::Tendermint(_) => Err(Error::query(
                "Cardano build_consensus_state received a Tendermint header".to_string(),
            )),
        }
    }

    fn build_header(
        &mut self,
        trusted_height: ICSHeight,
        target_height: ICSHeight,
        client_state: &AnyClientState,
    ) -> Result<(Self::Header, Vec<Self::Header>), Error> {
        let effective_trusted_height =
            normalize_header_query_trusted_height(trusted_height, target_height)?;
        tracing::info!(
            "Cardano build_header querying Gateway header with trusted={} effective_trusted={} target={}",
            trusted_height,
            effective_trusted_height,
            target_height
        );
        match self
            .rt
            .block_on(self.gateway_client.query_header_for_client(
                effective_trusted_height,
                target_height,
                client_state,
            )) {
            Ok(mut header) => {
                bind_probabilistic_pool_metadata(&mut header, client_state)?;
                Ok((header, vec![]))
            }
            Err(e) => Err(Error::query(format!("Gateway query_header failed: {e}"))),
        }
    }

    fn maybe_register_counterparty_payee(
        &mut self,
        _channel_id: &ChannelId,
        _port_id: &PortId,
        _counterparty_payee: &Signer,
    ) -> Result<(), Error> {
        // ICS-29 fee middleware - not implemented for Cardano yet
        tracing::warn!("maybe_register_counterparty_payee: not implemented for Cardano");
        Ok(())
    }

    fn cross_chain_query(
        &self,
        _requests: Vec<CrossChainQueryRequest>,
    ) -> Result<
        Vec<ibc_relayer_types::applications::ics31_icq::response::CrossChainQueryResponse>,
        Error,
    > {
        Err(Error::query(
            "ICS-31 cross-chain queries are not supported for Cardano".to_string(),
        ))
    }

    fn query_incentivized_packet(
        &self,
        _request: ibc_proto::ibc::apps::fee::v1::QueryIncentivizedPacketRequest,
    ) -> Result<ibc_proto::ibc::apps::fee::v1::QueryIncentivizedPacketResponse, Error> {
        Err(Error::query(
            "ICS-29 fee middleware is not supported for Cardano".to_string(),
        ))
    }

    fn query_consumer_chains(
        &self,
    ) -> Result<Vec<ibc_relayer_types::applications::ics28_ccv::msgs::ConsumerChain>, Error> {
        Err(Error::query(
            "ICS-28 CCV (Cross-Chain Validation) is not applicable to Cardano".to_string(),
        ))
    }

    fn query_upgrade(
        &self,
        request: ibc_proto::ibc::core::channel::v1::QueryUpgradeRequest,
        height: ibc_relayer_types::Height,
        include_proof: IncludeProof,
    ) -> Result<(Upgrade, Option<MerkleProof>), Error> {
        self.rt.block_on(async {
            let response = self
                .gateway_client
                .query_upgrade(&request.port_id, &request.channel_id, Some(height))
                .await
                .map_err(|e| Error::query(format!("Failed to query channel upgrade: {e}")))?;
            // The upgrade proof must share the channel proof's root.
            proof_height_from_response(response.proof_height, height, "channel upgrade")?;
            let upgrade = Upgrade::try_from(
                response
                    .upgrade
                    .ok_or_else(|| Error::query("No upgrade in Gateway response".to_string()))?,
            )
            .map_err(|e| Error::query(format!("Failed to parse channel upgrade: {e}")))?;
            let proof = match include_proof {
                IncludeProof::Yes => {
                    decode_optional_merkle_proof(&response.proof, "channel upgrade")?
                }
                IncludeProof::No => None,
            };
            Ok((upgrade, proof))
        })
    }

    fn query_upgrade_error(
        &self,
        request: ibc_proto::ibc::core::channel::v1::QueryUpgradeErrorRequest,
        height: ibc_relayer_types::Height,
        include_proof: IncludeProof,
    ) -> Result<(ErrorReceipt, Option<MerkleProof>), Error> {
        self.rt.block_on(async {
            let response = self
                .gateway_client
                .query_upgrade_error(&request.port_id, &request.channel_id, Some(height))
                .await
                .map_err(|e| Error::query(format!("Failed to query upgrade error: {e}")))?;
            proof_height_from_response(response.proof_height, height, "upgrade error")?;
            let receipt =
                ErrorReceipt::try_from(response.error_receipt.ok_or_else(|| {
                    Error::query("No error receipt in Gateway response".to_string())
                })?)
                .map_err(|e| Error::query(format!("Failed to parse upgrade error receipt: {e}")))?;
            let proof = match include_proof {
                IncludeProof::Yes => {
                    decode_optional_merkle_proof(&response.proof, "upgrade error")?
                }
                IncludeProof::No => None,
            };
            Ok((receipt, proof))
        })
    }

    fn query_ccv_consumer_id(
        &self,
        _client_id: ClientId,
    ) -> Result<ibc_relayer_types::applications::ics28_ccv::msgs::ConsumerId, Error> {
        Err(Error::query(
            "ICS-28 CCV (Cross-Chain Validation) is not applicable to Cardano".to_string(),
        ))
    }
}

async fn packet_events_from_blocks(
    request: &QueryPacketEventDataRequest,
    mut search: impl AsyncFnMut(Sequence) -> Result<QueryBlockSearchResponse, super::CardanoError>,
    mut results: impl AsyncFnMut(u64) -> Result<QueryBlockResultsResponse, super::CardanoError>,
) -> Result<Vec<IbcEventWithHeight>, Error> {
    use crate::chain::requests::Qualified;

    if let Qualified::Equal(QueryHeight::Specific(height)) = request.height {
        let height = height.revision_height();
        let response = results(height)
            .await
            .map_err(|e| Error::query(format!("Failed to query block results: {e}")))?;
        return filter_packet_events_from_block_results(request, response.block_results, height);
    }

    let max_height = gateway_query_height(request.height.get())
        .map(|h| h.revision_height())
        .unwrap_or(u64::MAX);
    // Each block is filtered against all requested sequences, even when several searches find it.
    let mut seen_heights = HashSet::new();
    let mut out = Vec::new();
    for &seq in &request.sequences {
        let response = search(seq)
            .await
            .map_err(|e| Error::query(format!("Failed to search blocks: {e}")))?;
        let mut heights: Vec<u64> = response
            .blocks
            .into_iter()
            .filter_map(|b| b.block)
            .filter_map(|b| u64::try_from(b.height).ok())
            .filter(|&h| h <= max_height && seen_heights.insert(h))
            .collect();
        heights.sort_unstable();

        for height in heights {
            let response = results(height)
                .await
                .map_err(|e| Error::query(format!("Failed to query block results: {e}")))?;
            out.extend(filter_packet_events_from_block_results(
                request,
                response.block_results,
                height,
            )?);
        }
    }
    Ok(out)
}

fn filter_packet_events_from_block_results(
    request: &QueryPacketEventDataRequest,
    block_results: Option<super::generated::ibc::core::types::v1::ResultBlockResults>,
    fallback_height: u64,
) -> Result<Vec<IbcEventWithHeight>, Error> {
    use ibc_relayer_types::events::{IbcEvent as RelayerIbcEvent, WithBlockDataType};

    let block_results = match block_results {
        Some(br) => br,
        None => return Ok(vec![]),
    };

    let height = match block_results.height {
        Some(h) => ICSHeight::new(h.revision_number, h.revision_height)
            .map_err(|e| Error::query(format!("Invalid height in block results: {e}")))?,
        None => ICSHeight::new(0, fallback_height)
            .map_err(|e| Error::query(format!("Invalid fallback height {fallback_height}: {e}")))?,
    };

    let proto_events: Vec<super::generated::ibc::cardano::v1::Event> = block_results
        .txs_results
        .into_iter()
        .flat_map(|tx| tx.events)
        .map(|e| super::generated::ibc::cardano::v1::Event {
            r#type: e.r#type,
            attributes: e
                .event_attribute
                .into_iter()
                .map(|a| super::generated::ibc::cardano::v1::EventAttribute {
                    key: a.key,
                    value: a.value,
                })
                .collect(),
        })
        .collect();

    let parsed_events = super::event_parser::parse_events(proto_events, height)
        .map_err(|e| Error::query(format!("Failed to parse block events: {e}")))?;

    let filtered: Vec<IbcEventWithHeight> = parsed_events
        .into_iter()
        .filter(|ev| match (&request.event_id, ev) {
            (WithBlockDataType::SendPacket, RelayerIbcEvent::SendPacket(e)) => {
                request.sequences.contains(&e.packet.sequence)
                    && e.src_port_id() == &request.source_port_id
                    && e.src_channel_id() == &request.source_channel_id
                    && e.dst_port_id() == &request.destination_port_id
                    && e.dst_channel_id() == &request.destination_channel_id
            }
            (WithBlockDataType::WriteAck, RelayerIbcEvent::WriteAcknowledgement(e)) => {
                request.sequences.contains(&e.packet.sequence)
                    && e.src_port_id() == &request.source_port_id
                    && e.src_channel_id() == &request.source_channel_id
                    && e.dst_port_id() == &request.destination_port_id
                    && e.dst_channel_id() == &request.destination_channel_id
            }
            _ => false,
        })
        .map(|ev| IbcEventWithHeight::new(ev, height))
        .collect();

    Ok(filtered)
}

// Shared by the endpoint and the wire regression so challenge requests always
// carry the destination-owned context with the exact submitted trusted height.
pub(crate) async fn query_cardano_witness_header(
    gateway: &GatewayClient,
    submitted_header: &AnyHeader,
    challenge_context: Option<Vec<u8>>,
) -> Result<AnyHeader, Error> {
    let target_height = submitted_header.height();
    let trusted_height = independent_header_trusted_height(submitted_header)?;
    gateway
        .query_challenge_header(
            trusted_height,
            target_height,
            matches!(submitted_header, AnyHeader::Probabilistic(_)),
            challenge_context,
        )
        .await
        .map_err(|error| {
            Error::query(format!(
                "failed to independently query Cardano header at {target_height}: {error}"
            ))
        })
}

fn independent_header_trusted_height(header: &AnyHeader) -> Result<ICSHeight, Error> {
    match header {
        AnyHeader::Probabilistic(header) => Ok(header.trusted_height),
        AnyHeader::Tendermint(_) => Err(Error::query(
            "Cardano misbehaviour check received a Tendermint header".to_string(),
        )),
    }
}

fn submitted_cardano_update_header(
    update: &UpdateClient,
    require_update_event_header: bool,
) -> Result<Option<&AnyHeader>, Error> {
    let Some(submitted_header) = update.header.as_ref() else {
        if require_update_event_header {
            return Err(Error::query(format!(
                "cannot check Cardano misbehaviour for client {} at consensus height {}: update-client event does not include the submitted header",
                update.client_id(),
                update.consensus_height(),
            )));
        }

        tracing::warn!(
            "skipping Cardano misbehaviour check for client {} at consensus height {}: update-client event does not include the submitted header",
            update.client_id(),
            update.consensus_height(),
        );
        return Ok(None);
    };

    let target_height = submitted_header.height();
    if target_height != update.consensus_height() {
        return Err(Error::query(format!(
            "update event consensus height {} does not match submitted Cardano header height {} for client {}",
            update.consensus_height(),
            target_height,
            update.client_id()
        )));
    }

    Ok(Some(submitted_header))
}

pub(super) fn cardano_misbehaviour_evidence(
    update: &UpdateClient,
    submitted_header: &AnyHeader,
    witness_header: AnyHeader,
    client_state: &AnyClientState,
) -> Result<Option<MisbehaviourEvidence>, Error> {
    let target_height = submitted_header.height();
    let bounded_probabilistic = matches!((submitted_header, &witness_header),
        (AnyHeader::Probabilistic(left), AnyHeader::Probabilistic(right))
        if right.height <= left.height && right.trusted_height == left.trusted_height);
    if witness_header.height() != target_height && !bounded_probabilistic {
        return Err(Error::query(format!(
            "independent Cardano header height mismatch: expected {target_height}, got {}",
            witness_header.height()
        )));
    }

    if !cardano_headers_conflict(submitted_header, &witness_header, client_state)? {
        return Ok(None);
    }

    let misbehaviour = match (submitted_header.clone(), witness_header) {
        (AnyHeader::Probabilistic(header1), AnyHeader::Probabilistic(header2)) => {
            AnyMisbehaviour::Probabilistic(ProbabilisticMisbehaviour {
                client_id: update.client_id().clone(),
                header1,
                header2,
                verified_observation_1:vec![],
                verified_observation_2:vec![],
            })
        }
        (AnyHeader::Tendermint(_), _) => {
            return Err(Error::query(
                "Cardano misbehaviour check received a Tendermint update header".to_string(),
            ))
        }
        (left, right) => {
            return Err(Error::query(format!(
                "Cardano misbehaviour check cannot compare different header types: submitted={:?}, witness={:?}",
                left.client_type(),
                right.client_type()
            )))
        }
    };

    Ok(Some(MisbehaviourEvidence {
        misbehaviour,
        supporting_headers: vec![],
    }))
}

fn cardano_headers_conflict(
    submitted: &AnyHeader,
    witness: &AnyHeader,
    client_state: &AnyClientState,
) -> Result<bool, Error> {
    if !matches!(client_state, AnyClientState::Probabilistic(_)) {
        return Err(Error::query(
            "Cardano misbehaviour check requires a Cardano client state".to_string(),
        ));
    }

    match (submitted, witness) {
        (AnyHeader::Probabilistic(submitted), AnyHeader::Probabilistic(witness)) => {
            // Cosmos verifies native signatures and body commitments. The
            // relayer selects conflicting settled claims, never temporary tips
            // or unsigned stake/context disagreements.
            Ok(probabilistic_windows_conflict_by_block_height(
                submitted, witness,
            ))
        }
        (AnyHeader::Tendermint(_), _) => Err(Error::query(
            "Cardano misbehaviour check received a Tendermint submitted header".to_string(),
        )),
        (_, AnyHeader::Tendermint(_)) => Err(Error::query(
            "Cardano misbehaviour check independently fetched a Tendermint header".to_string(),
        )),
    }
}

// Compatibility fields come from the destination client's saved registration
// snapshot. Stake amounts still come from the candidate table. Cosmos repeats
// these checks while processing authenticated bodies and remains authoritative.
fn bind_probabilistic_pool_metadata(
    header: &mut AnyHeader,
    client: &AnyClientState,
) -> Result<(), Error> {
    let (AnyHeader::Probabilistic(header), AnyClientState::Probabilistic(client)) =
        (header, client)
    else {
        return Ok(());
    };
    let Some(context) = header.new_epoch_context.as_mut() else {
        return Ok(());
    };
    let registry = client
        .latest_checkpoint_pool_registry
        .as_ref()
        .ok_or_else(|| {
            Error::query("destination client has no authenticated pool registry".to_string())
        })?;
    let bindings = if context.epoch == registry.epoch {
        &registry.effective
    } else if registry.epoch.checked_add(1) == Some(context.epoch) {
        &registry.mark
    } else {
        return Err(Error::query(
            "pool registry cannot supply this epoch snapshot".to_string(),
        ));
    };
    for entry in &mut context.stake_distribution {
        let binding = bindings
            .iter()
            .find(|binding| binding.pool_id == entry.pool_id.to_lowercase())
            .ok_or_else(|| {
                Error::query(format!(
                    "pool {} has no authenticated effective registration",
                    entry.pool_id
                ))
            })?;
        entry.vrf_key_hash = binding.vrf_key_hash.clone();
        entry.first_registration_slot = binding.first_registration_slot;
    }
    Ok(())
}

fn probabilistic_windows_conflict_by_block_height(
    submitted: &ibc_relayer_types::clients::ics08_cardano_probabilistic::header::Header,
    witness: &ibc_relayer_types::clients::ics08_cardano_probabilistic::header::Header,
) -> bool {
    let submitted_blocks =
        std::iter::once(&submitted.anchor_block).chain(submitted.bridge_blocks.iter());
    let witness_blocks = std::iter::once(&witness.anchor_block).chain(witness.bridge_blocks.iter());

    // A shared block height with different hashes proves incompatible probabilistic windows.
    for submitted_block in submitted_blocks {
        let Some(submitted_height) = probabilistic_block_revision_height(submitted_block) else {
            continue;
        };

        for witness_block in witness_blocks.clone() {
            if probabilistic_block_revision_height(witness_block) == Some(submitted_height)
                && !submitted_block
                    .hash
                    .trim()
                    .eq_ignore_ascii_case(witness_block.hash.trim())
            {
                return true;
            }
        }
    }

    false
}

fn probabilistic_block_revision_height(
    block: &ibc_relayer_types::clients::ics08_cardano_probabilistic::raw::ProbabilisticBlock,
) -> Option<u64> {
    block.height.as_ref().map(|height| height.revision_height)
}

fn normalize_header_query_trusted_height(
    trusted_height: ICSHeight,
    target_height: ICSHeight,
) -> Result<ICSHeight, Error> {
    if trusted_height < target_height {
        return Ok(trusted_height);
    }

    target_height.decrement().map_err(|_| {
        Error::query(format!(
            "invalid Cardano header query heights: trusted height {trusted_height} must be less than target height {target_height}"
        ))
    })
}

fn decode_optional_merkle_proof(proof: &[u8], context: &str) -> Result<Option<MerkleProof>, Error> {
    if proof.is_empty() {
        return Ok(None);
    }

    let raw_proof =
        <ibc_proto::ibc::core::commitment::v1::MerkleProof as prost::Message>::decode(proof)
            .map_err(|e| {
                Error::query(format!(
                    "Failed to decode {context} proof from Gateway: {e}"
                ))
            })?;
    Ok(Some(MerkleProof::from(raw_proof)))
}

fn proof_height_from_response(
    proof_height: Option<ibc_proto::ibc::core::client::v1::Height>,
    requested_height: ICSHeight,
    context: &str,
) -> Result<ICSHeight, Error> {
    let proof_height = proof_height.ok_or_else(|| {
        Error::query(format!(
            "Cardano Gateway response for {context} omitted proof_height for requested height {requested_height}"
        ))
    })?;

    let proof_height = ICSHeight::new(proof_height.revision_number, proof_height.revision_height)
        .map_err(|e| {
        Error::query(format!(
            "Invalid {context} proof_height from Cardano Gateway: {e}"
        ))
    })?;

    if proof_height != requested_height {
        return Err(Error::query(format!(
            "Cardano Gateway {context} proof height mismatch: requested {requested_height}, got {proof_height}"
        )));
    }

    Ok(proof_height)
}

fn cardano_latest_height_unhealthy_error(
    latest_height_error: &super::error::Error,
    client_states_result: Result<(), super::error::Error>,
) -> Error {
    match client_states_result {
        Ok(()) => Error::query(format!(
            "Cardano Gateway health check failed: latest-height probe is required for relayer operation and failed: {latest_height_error}; client-states probe succeeded, so the Gateway query API is partially reachable but latest-height/proof-serving is not ready"
        )),
        Err(client_states_error) => Error::query(format!(
            "Cardano Gateway health check failed: latest-height probe is required for relayer operation and failed: {latest_height_error}; client-states probe also failed: {client_states_error}"
        )),
    }
}

fn packet_build_error(error: &super::error::Error, status: tonic::Code, reason: &str) -> bool {
    let super::error::Error::GatewayStatus { code, message } = error else {
        return false;
    };
    *code == status
        && serde_json::from_str::<serde_json::Value>(message)
            .is_ok_and(|v| v["error"]["code"] == reason)
}

fn receive_inputs_busy(error: &super::error::Error) -> bool {
    packet_build_error(error, tonic::Code::Unavailable, "PACKET_INPUTS_BUSY")
}

// After submitting maintenance, rebuild only once it has been observed on the ledger.
// The submit callback includes independent authorization and inclusion tracking.
async fn submit_packet_with_maintenance<B, BF, S, SF>(
    original: &SigningIntent,
    mut build: B,
    mut submit: S,
) -> Result<Option<TxSubmitResponse>, Error>
where
    B: FnMut() -> BF,
    BF: std::future::Future<Output = Result<BuiltIbcTx, super::error::Error>>,
    S: FnMut(UnsignedTx, SigningIntent) -> SF,
    SF: std::future::Future<Output = Result<TxSubmitResponse, Error>>,
{
    let mut initializations = 0;
    let mut consolidations = 0;
    let mut compacted = false;
    let mut busy_retries = 0;
    loop {
        // A reservation conflict occurs before signing. Never retry submission or
        // observation here, since the transaction could already be on chain.
        let mut built = match build().await {
            Ok(built) => built,
            Err(error)
                if original.is_transfer_receive()
                    && busy_retries < 30
                    && receive_inputs_busy(&error) =>
            {
                busy_retries += 1;
                tracing::info!(busy_retries, "Retrying Cardano receive with fresh inputs");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
            Err(error) => {
                if original.is_transfer_receive()
                    && packet_build_error(
                        &error,
                        tonic::Code::FailedPrecondition,
                        "VOUCHER_UNREGISTERED",
                    )
                {
                    if let Some(sequence) = original.receive_sequence() {
                        return Err(Error::cardano_receive_deferred(
                            crate::error::CardanoReceiveBarrier::VoucherUnregistered,
                            sequence,
                            Vec::new(),
                        ));
                    }
                }
                if packet_build_error(&error, tonic::Code::FailedPrecondition, "PACKET_LANE_FULL") {
                    if let Some(sequence) = original.receive_sequence() {
                        return Err(Error::cardano_receive_deferred(
                            crate::error::CardanoReceiveBarrier::LaneFull,
                            sequence,
                            Vec::new(),
                        ));
                    }
                }
                return Err(Error::send_tx(format!(
                    "Failed to build packet transaction: {error}"
                )));
            }
        };
        if original.is_successful_transfer_acknowledgement()
            && built.kind == BuiltIbcTxKind::AcknowledgementNoop
            && built.transactions.is_empty()
            && !built.rebuild_after_submission
        {
            tracing::info!("Skipping previously cleared Cardano acknowledgement");
            return Ok(None);
        }
        if original.is_transfer_receive()
            && built.kind == BuiltIbcTxKind::ReceiveNoop
            && built.transactions.is_empty()
            && !built.rebuild_after_submission
        {
            // The current lane already contains the receipt. Do not manufacture
            // a transaction hash, inclusion height or event for this message.
            tracing::info!("Skipping previously received Cardano transfer");
            return Ok(None);
        }
        if built.kind != BuiltIbcTxKind::Singleton
            || built.transactions.len() != 1
            || built.rebuild_after_submission
        {
            return Err(Error::send_tx(
                "Packet operation requires one bounded transaction".into(),
            ));
        }
        let unsigned = built.transactions.remove(0);
        let intent = match unsigned.description.as_str() {
            "InitializePacketLanes" => {
                if initializations >= 64 {
                    return Err(Error::send_tx(
                        "Packet initialization limit reached. Resume the request".into(),
                    ));
                }
                initializations += 1;
                SigningIntent::packet_initialization(original)
            }
            "CompactPacketBalances" => {
                if compacted {
                    // A race filled the target again. Hand back to the queue
                    // instead of authorizing another fee in this attempt.
                    let sequence = original
                        .receive_sequence()
                        .ok_or_else(|| Error::send_tx("expected receive".into()))?;
                    return Err(Error::cardano_receive_deferred(
                        crate::error::CardanoReceiveBarrier::LaneFull,
                        sequence,
                        Vec::new(),
                    ));
                }
                compacted = true;
                original
                    .compaction()
                    .map_err(|e| Error::send_tx(e.to_string()))?
            }
            "ConsolidatePacketLiquidity" => {
                // Each transaction still obeys the operator's fee and wallet limits.
                // At most eight maintenance fees can be spent by this request.
                if consolidations >= 8 {
                    return Err(Error::send_tx(
                        "Packet consolidation limit reached. Resume the request".into(),
                    ));
                }
                consolidations += 1;
                SigningIntent::packet_consolidation(original)
                    .map_err(|error| Error::send_tx(error.to_string()))?
            }
            _ => return submit(unsigned, original.clone()).await.map(Some),
        };
        submit(unsigned, intent).await?;
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn packet_recovery_reads_a_shared_block_once() {
        use super::super::generated::ibc::core::types::v1::{
            BlockInfo, Event, EventAttribute, ResponseDeliverTx, ResultBlockResults,
            ResultBlockSearch,
        };
        use crate::chain::requests::Qualified;
        use ibc_relayer_types::events::WithBlockDataType;

        let request = QueryPacketEventDataRequest {
            event_id: WithBlockDataType::SendPacket,
            source_port_id: PortId::transfer(),
            source_channel_id: ChannelId::new(0),
            destination_port_id: PortId::transfer(),
            destination_channel_id: ChannelId::new(1),
            sequences: vec![19.into(), 20.into()],
            height: Qualified::SmallerEqual(QueryHeight::Specific(ICSHeight::new(0, 42).unwrap())),
        };
        let send_packet = |sequence: &str| Event {
            r#type: "send_packet".into(),
            event_attribute: [
                ("packet_sequence", sequence),
                ("packet_src_port", "transfer"),
                ("packet_src_channel", "channel-0"),
                ("packet_dst_port", "transfer"),
                ("packet_dst_channel", "channel-1"),
                ("packet_data", "deadbeef"),
                ("packet_timeout_height", "0-0"),
                ("packet_timeout_timestamp", "1000"),
            ]
            .into_iter()
            .map(|(key, value)| EventAttribute {
                key: key.into(),
                value: value.into(),
                index: true,
            })
            .collect(),
        };
        let mut searched = Vec::new();
        let mut reads = Vec::new();
        let events = packet_events_from_blocks(
            &request,
            async |seq| {
                searched.push(seq);
                Ok(QueryBlockSearchResponse {
                    blocks: vec![ResultBlockSearch {
                        block_id: 42,
                        block: Some(BlockInfo { height: 42 }),
                    }],
                    total_count: 1,
                })
            },
            async |height| {
                reads.push(height);
                Ok(QueryBlockResultsResponse {
                    block_results: Some(ResultBlockResults {
                        height: None,
                        txs_results: vec![ResponseDeliverTx {
                            code: 0,
                            events: vec![send_packet("19"), send_packet("20")],
                        }],
                    }),
                })
            },
        )
        .await
        .unwrap();

        let sequences: Vec<_> = events
            .iter()
            .map(|e| e.event.packet().unwrap().sequence)
            .collect();
        assert_eq!(searched, request.sequences);
        assert_eq!(sequences, request.sequences);
        assert_eq!(reads, [42]);
    }

    #[test]
    #[ignore = "requires the Gateway ACK recovery contract fixture"]
    fn cardano_ack_recovery_gateway_contract() {
        use crate::chain::handle::{BaseChainHandle, ChainRequest};
        use crate::chain::requests::Paginate;
        let endpoint = std::env::var("HERMES_ACK_RECOVERY_GATEWAY").expect("Gateway fixture URL");
        let restarted = std::env::var("HERMES_ACK_RECOVERY_RESTART").as_deref() == Ok("1");
        let pending_sets = if restarted {
            vec![vec![101u64]]
        } else {
            vec![vec![101u64], (1..=150).collect()]
        };
        // Each handle has a fresh runtime and client, with no write-ack events or process cache.
        for pending in pending_sets {
            let (sender, receiver) =
                crossbeam_channel::unbounded::<(tracing::Span, ChainRequest)>();
            let handle = BaseChainHandle::new("cardano-0".parse().unwrap(), sender);
            let endpoint = endpoint.clone();
            let worker =
                std::thread::spawn(move || {
                    let rt = TokioRuntime::new().unwrap();
                    let gateway = rt.block_on(GatewayClient::new(endpoint)).unwrap();
                    let (_, message) = receiver.recv().unwrap();
                    match message {
                        ChainRequest::QueryPacketAcknowledgements { request, reply_to } => {
                            reply_to
                                .send(rt.block_on(packet_acknowledgements_from_gateway(
                                    &gateway, request,
                                )))
                                .unwrap();
                        }
                        _ => panic!("unexpected recovery query"),
                    }
                });
            let expected: Vec<Sequence> = pending.into_iter().map(Sequence::from).collect();
            let (recovered, height) = crate::chain::counterparty::packet_acknowledgements(
                &handle,
                &PortId::transfer(),
                &ChannelId::new(0),
                expected.clone(),
                Paginate::All,
            )
            .unwrap()
            .unwrap();
            assert_eq!(recovered, expected);
            assert_eq!(
                height,
                ICSHeight::new(0, if restarted { 43 } else { 42 }).unwrap()
            );
            worker.join().unwrap();
        }
        if restarted {
            return;
        }
        let rt = TokioRuntime::new().unwrap();
        let gateway = rt.block_on(GatewayClient::new(endpoint)).unwrap();
        let bytes = rt
            .block_on(gateway.query_packet_commitments(
                "transfer",
                "channel-0",
                Paginate::PerPage {
                    per_page: 2,
                    total: 0,
                },
                None,
            ))
            .unwrap();
        use prost::Message;
        let response = ibc_proto::ibc::core::channel::v1::QueryPacketCommitmentsResponse::decode(
            bytes.as_slice(),
        )
        .unwrap();
        assert_eq!(
            response
                .commitments
                .iter()
                .map(|packet| packet.sequence)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(response.height.unwrap().revision_height, 42);
    }

    fn packet_signer() -> String {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/packet-consolidation-signing.json"))
                .unwrap();
        fixture["signer"].as_str().unwrap().to_owned()
    }

    use super::super::generated::ibc::core::channel::v1::{
        MsgAcknowledgement, MsgRecvPacket, Packet,
    };

    fn transfer_packet(destination_port: &str, sequence: u64, receiver: &str) -> Packet {
        Packet {
            sequence,
            source_port: "transfer".into(),
            source_channel: "channel-7".into(),
            destination_port: destination_port.into(),
            destination_channel: "channel-0".into(),
            data: serde_json::to_vec(&serde_json::json!({
                "denom": "transfer/channel-7/6c6f76656c616365",
                "amount": "12000000",
                "sender": "cosmos1sender",
                "receiver": receiver
            }))
            .unwrap(),
            timeout_timestamp: 1800000000000000000,
            ..Default::default()
        }
    }

    fn receive_intent(port: &str, sequence: u64) -> SigningIntent {
        use prost::Message;
        let signer = packet_signer();
        let request = MsgRecvPacket {
            packet: Some(transfer_packet(port, sequence, &signer)),
            signer,
            ..Default::default()
        };
        SigningIntent::ibc(
            "/ibc.core.channel.v1.MsgRecvPacket",
            &request.encode_to_vec(),
            &request.signer,
            0,
        )
        .unwrap()
    }

    fn submitted_at(height: Option<ICSHeight>) -> TxSubmitResponse {
        TxSubmitResponse {
            tx_hash: "ab".repeat(32),
            height,
            events: vec![],
        }
    }

    #[tokio::test]
    async fn check_tx_advances_after_each_transfer_receive_is_included() {
        for sequence in 1..=5 {
            let included = height(40 + sequence);
            let intent = receive_intent("transfer", sequence);
            let confirmed = SubmissionMode::CheckTx
                .confirmation_height(&submitted_at(Some(included)), &intent, |_| async {
                    panic!("a receive must not wait for another acceptance window")
                })
                .await
                .unwrap();
            assert_eq!(confirmed, included);
        }
    }

    #[tokio::test]
    async fn transfer_receive_without_inclusion_is_an_error() {
        let intent = receive_intent("transfer", 1);
        for mode in [SubmissionMode::CheckTx, SubmissionMode::Commit] {
            let result = mode
                .confirmation_height(&submitted_at(None), &intent, |_| async {
                    panic!("cannot wait for an unknown inclusion height")
                })
                .await;
            assert!(result.is_err());
        }
    }

    #[tokio::test]
    async fn client_updates_and_other_modules_still_require_acceptance() {
        use super::super::generated::ibc::core::client::v1::MsgUpdateClient;
        use prost::Message;
        let update = MsgUpdateClient {
            client_id: "07-tendermint-0".into(),
            signer: packet_signer(),
            ..Default::default()
        };
        let client = SigningIntent::ibc(
            "/ibc.core.client.v1.MsgUpdateClient",
            &update.encode_to_vec(),
            &update.signer,
            0,
        )
        .unwrap();
        let response = submitted_at(Some(height(42)));
        for intent in [client, receive_intent("icqhost", 1)] {
            for mode in [SubmissionMode::CheckTx, SubmissionMode::Commit] {
                let confirmed = mode
                    .confirmation_height(&response, &intent, |included| async move {
                        assert_eq!(included, height(42));
                        Ok(height(66))
                    })
                    .await
                    .unwrap();
                assert_eq!(confirmed, height(66));
            }
        }
    }

    fn acknowledgement(port: &str, sequence: u64) -> ibc_proto::google::protobuf::Any {
        use prost::Message;
        let mut packet = transfer_packet("transfer", sequence, "cosmos1receiver");
        packet.source_port = port.into();
        let ack = MsgAcknowledgement {
            packet: Some(packet),
            acknowledgement: br#"{"result":"AQ=="}"#.to_vec(),
            signer: packet_signer(),
            proof_height: Some(super::super::generated::ibc::core::client::v1::Height {
                revision_number: 0,
                revision_height: 10,
            }),
            ..Default::default()
        };
        ibc_proto::google::protobuf::Any {
            type_url: "/ibc.core.channel.v1.MsgAcknowledgement".into(),
            value: ack.encode_to_vec(),
        }
    }

    #[tokio::test]
    async fn single_and_paired_transfer_acknowledgements_require_inclusion_only() {
        let first = acknowledgement("transfer", 1);
        let single =
            SigningIntent::ibc(&first.type_url, &first.value, &packet_signer(), 0).unwrap();
        let pair = SigningIntent::acknowledgement_batch(
            &[first, acknowledgement("transfer", 2)],
            &packet_signer(),
            0,
        )
        .unwrap();
        for intent in [single, pair] {
            for mode in [SubmissionMode::CheckTx, SubmissionMode::Commit] {
                let confirmed = mode
                    .confirmation_height(&submitted_at(Some(height(42))), &intent, |_| async {
                        panic!("successful transfer acknowledgements should advance on inclusion")
                    })
                    .await
                    .unwrap();
                assert_eq!(confirmed, height(42));
                assert!(mode
                    .confirmation_height(&submitted_at(None), &intent, |_| async {
                        panic!("cannot wait for an unknown inclusion height")
                    })
                    .await
                    .is_err());
            }
        }
    }

    #[tokio::test]
    async fn other_acknowledgements_still_wait_for_acceptance() {
        let ack = acknowledgement("icqhost", 1);
        let intent = SigningIntent::ibc(&ack.type_url, &ack.value, &packet_signer(), 0).unwrap();
        let confirmed = SubmissionMode::CheckTx
            .confirmation_height(&submitted_at(Some(height(42))), &intent, |_| async {
                Ok(height(66))
            })
            .await
            .unwrap();
        assert_eq!(confirmed, height(66));
    }

    fn packet_build(description: &str) -> BuiltIbcTx {
        BuiltIbcTx {
            transactions: vec![UnsignedTx {
                cbor_hex: "fixture".into(),
                description: description.into(),
            }],
            kind: BuiltIbcTxKind::Singleton,
            rebuild_after_submission: false,
        }
    }

    #[tokio::test]
    async fn retrying_a_partial_batch_only_submits_outstanding_receives() {
        let mut submitted = Vec::new();
        for sequence in [1, 2, 3] {
            let result = submit_packet_with_maintenance(
                &receive_intent("transfer", sequence),
                || async {
                    if sequence == 2 {
                        Ok(packet_build("MsgRecvPacket"))
                    } else {
                        Ok(BuiltIbcTx {
                            transactions: vec![],
                            kind: BuiltIbcTxKind::ReceiveNoop,
                            rebuild_after_submission: false,
                        })
                    }
                },
                |_, _| {
                    submitted.push(sequence);
                    async { Ok(submitted_at(Some(height(42)))) }
                },
            )
            .await
            .unwrap();
            assert_eq!(result.is_some(), sequence == 2);
        }
        assert_eq!(submitted, [2]);
    }

    #[tokio::test]
    async fn retry_submits_only_the_outstanding_acknowledgement() {
        let mut submitted = Vec::new();
        for sequence in [1, 2] {
            let ack = acknowledgement("transfer", sequence);
            let intent =
                SigningIntent::ibc(&ack.type_url, &ack.value, &packet_signer(), 0).unwrap();
            let result = submit_packet_with_maintenance(
                &intent,
                || async {
                    if sequence == 1 {
                        Ok(BuiltIbcTx {
                            transactions: vec![],
                            kind: BuiltIbcTxKind::AcknowledgementNoop,
                            rebuild_after_submission: false,
                        })
                    } else {
                        Ok(packet_build("MsgAcknowledgement"))
                    }
                },
                |_, _| {
                    submitted.push(sequence);
                    async { Ok(submitted_at(Some(height(42)))) }
                },
            )
            .await
            .unwrap();
            assert_eq!(result.is_some(), sequence == 2);
        }
        assert_eq!(submitted, [2]);
    }

    #[tokio::test]
    async fn a_receive_noop_cannot_skip_an_acknowledgement() {
        let ack = acknowledgement("transfer", 1);
        let intent = SigningIntent::ibc(&ack.type_url, &ack.value, &packet_signer(), 0).unwrap();
        let result = submit_packet_with_maintenance(
            &intent,
            || async {
                Ok(BuiltIbcTx {
                    transactions: vec![],
                    kind: BuiltIbcTxKind::ReceiveNoop,
                    rebuild_after_submission: false,
                })
            },
            |_, _| async { panic!("no transaction to sign") },
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn unregistered_voucher_requires_a_structured_precondition_before_signing() {
        let reason = r#"{"error":{"code":"VOUCHER_UNREGISTERED"}}"#;
        for (status, expected) in [
            (tonic::Status::failed_precondition(reason), true),
            (tonic::Status::unavailable(reason), false),
            (
                tonic::Status::failed_precondition("VOUCHER_UNREGISTERED"),
                false,
            ),
        ] {
            let error = submit_packet_with_maintenance(
                &receive_intent("transfer", 20),
                || std::future::ready(Err(status.clone().into())),
                |_, _| async { panic!("unexpected signing attempt") },
            )
            .await
            .unwrap_err();
            assert_eq!(
                matches!(error.detail(),crate::error::ErrorDetail::CardanoReceiveDeferred(e)
                if e.sequence == 20 && e.reason == crate::error::CardanoReceiveBarrier::VoucherUnregistered),
                expected
            );
        }
    }

    #[tokio::test]
    async fn only_a_definite_pre_signing_capacity_failure_can_defer_a_receive() {
        let reason = r#"{"error":{"code":"PACKET_LANE_FULL"}}"#;
        for (status, expected) in [
            (tonic::Status::failed_precondition(reason), true),
            (tonic::Status::unavailable(reason), false),
            (
                tonic::Status::failed_precondition("PACKET_LANE_FULL"),
                false,
            ),
        ] {
            let error = submit_packet_with_maintenance(
                &receive_intent("transfer", 20),
                || std::future::ready(Err(status.clone().into())),
                |_, _| async { panic!("unexpected signing attempt") },
            )
            .await
            .unwrap_err();
            assert_eq!(
                matches!(error.detail(),crate::error::ErrorDetail::CardanoReceiveDeferred(e) if e.sequence==20),
                expected
            );
        }
    }

    #[tokio::test]
    async fn compaction_is_maintenance_and_never_counts_as_a_receive() {
        let builds = std::cell::Cell::new(0);
        for repeated in [false, true] {
            builds.set(0);
            let mut submissions = Vec::new();
            let result = submit_packet_with_maintenance(
                &receive_intent("transfer", 4),
                || async {
                    builds.set(builds.get() + 1);
                    Ok(packet_build(if builds.get() == 1 || repeated {
                        "CompactPacketBalances"
                    } else {
                        "MsgRecvPacket"
                    }))
                },
                |unsigned, _| {
                    submissions.push(unsigned.description);
                    std::future::ready(Ok(submitted_at(Some(height(2)))))
                },
            )
            .await;
            assert_eq!(builds.get(), 2);
            if repeated {
                assert!(matches!(
                    result.unwrap_err().detail(),
                    crate::error::ErrorDetail::CardanoReceiveDeferred(_)
                ));
                assert_eq!(submissions, ["CompactPacketBalances"]);
            } else {
                assert!(result.unwrap().is_some());
                assert_eq!(submissions, ["CompactPacketBalances", "MsgRecvPacket"]);
            }
        }
    }
    fn busy_inputs() -> super::super::error::Error {
        tonic::Status::unavailable(r#"{"error":{"code":"PACKET_INPUTS_BUSY"}}"#).into()
    }

    #[tokio::test]
    async fn retry_busy_receive_before_signing_but_never_retry_an_ambiguous_submission() {
        let builds = std::cell::Cell::new(0);
        let submissions = std::cell::Cell::new(0);
        let result = submit_packet_with_maintenance(
            &receive_intent("transfer", 1),
            || async {
                builds.set(builds.get() + 1);
                if builds.get() == 1 {
                    return Err(busy_inputs());
                }
                Ok(packet_build("MsgRecvPacket"))
            },
            |_, _| async {
                submissions.set(submissions.get() + 1);
                Err(Error::send_tx("observation failed".into()))
            },
        )
        .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("observation failed"));
        assert_eq!((builds.get(), submissions.get()), (2, 1));
    }

    #[test]
    fn busy_receive_requires_both_the_status_and_the_gateway_code() {
        assert!(receive_inputs_busy(&busy_inputs()));
        for status in [
            tonic::Status::unavailable("PACKET_INPUTS_BUSY"),
            tonic::Status::unavailable(r#"{"error":{"code":"HISTORY_NOT_READY"}}"#),
            tonic::Status::internal(r#"{"error":{"code":"PACKET_INPUTS_BUSY"}}"#),
        ] {
            assert!(!receive_inputs_busy(&status.into()));
        }
    }

    #[tokio::test]
    async fn packet_rebuild_waits_for_included_consolidation_and_returns_only_settlement() {
        use std::cell::Cell;
        let built = Cell::new(0);
        let confirmed = Cell::new(0);
        let result = submit_packet_with_maintenance(
            &receive_intent("transfer", 1),
            || async {
                assert_eq!(
                    built.get(),
                    confirmed.get(),
                    "rebuild preceded confirmation"
                );
                let description = if built.get() == 0 {
                    "ConsolidatePacketLiquidity"
                } else {
                    "MsgRecvPacket"
                };
                built.set(built.get() + 1);
                Ok(packet_build(description))
            },
            |unsigned, _| {
                let confirmed = &confirmed;
                async move {
                    tokio::task::yield_now().await;
                    confirmed.set(confirmed.get() + 1);
                    Ok(TxSubmitResponse {
                        tx_hash: unsigned.description,
                        height: Some(ICSHeight::new(0, 1).unwrap()),
                        events: vec![],
                    })
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap().tx_hash, "MsgRecvPacket");
        assert_eq!(built.get(), 2);
    }

    #[tokio::test]
    async fn failed_consolidation_confirmation_stops_before_rebuild() {
        use std::cell::Cell;
        let built = Cell::new(0);
        let result = submit_packet_with_maintenance(
            &receive_intent("transfer", 1),
            || async {
                built.set(built.get() + 1);
                Ok(packet_build("ConsolidatePacketLiquidity"))
            },
            |_, _| async { Err(Error::send_tx("inclusion failed".into())) },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(built.get(), 1);
    }

    #[tokio::test]
    async fn repeated_consolidation_is_bounded_before_a_ninth_signing_call() {
        use std::cell::Cell;
        let signed = Cell::new(0);
        let result = submit_packet_with_maintenance(
            &receive_intent("transfer", 1),
            || async { Ok(packet_build("ConsolidatePacketLiquidity")) },
            |_, _| async {
                signed.set(signed.get() + 1);
                Ok(TxSubmitResponse {
                    tx_hash: "included".into(),
                    height: Some(ICSHeight::new(0, 1).unwrap()),
                    events: vec![],
                })
            },
        )
        .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("consolidation limit"));
        assert_eq!(signed.get(), 8);
    }

    use super::*;

    #[test]
    fn upgrade_discovery_propagates_unknown_and_stale_state() {
        use super::super::error::Error as GatewayError;
        use ibc_proto::ibc::core::channel::v1::{QueryUpgradeResponse, Upgrade};
        let height = ICSHeight::new(0, 10).unwrap();
        let present = QueryUpgradeResponse {
            upgrade: Some(Upgrade {
                fields: Some(ibc_proto::ibc::core::channel::v1::UpgradeFields {
                    ordering: 1,
                    connection_hops: vec!["connection-1".into()],
                    version: "ics20-1".into(),
                }),
                ..Upgrade::default()
            }),
            proof: vec![1],
            proof_height: Some(ibc_proto::ibc::core::client::v1::Height {
                revision_number: 0,
                revision_height: 10,
            }),
        };
        assert!(
            upgrade_query_present(Ok(present.clone()), "transfer", "channel-0", Some(height))
                .unwrap()
        );
        let mut stale = present.clone();
        stale.proof_height.as_mut().unwrap().revision_height = 9;
        assert!(upgrade_query_present(Ok(stale), "transfer", "channel-0", Some(height)).is_err());
        let mut malformed = present.clone();
        malformed.upgrade = Some(Upgrade::default());
        assert!(
            upgrade_query_present(Ok(malformed), "transfer", "channel-0", Some(height)).is_err()
        );
        let mut malformed = present;
        malformed.upgrade = None;
        assert!(
            upgrade_query_present(Ok(malformed), "transfer", "channel-0", Some(height)).is_err()
        );
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::DeadlineExceeded,
            tonic::Code::Internal,
            tonic::Code::NotFound,
        ] {
            assert!(upgrade_query_present(
                Err(GatewayError::GatewayStatus {
                    code,
                    message: "endpoint failed".into()
                }),
                "transfer",
                "channel-0",
                Some(height)
            )
            .is_err());
        }
        assert!(!upgrade_query_present(
            Err(GatewayError::GatewayStatus {
                code: tonic::Code::NotFound,
                message: serde_json::json!({ "error": { "code": "CHANNEL_UPGRADE_NOT_FOUND", "details": { "port_id": "transfer", "channel_id": "channel-0", "proof_height": "10" } } }).to_string(),
            }),
            "transfer",
            "channel-0",
            Some(height)
        )
        .unwrap());
    }

    #[test]
    fn trace_registry_prelude_is_rejected_even_for_a_single_valid_receive() {
        let recv = "/ibc.core.channel.v1.MsgRecvPacket";
        let update = "/ibc.core.client.v1.MsgUpdateClient";
        let singleton = BuiltIbcTxKind::Singleton;
        let staged = BuiltIbcTxKind::TendermintUpdateChain;
        assert!(
            validate_trace_registry_prelude(true, recv, singleton, 1, false, false)
                .unwrap_err()
                .to_string()
                .contains("must be paid for separately")
        );
        for (message, kind, count, rebuild, completed) in [
            (update, singleton, 1, false, false),
            (recv, staged, 1, false, false),
            (recv, singleton, 2, false, false),
            (recv, singleton, 1, true, false),
            (recv, singleton, 1, false, true),
        ] {
            assert!(validate_trace_registry_prelude(
                true, message, kind, count, rebuild, completed,
            )
            .is_err());
        }
        // Ordinary receives and staged updates retain their own rules.
        validate_trace_registry_prelude(false, recv, singleton, 1, false, true).unwrap();
        validate_trace_registry_prelude(false, update, staged, 100, true, false).unwrap();
    }

    use crate::chain::cardano::error::Error as CardanoError;
    use crate::chain::cardano::gateway_client::IbcEvent;
    use crate::client_state::AnyClientState;
    use ibc_proto::ibc::core::client::v1::Height as RawHeight;
    use ibc_proto::Protobuf;
    use ibc_relayer_types::clients::ics08_cardano_probabilistic::{
        client_state::ClientState as ProbabilisticClientState,
        header::Header as ProbabilisticHeader, raw as probabilistic_raw,
    };
    use ibc_relayer_types::core::ics02_client::client_type::ClientType;
    use ibc_relayer_types::core::ics02_client::events::Attributes;
    use ibc_relayer_types::core::ics24_host::identifier::{ChainId, ClientId};
    use ibc_relayer_types::timestamp::Timestamp;
    use std::time::Duration;

    const HOST_STATE_NFT_POLICY_ID: [u8; 28] = [7; 28];
    const HOST_STATE_NFT_TOKEN_NAME: &[u8] = b"host_state_nft";

    fn height(revision_height: u64) -> ICSHeight {
        ICSHeight::new(0, revision_height).expect("valid height")
    }

    fn client_id() -> ClientId {
        "08-cardano-probabilistic-0"
            .parse()
            .expect("valid client id")
    }

    fn staged_action(
        action: TendermintSessionAction,
        token_name: u8,
    ) -> ValidatedTendermintSessionAction {
        ValidatedTendermintSessionAction {
            action,
            token_name: vec![token_name; 32],
            second_token_name: (action == TendermintSessionAction::FinalizeMisbehaviour)
                .then(|| vec![token_name + 1; 32]),
        }
    }

    #[test]
    fn tendermint_update_accepts_exactly_one_hundred_intermediate_transactions() {
        let mut completed_steps = 0;

        for expected_step in 1..=MAX_TENDERMINT_UPDATE_STEPS {
            completed_steps = next_tendermint_update_step(
                BuiltIbcTxKind::LegacyTendermintUpdateStep,
                completed_steps,
            )
            .unwrap()
            .unwrap();
            assert_eq!(completed_steps, expected_step);
        }

        assert_eq!(
            next_tendermint_update_step(BuiltIbcTxKind::Singleton, completed_steps).unwrap(),
            None
        );
    }

    #[test]
    fn tendermint_update_rejects_a_hundred_and_first_intermediate_transaction() {
        let err = next_tendermint_update_step(
            BuiltIbcTxKind::LegacyTendermintUpdateStep,
            MAX_TENDERMINT_UPDATE_STEPS,
        )
        .unwrap_err();
        let message = err.to_string();

        assert!(message.contains("strict limit of 100 intermediate transactions"));
        assert!(message.contains("final unmarked transaction"));
    }

    #[test]
    fn tree_neutral_response_accepts_no_events() {
        let response = TxSubmitResponse {
            tx_hash: "abc123".to_string(),
            height: None,
            events: vec![],
        };

        ensure_intermediate_has_no_events(&response).unwrap();
    }

    #[test]
    fn tree_neutral_phase_boundary_confirms_then_requests_rebuild() {
        let response = TxSubmitResponse {
            tx_hash: "phase-boundary-final".to_string(),
            height: Some(height(42)),
            events: vec![],
        };

        assert!(should_rebuild_after_submission(
            BuiltIbcTxKind::TendermintUpdateChain,
            true,
            &response,
        )
        .unwrap());
    }

    #[test]
    fn cleanup_and_continuation_have_separate_phase_transaction_budgets() {
        ensure_tendermint_phase_budget(BuiltIbcTxKind::TendermintUpdateChain, true, 0, 0, 100)
            .unwrap();
        ensure_tendermint_phase_budget(BuiltIbcTxKind::TendermintUpdateChain, true, 1, 100, 88)
            .unwrap();
        ensure_tendermint_phase_budget(BuiltIbcTxKind::TendermintUpdateChain, false, 2, 188, 1)
            .unwrap();

        let oversized =
            ensure_tendermint_phase_budget(BuiltIbcTxKind::TendermintUpdateChain, true, 0, 0, 101)
                .unwrap_err();
        assert!(oversized
            .to_string()
            .contains("phase exceeds the strict limit of 100"));

        let looping = ensure_tendermint_phase_budget(
            BuiltIbcTxKind::TendermintUpdateChain,
            true,
            MAX_TENDERMINT_UPDATE_REBUILD_PHASES,
            3,
            1,
        )
        .unwrap_err();
        assert!(looping
            .to_string()
            .contains("strict limit of 3 confirmed rebuild phases"));

        let total = ensure_tendermint_phase_budget(
            BuiltIbcTxKind::TendermintUpdateChain,
            false,
            2,
            250,
            51,
        )
        .unwrap_err();
        assert!(total
            .to_string()
            .contains("strict total limit of 300 transactions"));
    }

    #[test]
    fn staged_tendermint_phase_accepts_the_v1_tree_neutral_grammar() {
        for actions in [
            vec![
                staged_action(TendermintSessionAction::Cancel, 1),
                staged_action(TendermintSessionAction::Cancel, 2),
                staged_action(TendermintSessionAction::Initialize, 3),
                staged_action(TendermintSessionAction::Advance, 3),
                staged_action(TendermintSessionAction::Advance, 3),
            ],
            vec![
                staged_action(TendermintSessionAction::Cancel, 1),
                staged_action(TendermintSessionAction::Advance, 2),
            ],
            vec![staged_action(TendermintSessionAction::Initialize, 1)],
            vec![staged_action(TendermintSessionAction::Advance, 1)],
            vec![staged_action(TendermintSessionAction::Cancel, 1)],
        ] {
            ensure_tendermint_phase_actions(BuiltIbcTxKind::TendermintUpdateChain, true, &actions)
                .unwrap();
        }

        ensure_tendermint_phase_actions(
            BuiltIbcTxKind::TendermintUpdateChain,
            false,
            &[staged_action(TendermintSessionAction::Finalize, 1)],
        )
        .unwrap();
        ensure_tendermint_phase_actions(BuiltIbcTxKind::Singleton, false, &[]).unwrap();
    }

    #[test]
    fn staged_tendermint_phase_rejects_gateway_action_mismatches() {
        for actions in [
            vec![staged_action(TendermintSessionAction::Finalize, 1)],
            vec![
                staged_action(TendermintSessionAction::Advance, 1),
                staged_action(TendermintSessionAction::Cancel, 1),
            ],
            vec![
                staged_action(TendermintSessionAction::Initialize, 1),
                staged_action(TendermintSessionAction::Initialize, 1),
            ],
            vec![
                staged_action(TendermintSessionAction::Advance, 1),
                staged_action(TendermintSessionAction::Initialize, 1),
            ],
        ] {
            assert!(ensure_tendermint_phase_actions(
                BuiltIbcTxKind::TendermintUpdateChain,
                true,
                &actions,
            )
            .is_err());
        }

        assert!(ensure_tendermint_phase_actions(
            BuiltIbcTxKind::TendermintUpdateChain,
            false,
            &[
                staged_action(TendermintSessionAction::Advance, 1),
                staged_action(TendermintSessionAction::Finalize, 1),
            ],
        )
        .is_err());
        assert!(ensure_tendermint_phase_actions(
            BuiltIbcTxKind::LegacyTendermintUpdateStep,
            false,
            &[staged_action(TendermintSessionAction::Finalize, 1)],
        )
        .is_err());
        assert!(ensure_tendermint_phase_actions(
            BuiltIbcTxKind::Singleton,
            false,
            &[staged_action(TendermintSessionAction::Advance, 1)],
        )
        .is_err());
    }

    #[test]
    fn staged_tendermint_phase_rejects_verification_across_session_nfts() {
        for actions in [
            vec![
                staged_action(TendermintSessionAction::Initialize, 1),
                staged_action(TendermintSessionAction::Advance, 2),
            ],
            vec![
                staged_action(TendermintSessionAction::Advance, 1),
                staged_action(TendermintSessionAction::Advance, 2),
            ],
        ] {
            let error = ensure_tendermint_phase_actions(
                BuiltIbcTxKind::TendermintUpdateChain,
                true,
                &actions,
            )
            .unwrap_err();
            assert!(error
                .to_string()
                .contains("verification links use different session NFTs"));
        }
    }

    #[test]
    fn misbehaviour_finalization_is_only_allowed_as_one_final_transaction() {
        let finalize = staged_action(TendermintSessionAction::FinalizeMisbehaviour, 1);
        ensure_tendermint_phase_actions(
            BuiltIbcTxKind::TendermintUpdateChain,
            false,
            &[finalize.clone()],
        )
        .unwrap();
        for (kind, rebuild, actions) in [
            (
                BuiltIbcTxKind::TendermintUpdateChain,
                true,
                vec![finalize.clone()],
            ),
            (
                BuiltIbcTxKind::LegacyTendermintUpdateStep,
                false,
                vec![finalize.clone()],
            ),
            (
                BuiltIbcTxKind::TendermintUpdateChain,
                false,
                vec![staged_action(TendermintSessionAction::Advance, 1), finalize],
            ),
        ] {
            assert!(ensure_tendermint_phase_actions(kind, rebuild, &actions).is_err());
        }
    }

    #[test]
    fn completed_tendermint_chain_requires_an_update_client_event() {
        let empty = TxSubmitResponse {
            tx_hash: "final-without-event".to_string(),
            height: Some(height(43)),
            events: vec![],
        };
        let error = ensure_completed_tendermint_chain_has_update_event(true, &empty).unwrap_err();
        assert!(error
            .to_string()
            .contains("returned no update_client event"));

        let update = TxSubmitResponse {
            tx_hash: "final-with-event".to_string(),
            height: Some(height(44)),
            events: vec![IbcEvent {
                event_type: "update_client".to_string(),
                attributes: vec![],
            }],
        };
        ensure_completed_tendermint_chain_has_update_event(true, &update).unwrap();
        let frozen = TxSubmitResponse {
            events: vec![IbcEvent {
                event_type: "client_misbehaviour".into(),
                attributes: vec![],
            }],
            ..update
        };
        ensure_completed_tendermint_chain_has_update_event(true, &frozen).unwrap();
    }

    #[test]
    fn rebuild_boundary_chain_and_singleton_do_not_require_an_update_client_event() {
        let empty = TxSubmitResponse {
            tx_hash: "tree-neutral-final".to_string(),
            height: Some(height(45)),
            events: vec![],
        };

        ensure_completed_tendermint_chain_has_update_event(false, &empty).unwrap();
    }

    fn probabilistic_client_state() -> AnyClientState {
        AnyClientState::Probabilistic(ProbabilisticClientState {
            chain_id: ChainId::from_string("cardano-1"),
            latest_height: height(10),
            frozen_height: None,
            current_epoch: 0,
            trusting_period: Duration::from_secs(60),
            upgrade_path: vec![],
            packet_lane_policy_id: vec![0x41; 28],
            host_state_nft_policy_id: HOST_STATE_NFT_POLICY_ID.to_vec(),
            host_state_nft_token_name: HOST_STATE_NFT_TOKEN_NAME.to_vec(),
            epoch_stake_distribution: vec![],
            epoch_nonce: vec![0; 32],
            slots_per_kes_period: 1,
            current_epoch_start_slot: 1,
            current_epoch_end_slot_exclusive: 2,
            system_start_unix_ns: 1,
            slot_length_ns: 1,
            epoch_contexts: vec![],
            latest_checkpoint_height: Some(height(10)),
            latest_checkpoint_block_hash: "checkpoint-10".to_string(),
            latest_checkpoint_epoch: 0,
            max_kes_evolutions: 62,
            latest_checkpoint_operational_certificate_counters: vec![],
            operational_certificate_counter_history_start_height: Some(height(10)),
            active_slot_coefficient_numerator: 1,
            active_slot_coefficient_denominator: 20,
            max_clock_drift: Duration::from_secs(10),
            latest_checkpoint_slot: 10,
            latest_checkpoint_timestamp: 11,
            epoch_context_challenges: vec![],
            latest_checkpoint_nonce_state: None,
            latest_checkpoint_pool_registry: None,
            latest_checkpoint_settlement_credit: None,
            latest_checkpoint_pool_production: None,
            randomness_stabilisation_window_slots: 0,
            storage_version: 3,
            verification_generation: 0,
            checkpoint_reference: vec![],
            storage_namespace: vec![],
            bootstrap_objects: vec![],
            bootstrap_pending: false,
            mithril_epoch: 0,
            mithril_aggregate_verification_key: String::new(),
            mithril_protocol_parameters_hash: String::new(),
        })
    }

    fn probabilistic_block(
        revision_height: u64,
        hash: &str,
    ) -> probabilistic_raw::ProbabilisticBlock {
        probabilistic_raw::ProbabilisticBlock {
            height: Some(probabilistic_raw::Height {
                revision_number: 0,
                revision_height,
            }),
            slot: revision_height,
            hash: hash.to_string(),
            epoch: 0,
            timestamp: 1,
            block_cbor: vec![],
            header_cbor: vec![],
        }
    }

    fn probabilistic_header(revision_height: u64, anchor_hash: &str) -> ProbabilisticHeader {
        ProbabilisticHeader {
            trusted_height: height(revision_height - 1),
            height: height(revision_height),
            timestamp: Timestamp::from_nanoseconds(1).expect("valid timestamp"),
            anchor_block: probabilistic_block(revision_height, anchor_hash),
            bridge_blocks: vec![],
            descendant_blocks: vec![],
            // Anchor/hash conflicts short-circuit before block CBOR root extraction.
            host_state_tx_hash: "host_tx".to_string(),
            host_state_tx_output_index: 0,
            new_epoch_context: None,
            is_checkpoint: false,
            observation_chunk: None,
        }
    }

    fn update_client(header: Option<AnyHeader>, consensus_height: ICSHeight) -> UpdateClient {
        UpdateClient {
            common: Attributes {
                client_id: client_id(),
                client_type: ClientType::CardanoProbabilistic,
                consensus_height,
            },
            header,
        }
    }

    #[test]
    fn latest_height_failure_is_unhealthy_even_when_client_states_probe_succeeds() {
        let error = cardano_latest_height_unhealthy_error(
            &CardanoError::Query("latest height unavailable".to_string()),
            Ok(()),
        );

        let message = error.to_string();
        assert!(message.contains("latest-height probe is required"));
        assert!(message.contains("client-states probe succeeded"));
        assert!(message.contains("latest-height/proof-serving is not ready"));
    }

    #[test]
    fn latest_height_failure_reports_client_states_probe_failure() {
        let error = cardano_latest_height_unhealthy_error(
            &CardanoError::Query("latest height unavailable".to_string()),
            Err(CardanoError::Query("client states unavailable".to_string())),
        );

        let message = error.to_string();
        assert!(message.contains("latest-height probe is required"));
        assert!(message.contains("client-states probe also failed"));
        assert!(message.contains("client states unavailable"));
    }

    #[test]
    fn proof_height_accepts_exact_requested_height() {
        let requested = ICSHeight::new(0, 42).expect("valid requested height");

        // Packet proofs must be tied to the exact query height Hermes requested.
        // Returning any other height would let Gateway silently prove another state.
        let proof_height = proof_height_from_response(
            Some(RawHeight {
                revision_number: 0,
                revision_height: 42,
            }),
            requested,
            "packet commitment",
        )
        .expect("valid proof height");

        assert_eq!(proof_height, requested);
    }

    #[test]
    fn proof_height_errors_when_gateway_omits_height() {
        let requested = ICSHeight::new(0, 10).expect("valid requested height");

        // Missing proof height used to fall back to the query height. Keep this
        // strict so Gateway omissions cannot hide proof serving bugs.
        let error = proof_height_from_response(None, requested, "packet commitment")
            .expect_err("missing proof height must fail");

        assert!(error.to_string().contains("omitted proof_height"));
        assert!(error.to_string().contains("0-10"));
    }

    #[test]
    fn proof_height_errors_when_gateway_returns_wrong_height() {
        let requested = ICSHeight::new(0, 10).expect("valid requested height");

        // A proof for an adjacent height is not equivalent: packet state may have
        // changed between accepted HostState anchors.
        let error = proof_height_from_response(
            Some(RawHeight {
                revision_number: 0,
                revision_height: 11,
            }),
            requested,
            "packet commitment",
        )
        .expect_err("mismatched proof height must fail");

        assert!(error.to_string().contains("proof height mismatch"));
        assert!(error.to_string().contains("requested 0-10"));
        assert!(error.to_string().contains("got 0-11"));
    }

    #[test]
    fn missing_update_header_is_skipped_when_not_strict() {
        let update = update_client(None, height(10));

        // Non-strict mode preserves the existing operational behavior for old
        // Gateway events that do not embed the submitted client message.
        assert!(submitted_cardano_update_header(&update, false)
            .expect("non-strict missing header")
            .is_none());
    }

    #[test]
    fn missing_update_header_errors_when_strict() {
        let update = update_client(None, height(10));

        // Strict mode is the production-safe path: without the submitted header,
        // Hermes cannot compare the event payload against an independent witness.
        let error = submitted_cardano_update_header(&update, true)
            .expect_err("strict missing header must fail");

        assert!(error
            .to_string()
            .contains("does not include the submitted header"));
    }

    #[test]
    fn misbehaviour_no_conflict_returns_no_evidence() {
        let submitted = AnyHeader::Probabilistic(probabilistic_header(10, "anchor_a"));
        let witness = submitted.clone();
        let update = update_client(Some(submitted.clone()), height(10));

        // Identical submitted and witness headers should be treated as a valid
        // client update, not as misbehaviour evidence.
        let evidence = cardano_misbehaviour_evidence(
            &update,
            &submitted,
            witness,
            &probabilistic_client_state(),
        )
        .expect("misbehaviour check succeeds");

        assert!(evidence.is_none());
    }

    #[test]
    fn misbehaviour_anchor_hash_conflict_returns_evidence() {
        let submitted = AnyHeader::Probabilistic(probabilistic_header(10, "anchor_a"));
        let witness = AnyHeader::Probabilistic(probabilistic_header(10, "anchor_b"));
        let update = UpdateClient {
            common: Attributes {
                client_id: client_id(),
                client_type: ClientType::CardanoProbabilistic,
                consensus_height: height(10),
            },
            header: Some(submitted.clone()),
        };

        // Probabilistic headers can prove conflict before root extraction when
        // the accepted anchor at the same height has a different block hash.
        let evidence = cardano_misbehaviour_evidence(
            &update,
            &submitted,
            witness,
            &probabilistic_client_state(),
        )
        .expect("misbehaviour check succeeds")
        .expect("conflicting anchors produce evidence");

        assert!(matches!(
            evidence.misbehaviour,
            AnyMisbehaviour::Probabilistic(_)
        ));
    }

    #[test]
    fn pool_metadata_uses_the_destination_clients_frozen_snapshot() {
        use ibc_relayer_types::clients::ics08_cardano_probabilistic::raw;
        let mut client = probabilistic_client_state();
        let AnyClientState::Probabilistic(state) = &mut client else {
            unreachable!()
        };
        let old = raw::PoolRegistrationBinding {
            pool_id: "pool-a".into(),
            vrf_key_hash: vec![1; 32],
            first_registration_slot: 0,
        };
        let next = raw::PoolRegistrationBinding {
            vrf_key_hash: vec![2; 32],
            ..old.clone()
        };
        state.latest_checkpoint_pool_registry = Some(raw::PoolRegistryState {
            epoch: 7,
            effective: vec![old],
            mark: vec![next],
            ..Default::default()
        });
        let mut header = probabilistic_header(11, "anchor");
        header.new_epoch_context = Some(raw::EpochContext {
            epoch: 8,
            stake_distribution: vec![raw::StakeDistributionEntry {
                pool_id: "pool-a".into(),
                stake: 123,
                vrf_key_hash: vec![9; 32],
                first_registration_slot: 999,
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut header = AnyHeader::Probabilistic(header);
        bind_probabilistic_pool_metadata(&mut header, &client).unwrap();
        let AnyHeader::Probabilistic(ref mut state) = header else {
            unreachable!()
        };
        let context = state.new_epoch_context.as_mut().unwrap();
        assert_eq!(context.stake_distribution[0].vrf_key_hash, vec![2; 32]);
        assert_eq!(context.stake_distribution[0].first_registration_slot, 0);
        assert_eq!(context.stake_distribution[0].stake, 123);
        context.epoch = 7;
        bind_probabilistic_pool_metadata(&mut header, &client).unwrap();
        let AnyHeader::Probabilistic(ref mut state) = header else {
            unreachable!()
        };
        let context = state.new_epoch_context.as_mut().unwrap();
        assert_eq!(context.stake_distribution[0].vrf_key_hash, vec![1; 32]);
        context.stake_distribution[0].pool_id = "invented-pool".into();
        assert!(bind_probabilistic_pool_metadata(&mut header, &client).is_err());
    }

    #[test]
    fn probabilistic_rootless_witness_detects_context_and_fork_conflicts() {
        use ibc_relayer_types::clients::ics08_cardano_probabilistic::raw;
        let mut submitted = probabilistic_header(10, "same-anchor");
        submitted.new_epoch_context = Some(raw::EpochContext {
            epoch: 7,
            epoch_nonce: vec![1; 32],
            stake_distribution: vec![raw::StakeDistributionEntry {
                pool_id: "pool-a".into(),
                stake: 100,
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut witness = submitted.clone();
        witness.is_checkpoint = true;
        witness.host_state_tx_hash.clear();
        let conflicts = |witness| {
            cardano_headers_conflict(
                &AnyHeader::Probabilistic(submitted.clone()),
                &AnyHeader::Probabilistic(witness),
                &probabilistic_client_state(),
            )
            .unwrap()
        };
        assert!(!conflicts(witness.clone()));
        witness
            .new_epoch_context
            .as_mut()
            .unwrap()
            .stake_distribution[0]
            .pool_id = "POOL-A".into();
        assert!(!conflicts(witness.clone()));
        witness.new_epoch_context.as_mut().unwrap().epoch_nonce = vec![2; 32];
        assert!(!conflicts(witness.clone()));
        witness
            .new_epoch_context
            .as_mut()
            .unwrap()
            .stake_distribution[0]
            .stake += 1;
        assert!(!conflicts(witness.clone()));
        witness.new_epoch_context = submitted.new_epoch_context.clone();
        witness.anchor_block.hash = "honest-fork".into();
        assert!(conflicts(witness));
    }

    #[test]
    fn bounded_probabilistic_witness_compares_only_settled_prefixes() {
        let mut submitted = probabilistic_header(12, "anchor-12");
        let mut witness = probabilistic_header(11, "anchor-11");
        witness.trusted_height = submitted.trusted_height;
        submitted.bridge_blocks = vec![witness.anchor_block.clone()];
        witness.descendant_blocks = vec![submitted.anchor_block.clone()];
        witness.descendant_blocks[0].hash = "temporary fork at 12".into();
        let original = AnyHeader::Probabilistic(submitted.clone());
        let update = update_client(Some(original.clone()), height(12));
        assert!(cardano_misbehaviour_evidence(
            &update,
            &original,
            AnyHeader::Probabilistic(witness.clone()),
            &probabilistic_client_state()
        )
        .unwrap()
        .is_none());
        submitted.bridge_blocks[0].hash = "conflicting settled block at 11".into();
        let original = AnyHeader::Probabilistic(submitted);
        assert!(cardano_misbehaviour_evidence(
            &update,
            &original,
            AnyHeader::Probabilistic(witness),
            &probabilistic_client_state()
        )
        .unwrap()
        .is_some());
    }

    #[test]
    fn misbehaviour_witness_wrong_height_errors() {
        let submitted = AnyHeader::Probabilistic(probabilistic_header(10, "anchor_a"));
        let witness = AnyHeader::Probabilistic(probabilistic_header(11, "anchor_a"));
        let update = update_client(Some(submitted.clone()), height(10));

        // Evidence requires a witness within the submitted window. A witness
        // above the submitted height means the independent query is unusable,
        // not conflicting.
        let error = cardano_misbehaviour_evidence(
            &update,
            &submitted,
            witness,
            &probabilistic_client_state(),
        )
        .expect_err("wrong witness height must fail");

        assert!(error
            .to_string()
            .contains("independent Cardano header height mismatch"));
    }

    #[test]
    fn probabilistic_evidence_is_encoded_as_msg_update_client_misbehaviour() {
        let misbehaviour = AnyMisbehaviour::Probabilistic(ProbabilisticMisbehaviour {
            client_id: client_id(),
            header1: probabilistic_header(10, "anchor_a"),
            header2: probabilistic_header(10, "anchor_b"),
            verified_observation_1: vec![],
            verified_observation_2: vec![],
        });

        // Hermes submits Cardano evidence through MsgUpdateClient with the
        // misbehaviour Any in `client_message`, matching the Gateway contract.
        let msg = ibc_relayer_types::core::ics02_client::msgs::update_client::MsgUpdateClient {
            client_id: client_id(),
            header: misbehaviour.into(),
            signer: "cardano-signer".parse().expect("valid signer"),
        };
        let raw: ibc_proto::ibc::core::client::v1::MsgUpdateClient = msg.into();
        let header = raw.client_message.expect("client message");

        assert_eq!(
            header.type_url,
            ibc_relayer_types::clients::ics08_cardano_probabilistic::misbehaviour::PROBABILISTIC_MISBEHAVIOUR_TYPE_URL
        );
        assert!(ProbabilisticMisbehaviour::decode_vec(&header.value).is_ok());
    }
}
