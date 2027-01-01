use std::time::Duration;

use prost::Message;
use serde_derive::{Deserialize, Serialize};

use ibc_proto::google::protobuf::Any;
use ibc_proto::Protobuf;

use crate::clients::ics08_cardano_probabilistic::error::Error;
use crate::clients::ics08_cardano_probabilistic::raw;
use crate::clients::ics08_cardano_probabilistic::validate_operational_certificate_counters;
use crate::core::ics02_client::client_state::ClientState as Ics2ClientState;
use crate::core::ics02_client::client_type::ClientType;
use crate::core::ics02_client::error::Error as Ics02Error;
use crate::core::ics24_host::identifier::ChainId;
use crate::Height;

pub const PROBABILISTIC_CLIENT_STATE_TYPE_URL: &str =
    "/ibc.lightclients.probabilistic.v1.ClientState";
pub const STORAGE_VERSION: u32 = 3;
const MAX_SUPPORTED_KES_EVOLUTIONS: u64 = 64;

type RawClientState = raw::ClientState;
type RawHeight = raw::Height;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientState {
    pub chain_id: ChainId,
    pub latest_height: Height,
    pub frozen_height: Option<Height>,
    pub current_epoch: u64,
    pub trusting_period: Duration,
    pub upgrade_path: Vec<String>,
    pub host_state_nft_policy_id: Vec<u8>,
    pub host_state_nft_token_name: Vec<u8>,
    pub epoch_stake_distribution: Vec<raw::StakeDistributionEntry>,
    pub epoch_nonce: Vec<u8>,
    pub slots_per_kes_period: u64,
    pub current_epoch_start_slot: u64,
    pub current_epoch_end_slot_exclusive: u64,
    pub system_start_unix_ns: u64,
    pub slot_length_ns: u64,
    pub epoch_contexts: Vec<raw::EpochContext>,
    pub latest_checkpoint_height: Option<Height>,
    pub latest_checkpoint_block_hash: String,
    pub latest_checkpoint_epoch: u64,
    pub max_kes_evolutions: u64,
    pub latest_checkpoint_operational_certificate_counters: Vec<raw::OperationalCertificateCounter>,
    pub operational_certificate_counter_history_start_height: Option<Height>,
    pub active_slot_coefficient_numerator: u64,
    pub active_slot_coefficient_denominator: u64,
    pub max_clock_drift: Duration,
    pub latest_checkpoint_slot: u64,
    pub latest_checkpoint_timestamp: u64,
    pub packet_lane_policy_id: Vec<u8>,
    pub epoch_context_challenges: Vec<raw::EpochContextChallenge>,
    pub latest_checkpoint_nonce_state: Option<raw::PraosNonceState>,
    pub latest_checkpoint_pool_registry: Option<raw::PoolRegistryState>,
    pub latest_checkpoint_settlement_credit: Option<raw::SettlementCreditState>,
    pub latest_checkpoint_pool_production: Option<raw::PoolProductionHistory>,
    pub randomness_stabilisation_window_slots: u64,
    pub storage_version: u32,
    pub verification_generation: u64,
    pub checkpoint_reference: Vec<u8>,
    pub storage_namespace: Vec<u8>,
    pub bootstrap_objects: Vec<u8>,
    pub bootstrap_pending: bool,
    pub mithril_epoch: u64,
    pub mithril_aggregate_verification_key: String,
    pub mithril_protocol_parameters_hash: String,
}

impl ClientState {
    /// Latest Cardano block whose chain progression has been authenticated.
    /// This can be ahead of `latest_height`, but it has no IBC commitment root.
    pub fn latest_verified_height(&self) -> Height {
        self.latest_checkpoint_height.unwrap_or(self.latest_height)
    }
}

impl Ics2ClientState for ClientState {
    fn chain_id(&self) -> ChainId {
        self.chain_id.clone()
    }

    fn client_type(&self) -> ClientType {
        ClientType::CardanoProbabilistic
    }

    fn latest_height(&self) -> Height {
        self.latest_height
    }

    fn frozen_height(&self) -> Option<Height> {
        self.frozen_height
    }

    fn expired(&self, elapsed: Duration) -> bool {
        elapsed >= self.trusting_period
    }
}

impl Protobuf<RawClientState> for ClientState {}

impl TryFrom<RawClientState> for ClientState {
    type Error = Error;

    fn try_from(raw: RawClientState) -> Result<Self, Self::Error> {
        if raw.storage_version != STORAGE_VERSION {
            return Err(Error::invalid_field(
                "storage_version",
                format!("only snapshot storage version {STORAGE_VERSION} is supported"),
            ));
        }
        if raw.verification_generation == 0
            || raw.checkpoint_reference.len() != 32
            || raw.storage_namespace.len() != 32
        {
            return Err(Error::invalid_field(
                "checkpoint_reference",
                "client requires a generation, namespace and checkpoint reference".to_owned(),
            ));
        }

        let RawClientState {
            chain_id: raw_chain_id,
            latest_height,
            frozen_height,
            current_epoch,
            trusting_period,
            upgrade_path,
            host_state_nft_policy_id,
            host_state_nft_token_name,
            epoch_stake_distribution,
            epoch_nonce,
            slots_per_kes_period,
            current_epoch_start_slot,
            current_epoch_end_slot_exclusive,
            system_start_unix_ns,
            slot_length_ns,
            epoch_contexts,
            latest_checkpoint_height,
            latest_checkpoint_block_hash,
            latest_checkpoint_epoch,
            max_kes_evolutions,
            latest_checkpoint_operational_certificate_counters,
            operational_certificate_counter_history_start_height,
            active_slot_coefficient_numerator,
            active_slot_coefficient_denominator,
            max_clock_drift,
            latest_checkpoint_slot,
            latest_checkpoint_timestamp,
            packet_lane_policy_id,
            epoch_context_challenges,
            latest_checkpoint_nonce_state,
            latest_checkpoint_pool_registry,
            latest_checkpoint_settlement_credit,
            latest_checkpoint_pool_production,
            randomness_stabilisation_window_slots,
            storage_version,
            verification_generation,
            checkpoint_reference,
            storage_namespace,
            bootstrap_objects,
            bootstrap_pending,
            mithril_epoch,
            mithril_aggregate_verification_key,
            mithril_protocol_parameters_hash,
        } = raw;

        let chain_id = ChainId::from_string(&raw_chain_id);

        let latest_height = latest_height
            .ok_or_else(|| Error::missing_field("latest_height"))?
            .try_into()?;

        let frozen_height = frozen_height.and_then(|h| h.try_into().ok());

        let latest_checkpoint_height = latest_checkpoint_height
            .map(TryInto::try_into)
            .transpose()?;

        let operational_certificate_counter_history_start_height =
            operational_certificate_counter_history_start_height
                .map(TryInto::try_into)
                .transpose()?;

        if let Some(checkpoint_height) = latest_checkpoint_height {
            if checkpoint_height < latest_height {
                return Err(Error::invalid_field(
                    "latest_checkpoint_height",
                    format!(
                        "must not be older than latest_height ({latest_height}), got {checkpoint_height}"
                    ),
                ));
            }
            if latest_checkpoint_block_hash.trim().is_empty() {
                return Err(Error::missing_field("latest_checkpoint_block_hash"));
            }
        } else if !latest_checkpoint_block_hash.is_empty()
            || latest_checkpoint_epoch != 0
            || latest_checkpoint_slot != 0
            || latest_checkpoint_timestamp != 0
        {
            return Err(Error::invalid_field(
                "latest_checkpoint_height",
                "checkpoint hash, epoch, slot, and timestamp require a checkpoint height"
                    .to_string(),
            ));
        }

        let trusting_period = required_duration(trusting_period, "trusting_period")?;
        let max_clock_drift = required_duration(max_clock_drift, "max_clock_drift")?;
        if max_clock_drift.is_zero() {
            return Err(Error::invalid_field(
                "max_clock_drift",
                "must be greater than zero".to_string(),
            ));
        }

        if packet_lane_policy_id.len() != 28 {
            return Err(Error::invalid_field(
                "packet_lane_policy_id",
                "expected 28 bytes".to_string(),
            ));
        }
        if host_state_nft_policy_id.is_empty() {
            return Err(Error::missing_field("host_state_nft_policy_id"));
        }

        if host_state_nft_policy_id.len() != 28 {
            return Err(Error::invalid_field(
                "host_state_nft_policy_id",
                format!("expected 28 bytes, got {}", host_state_nft_policy_id.len()),
            ));
        }
        if epoch_nonce.len() != 32 {
            return Err(Error::invalid_field(
                "epoch_nonce",
                format!("expected 32 bytes, got {}", epoch_nonce.len()),
            ));
        }
        if slots_per_kes_period == 0 {
            return Err(Error::invalid_field(
                "slots_per_kes_period",
                "must be greater than zero".to_string(),
            ));
        }
        if current_epoch_end_slot_exclusive <= current_epoch_start_slot {
            return Err(Error::invalid_field(
                "current_epoch_end_slot_exclusive",
                "must be greater than current_epoch_start_slot".to_string(),
            ));
        }
        if system_start_unix_ns == 0 {
            return Err(Error::invalid_field(
                "system_start_unix_ns",
                "must be greater than zero".to_string(),
            ));
        }
        if slot_length_ns == 0 {
            return Err(Error::invalid_field(
                "slot_length_ns",
                "must be greater than zero".to_string(),
            ));
        }
        if max_kes_evolutions == 0 || max_kes_evolutions > MAX_SUPPORTED_KES_EVOLUTIONS {
            return Err(Error::invalid_field(
                "max_kes_evolutions",
                format!("must be between 1 and {MAX_SUPPORTED_KES_EVOLUTIONS}"),
            ));
        }
        if active_slot_coefficient_numerator == 0 {
            return Err(Error::invalid_field(
                "active_slot_coefficient_numerator",
                "must be greater than zero".to_string(),
            ));
        }
        if active_slot_coefficient_denominator == 0 {
            return Err(Error::invalid_field(
                "active_slot_coefficient_denominator",
                "must be greater than zero".to_string(),
            ));
        }
        if active_slot_coefficient_numerator > active_slot_coefficient_denominator {
            return Err(Error::invalid_field(
                "active_slot_coefficient_numerator",
                "active slot coefficient must not exceed one".to_string(),
            ));
        }
        if latest_checkpoint_height.is_some() {
            if latest_checkpoint_timestamp == 0 {
                if latest_checkpoint_slot != 0 || latest_checkpoint_height != Some(latest_height) {
                    return Err(Error::invalid_field(
                        "latest_checkpoint_timestamp",
                        "missing timestamp is only valid for a legacy root-bearing checkpoint at latest_height"
                            .to_string(),
                    ));
                }
            } else {
                let expected_timestamp = latest_checkpoint_slot
                    .checked_mul(slot_length_ns)
                    .and_then(|slot_offset| system_start_unix_ns.checked_add(slot_offset))
                    .ok_or_else(|| {
                        Error::invalid_field(
                            "latest_checkpoint_slot",
                            "slot-derived timestamp overflows uint64".to_string(),
                        )
                    })?;
                if latest_checkpoint_timestamp != expected_timestamp {
                    return Err(Error::invalid_field(
                        "latest_checkpoint_timestamp",
                        format!(
                            "does not match slot {latest_checkpoint_slot} timestamp {expected_timestamp}"
                        ),
                    ));
                }
            }
        }
        validate_operational_certificate_counters(
            &latest_checkpoint_operational_certificate_counters,
            "latest_checkpoint_operational_certificate_counters",
        )?;

        Ok(Self {
            chain_id,
            latest_height,
            frozen_height,
            current_epoch,
            trusting_period,
            upgrade_path,
            host_state_nft_policy_id,
            host_state_nft_token_name,
            epoch_stake_distribution,
            epoch_nonce,
            slots_per_kes_period,
            current_epoch_start_slot,
            current_epoch_end_slot_exclusive,
            system_start_unix_ns,
            slot_length_ns,
            epoch_contexts,
            latest_checkpoint_height,
            latest_checkpoint_block_hash,
            latest_checkpoint_epoch,
            max_kes_evolutions,
            latest_checkpoint_operational_certificate_counters,
            operational_certificate_counter_history_start_height,
            active_slot_coefficient_numerator,
            active_slot_coefficient_denominator,
            max_clock_drift,
            latest_checkpoint_slot,
            latest_checkpoint_timestamp,
            packet_lane_policy_id,
            epoch_context_challenges,
            latest_checkpoint_nonce_state,
            latest_checkpoint_pool_registry,
            latest_checkpoint_settlement_credit,
            latest_checkpoint_pool_production,
            randomness_stabilisation_window_slots,
            storage_version,
            verification_generation,
            checkpoint_reference,
            storage_namespace,
            bootstrap_objects,
            bootstrap_pending,
            mithril_epoch,
            mithril_aggregate_verification_key,
            mithril_protocol_parameters_hash,
        })
    }
}

impl From<ClientState> for RawClientState {
    fn from(value: ClientState) -> Self {
        RawClientState {
            chain_id: value.chain_id.to_string(),
            latest_height: Some(value.latest_height.into()),
            frozen_height: value.frozen_height.map(Into::into),
            current_epoch: value.current_epoch,
            trusting_period: Some(duration_to_proto(value.trusting_period)),
            upgrade_path: value.upgrade_path,
            host_state_nft_policy_id: value.host_state_nft_policy_id,
            host_state_nft_token_name: value.host_state_nft_token_name,
            epoch_stake_distribution: value.epoch_stake_distribution,
            epoch_nonce: value.epoch_nonce,
            slots_per_kes_period: value.slots_per_kes_period,
            current_epoch_start_slot: value.current_epoch_start_slot,
            current_epoch_end_slot_exclusive: value.current_epoch_end_slot_exclusive,
            system_start_unix_ns: value.system_start_unix_ns,
            slot_length_ns: value.slot_length_ns,
            epoch_contexts: value.epoch_contexts,
            latest_checkpoint_height: value.latest_checkpoint_height.map(Into::into),
            latest_checkpoint_block_hash: value.latest_checkpoint_block_hash,
            latest_checkpoint_epoch: value.latest_checkpoint_epoch,
            max_kes_evolutions: value.max_kes_evolutions,
            latest_checkpoint_operational_certificate_counters: value
                .latest_checkpoint_operational_certificate_counters,
            operational_certificate_counter_history_start_height: value
                .operational_certificate_counter_history_start_height
                .map(Into::into),
            active_slot_coefficient_numerator: value.active_slot_coefficient_numerator,
            active_slot_coefficient_denominator: value.active_slot_coefficient_denominator,
            max_clock_drift: Some(duration_to_proto(value.max_clock_drift)),
            latest_checkpoint_slot: value.latest_checkpoint_slot,
            latest_checkpoint_timestamp: value.latest_checkpoint_timestamp,
            packet_lane_policy_id: value.packet_lane_policy_id,
            epoch_context_challenges: value.epoch_context_challenges,
            latest_checkpoint_nonce_state: value.latest_checkpoint_nonce_state,
            latest_checkpoint_pool_registry: value.latest_checkpoint_pool_registry,
            latest_checkpoint_settlement_credit: value.latest_checkpoint_settlement_credit,
            latest_checkpoint_pool_production: value.latest_checkpoint_pool_production,
            randomness_stabilisation_window_slots: value.randomness_stabilisation_window_slots,
            storage_version: value.storage_version,
            verification_generation: value.verification_generation,
            checkpoint_reference: value.checkpoint_reference,
            storage_namespace: value.storage_namespace,
            bootstrap_objects: value.bootstrap_objects,
            bootstrap_pending: value.bootstrap_pending,
            mithril_epoch: value.mithril_epoch,
            mithril_aggregate_verification_key: value.mithril_aggregate_verification_key,
            mithril_protocol_parameters_hash: value.mithril_protocol_parameters_hash,
        }
    }
}

impl TryFrom<RawHeight> for Height {
    type Error = Error;

    fn try_from(raw: RawHeight) -> Result<Self, Self::Error> {
        Height::new(raw.revision_number, raw.revision_height).map_err(|e| {
            Error::height_conversion(format!(
                "failed to construct height from revision_number={}, revision_height={}: {e}",
                raw.revision_number, raw.revision_height
            ))
        })
    }
}

impl From<Height> for RawHeight {
    fn from(value: Height) -> Self {
        RawHeight {
            revision_number: value.revision_number(),
            revision_height: value.revision_height(),
        }
    }
}

fn duration_from_proto(d: ibc_proto::google::protobuf::Duration) -> Result<Duration, Error> {
    let secs = u64::try_from(d.seconds)
        .map_err(|_| Error::timestamp_conversion("negative duration seconds".to_string()))?;

    let nanos = u32::try_from(d.nanos)
        .map_err(|_| Error::timestamp_conversion("negative duration nanos".to_string()))?;
    if nanos >= 1_000_000_000 {
        return Err(Error::timestamp_conversion(
            "duration nanos must be less than 1000000000".to_string(),
        ));
    }

    Ok(Duration::new(secs, nanos))
}

fn required_duration(
    duration: Option<ibc_proto::google::protobuf::Duration>,
    field: &'static str,
) -> Result<Duration, Error> {
    duration
        .ok_or_else(|| Error::missing_field(field))
        .and_then(duration_from_proto)
}

fn duration_to_proto(d: Duration) -> ibc_proto::google::protobuf::Duration {
    ibc_proto::google::protobuf::Duration {
        seconds: d.as_secs() as i64,
        nanos: d.subsec_nanos() as i32,
    }
}

impl Protobuf<Any> for ClientState {}

impl TryFrom<Any> for ClientState {
    type Error = Ics02Error;

    fn try_from(raw_any: Any) -> Result<Self, Ics02Error> {
        use core::ops::Deref;

        fn decode_state(bytes: &[u8]) -> Result<ClientState, Error> {
            RawClientState::decode(bytes)
                .map_err(Error::decode)?
                .try_into()
        }

        match raw_any.type_url.as_str() {
            PROBABILISTIC_CLIENT_STATE_TYPE_URL => {
                decode_state(raw_any.value.deref()).map_err(Into::into)
            }
            _ => Err(Ics02Error::unknown_client_state_type(raw_any.type_url)),
        }
    }
}

impl From<ClientState> for Any {
    fn from(value: ClientState) -> Self {
        Any {
            type_url: PROBABILISTIC_CLIENT_STATE_TYPE_URL.to_string(),
            value: Protobuf::<RawClientState>::encode_vec(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter(pool_byte: u8, sequence_number: u64) -> raw::OperationalCertificateCounter {
        raw::OperationalCertificateCounter {
            pool_id: vec![pool_byte; 28],
            sequence_number,
        }
    }

    fn stake_entry(pool_id: &str, stake: u64) -> raw::StakeDistributionEntry {
        raw::StakeDistributionEntry {
            pool_id: pool_id.to_string(),
            stake,
            vrf_key_hash: vec![3; 32],
            first_registration_slot: 1,
            relative_stake_numerator: stake,
            relative_stake_denominator: 100,
        }
    }

    fn raw_client_state() -> RawClientState {
        RawClientState {
            storage_version: 3,
            verification_generation: 1,
            checkpoint_reference: vec![1; 32],
            storage_namespace: vec![2; 32],
            chain_id: "cardano-preprod".to_string(),
            latest_height: Some(RawHeight {
                revision_number: 0,
                revision_height: 10,
            }),
            trusting_period: Some(ibc_proto::google::protobuf::Duration {
                seconds: 86_400,
                nanos: 0,
            }),
            host_state_nft_policy_id: vec![1; 28],
            packet_lane_policy_id: vec![4; 28],
            epoch_nonce: vec![2; 32],
            slots_per_kes_period: 129_600,
            current_epoch_start_slot: 1,
            current_epoch_end_slot_exclusive: 2,
            system_start_unix_ns: 1,
            slot_length_ns: 1,
            max_kes_evolutions: 62,
            active_slot_coefficient_numerator: 1,
            active_slot_coefficient_denominator: 20,
            max_clock_drift: Some(ibc_proto::google::protobuf::Duration {
                seconds: 10,
                nanos: 0,
            }),
            operational_certificate_counter_history_start_height: Some(RawHeight {
                revision_number: 0,
                revision_height: 10,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn rejects_unsupported_storage_formats() {
        for version in [0, 1, 2, 4] {
            let mut raw = raw_client_state();
            raw.storage_version = version;
            assert!(ClientState::try_from(raw).is_err());
        }
        let mut raw = raw_client_state();
        raw.verification_generation = 0;
        assert!(ClientState::try_from(raw).is_err());
    }

    #[test]
    fn checkpoint_nonce_state_survives_protobuf_round_trip() {
        let mut raw = raw_client_state();
        raw.latest_checkpoint_nonce_state = Some(raw::PraosNonceState {
            epoch_nonce: vec![2; 32],
            evolving_nonce: vec![3; 32],
            candidate_nonce: vec![4; 32],
            last_applied_block_nonce: vec![5; 32],
            last_epoch_block_nonce: Vec::new(),
        });
        raw.randomness_stabilisation_window_slots = 172_800;
        raw.latest_checkpoint_pool_registry = Some(raw::test_pool_registry());
        raw.latest_checkpoint_settlement_credit = Some(raw::test_settlement_credit());
        raw.latest_checkpoint_pool_production = Some(raw::test_pool_production());
        let state = ClientState::try_from(raw.clone()).unwrap();
        let any: Any = state.into();
        let decoded = ClientState::try_from(any).unwrap();
        let restored: RawClientState = decoded.into();
        assert_eq!(
            restored.latest_checkpoint_nonce_state,
            raw.latest_checkpoint_nonce_state
        );
        assert_eq!(restored.randomness_stabilisation_window_slots, 172_800);
        assert_eq!(
            restored.latest_checkpoint_pool_production,
            raw.latest_checkpoint_pool_production
        );
        assert_eq!(
            restored.latest_checkpoint_settlement_credit,
            raw.latest_checkpoint_settlement_credit
        );
        assert_eq!(
            restored.latest_checkpoint_pool_registry,
            raw.latest_checkpoint_pool_registry
        );
    }

    #[test]
    fn state_without_checkpoint_uses_latest_consensus_height_as_verified_height() {
        let state = ClientState::try_from(raw_client_state()).unwrap();
        assert_eq!(state.latest_verified_height(), state.latest_height);
    }

    #[test]
    fn checkpoint_state_uses_newer_verified_height_without_changing_latest_height() {
        let mut raw = raw_client_state();
        raw.latest_checkpoint_height = Some(RawHeight {
            revision_number: 0,
            revision_height: 20,
        });
        raw.latest_checkpoint_block_hash = "checkpoint-20".to_string();
        raw.latest_checkpoint_epoch = 8;
        raw.latest_checkpoint_slot = 20;
        raw.latest_checkpoint_timestamp = 21;

        let state = ClientState::try_from(raw).unwrap();
        assert_eq!(state.latest_height.revision_height(), 10);
        assert_eq!(state.latest_verified_height().revision_height(), 20);
    }

    #[test]
    fn any_round_trip_preserves_current_probabilistic_state() {
        let sequence_above_u32 = u64::from(u32::MAX) + 1;
        let mut raw = raw_client_state();
        raw.latest_checkpoint_height = Some(RawHeight {
            revision_number: 0,
            revision_height: 10,
        });
        raw.latest_checkpoint_block_hash = "checkpoint-10".to_string();
        raw.latest_checkpoint_epoch = 7;
        raw.latest_checkpoint_slot = 10;
        raw.latest_checkpoint_timestamp = 11;
        raw.max_kes_evolutions = 62;
        raw.epoch_stake_distribution = vec![stake_entry("pool-a", 40)];
        raw.epoch_contexts = vec![raw::EpochContext {
            epoch: 7,
            stake_distribution: vec![stake_entry("pool-b", 60)],
            epoch_nonce: vec![4; 32],
            slots_per_kes_period: 129_600,
            epoch_start_slot: 1,
            epoch_end_slot_exclusive: 100,
        }];
        raw.latest_checkpoint_operational_certificate_counters =
            vec![counter(1, 3), counter(2, sequence_above_u32)];
        raw.epoch_context_challenges = vec![raw::EpochContextChallenge {
            epoch: 7,
            usable_after_unix_ns: 1_700_000_180_000_000_000,
        }];
        raw.mithril_epoch = 7;
        raw.mithril_aggregate_verification_key = "7b7d".to_string();
        raw.mithril_protocol_parameters_hash = "ab".repeat(32);

        let any = Any {
            type_url: PROBABILISTIC_CLIENT_STATE_TYPE_URL.to_string(),
            value: raw.encode_to_vec(),
        };
        let decoded = ClientState::try_from(any).expect("client state must decode");
        assert_eq!(decoded.max_kes_evolutions, 62);
        assert_eq!(decoded.active_slot_coefficient_numerator, 1);
        assert_eq!(decoded.active_slot_coefficient_denominator, 20);
        assert_eq!(decoded.max_clock_drift, Duration::from_secs(10));
        assert_eq!(decoded.latest_checkpoint_slot, 10);
        assert_eq!(decoded.latest_checkpoint_timestamp, 11);
        assert_eq!(decoded.mithril_epoch, 7);
        assert_eq!(
            decoded.epoch_context_challenges,
            raw.epoch_context_challenges
        );
        assert_eq!(
            decoded.epoch_stake_distribution[0].relative_stake_numerator,
            40
        );
        assert_eq!(
            decoded.epoch_contexts[0].stake_distribution[0].relative_stake_denominator,
            100
        );
        assert_eq!(
            decoded.operational_certificate_counter_history_start_height,
            Some(Height::new(0, 10).unwrap())
        );
        assert_eq!(
            decoded.latest_checkpoint_operational_certificate_counters,
            vec![counter(1, 3), counter(2, sequence_above_u32)]
        );

        let reencoded: Any = decoded.into();
        let round_trip = RawClientState::decode(reencoded.value.as_slice())
            .expect("round-trip client state must decode");
        assert_eq!(round_trip, raw);
    }

    #[test]
    fn rejects_unsupported_max_kes_evolutions() {
        for value in [0, MAX_SUPPORTED_KES_EVOLUTIONS + 1] {
            let mut raw = raw_client_state();
            raw.max_kes_evolutions = value;
            assert!(ClientState::try_from(raw).is_err());
        }
    }

    #[test]
    fn rejects_invalid_active_slot_coefficient() {
        for (numerator, denominator) in [(0, 20), (1, 0), (21, 20)] {
            let mut raw = raw_client_state();
            raw.active_slot_coefficient_numerator = numerator;
            raw.active_slot_coefficient_denominator = denominator;
            assert!(ClientState::try_from(raw).is_err());
        }
    }

    #[test]
    fn rejects_invalid_max_clock_drift() {
        for max_clock_drift in [
            None,
            Some(ibc_proto::google::protobuf::Duration {
                seconds: 0,
                nanos: 0,
            }),
            Some(ibc_proto::google::protobuf::Duration {
                seconds: -1,
                nanos: 0,
            }),
            Some(ibc_proto::google::protobuf::Duration {
                seconds: 0,
                nanos: 1_000_000_000,
            }),
        ] {
            let mut raw = raw_client_state();
            raw.max_clock_drift = max_clock_drift;
            assert!(ClientState::try_from(raw).is_err());
        }
    }

    #[test]
    fn rejects_inconsistent_checkpoint_temporal_cursor() {
        let mut missing_timestamp = raw_client_state();
        missing_timestamp.latest_checkpoint_height = Some(RawHeight {
            revision_number: 0,
            revision_height: 20,
        });
        missing_timestamp.latest_checkpoint_block_hash = "checkpoint-20".to_string();
        assert!(ClientState::try_from(missing_timestamp).is_err());

        let mut mismatched_timestamp = raw_client_state();
        mismatched_timestamp.latest_checkpoint_height = Some(RawHeight {
            revision_number: 0,
            revision_height: 10,
        });
        mismatched_timestamp.latest_checkpoint_block_hash = "checkpoint-10".to_string();
        mismatched_timestamp.latest_checkpoint_slot = 10;
        mismatched_timestamp.latest_checkpoint_timestamp = 12;
        assert!(ClientState::try_from(mismatched_timestamp).is_err());

        let mut cursor_without_height = raw_client_state();
        cursor_without_height.latest_checkpoint_slot = 10;
        cursor_without_height.latest_checkpoint_timestamp = 11;
        assert!(ClientState::try_from(cursor_without_height).is_err());
    }

    #[test]
    fn rejects_noncanonical_operational_certificate_counters() {
        let cases = [
            vec![raw::OperationalCertificateCounter {
                pool_id: vec![1; 27],
                sequence_number: 1,
            }],
            vec![counter(1, 0)],
            vec![counter(1, 1), counter(1, 2)],
            vec![counter(2, 1), counter(1, 2)],
        ];

        for counters in cases {
            let mut raw = raw_client_state();
            raw.latest_checkpoint_operational_certificate_counters = counters;
            assert!(ClientState::try_from(raw).is_err());
        }
    }

    #[test]
    fn snapshot_clients_do_not_require_inline_counter_rollback_metadata() {
        let mut missing = raw_client_state();
        missing.operational_certificate_counter_history_start_height = None;
        assert!(ClientState::try_from(missing).is_ok());

        let mut newer_than_latest = raw_client_state();
        newer_than_latest.operational_certificate_counter_history_start_height = Some(RawHeight {
            revision_number: 0,
            revision_height: 11,
        });
        assert!(ClientState::try_from(newer_than_latest).is_ok());
    }
}
