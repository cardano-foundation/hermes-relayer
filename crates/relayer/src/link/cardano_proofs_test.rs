//! Drive proof selection and dispatch through real ChainHandle requests.
use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicUsize, Ordering as AtomicOrdering},
    Arc, Mutex,
};
use std::thread;

use ibc_relayer_types::clients::ics07_tendermint::{
    client_state::{AllowUpdate, ClientState as TmClientState},
    consensus_state::ConsensusState as TmConsensusState,
    header::Header as TmHeader,
};
use ibc_relayer_types::core::ics02_client::{
    events::NewBlock, header::AnyHeader, trust_threshold::TrustThreshold,
};
use ibc_relayer_types::core::ics04_channel::timeout::TimeoutHeight;
use ibc_relayer_types::core::ics23_commitment::{
    commitment::CommitmentRoot, merkle::MerkleProof, specs::ProofSpecs,
};
use ibc_relayer_types::core::ics24_host::identifier::ChainId;
use prost::Message;

use crate::chain::handle::{BaseChainHandle, ChainRequest};
use crate::client_state::AnyClientState;
use crate::consensus_state::AnyConsensusState;
use crate::error::Error;

fn height(n: u64) -> Height {
    Height::new(0, n).unwrap()
}
fn time(seconds: u64) -> Timestamp {
    Timestamp::from_nanoseconds(seconds * 1_000_000_000).unwrap()
}

fn packet(sequence: u64) -> Packet {
    Packet {
        sequence: sequence.into(),
        source_port: PortId::transfer(),
        source_channel: ChannelId::new(0),
        destination_port: PortId::transfer(),
        destination_channel: ChannelId::new(7),
        data: br#"{"denom":"inj","amount":"1","sender":"sender","receiver":"receiver"}"#.to_vec(),
        timeout_height: TimeoutHeight::Never,
        timeout_timestamp: time(300),
    }
}

fn operation(sequence: u64, event_height: u64, ack: bool, delay: Duration) -> OperationalData {
    let event = if ack {
        IbcEvent::WriteAcknowledgement(WriteAcknowledgement {
            packet: packet(sequence),
            ack: b"{\"result\":\"AQ==\"}".to_vec(),
        })
    } else {
        IbcEvent::SendPacket(SendPacket {
            packet: packet(sequence),
        })
    };
    let mut data = OperationalData::new(
        height(event_height),
        OperationalDataTarget::Destination,
        TrackingId::new_static("ready-proof-test"),
        delay,
    );
    data.push(TransitMessage {
        event_with_height: IbcEventWithHeight::new(event, height(event_height)),
        msg: Any {
            type_url: "/original/proof".into(),
            value: vec![sequence as u8],
        },
    });
    data
}

struct State {
    retained: BTreeMap<Height, u64>,
    missing: BTreeSet<(u64, u64)>,
    ack_queries: Vec<Vec<Sequence>>,
    channel_queries: usize,
    fail_acks: bool,
    unavailable_proofs: bool,
    wrong_leaf: bool,
    discovery_fails: bool,
    height_listings: usize,
    frozen: bool,
    source_height: u64,
    queries: Vec<(Height, Sequence)>,
    updates: Vec<Height>,
    packets: Vec<Vec<Any>>,
    remaining: Option<Duration>,
    delay_queries: Vec<Height>,
    pause_header: Option<(
        crossbeam_channel::Sender<Height>,
        crossbeam_channel::Receiver<()>,
    )>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            retained: BTreeMap::from([(height(5), 90)]),
            missing: BTreeSet::new(),
            ack_queries: vec![],
            channel_queries: 0,
            fail_acks: false,
            unavailable_proofs: false,
            wrong_leaf: false,
            discovery_fails: false,
            height_listings: 0,
            frozen: false,
            source_height: 40,
            queries: vec![],
            updates: vec![],
            packets: vec![],
            remaining: Some(Duration::from_secs(9)),
            delay_queries: vec![],
            pause_header: None,
        }
    }
}

fn runtime(
    config: ChainConfig,
    source_id: ChainId,
    state: Arc<Mutex<State>>,
) -> (BaseChainHandle, thread::JoinHandle<()>) {
    let (sender, receiver) = crossbeam_channel::unbounded();
    let handle = BaseChainHandle::new(config.id().clone(), sender);
    let source = matches!(config, ChainConfig::CosmosSdk(_));
    let worker = thread::spawn(move || {
        for (_, request) in receiver {
            let mut state = state.lock().unwrap();
            let latest = *state.retained.keys().next_back().unwrap();
            match request {
                ChainRequest::Config { reply_to } => {
                    reply_to.send(Ok(config.clone())).unwrap();
                }
                ChainRequest::QueryApplicationStatus { reply_to } => {
                    reply_to
                        .send(Ok(ChainStatus {
                            height: height(if source { state.source_height } else { 100 }),
                            timestamp: time(100),
                        }))
                        .unwrap();
                }
                ChainRequest::Signer { reply_to } => {
                    reply_to.send(Ok("relayer".parse().unwrap())).unwrap();
                }
                ChainRequest::QueryClientState { reply_to, .. } => {
                    let mut client = TmClientState::new(
                        source_id.clone(),
                        TrustThreshold::ONE_THIRD,
                        Duration::from_secs(60),
                        Duration::from_secs(120),
                        Duration::from_secs(5),
                        latest,
                        ProofSpecs::cosmos(),
                        vec![],
                        AllowUpdate {
                            after_expiry: false,
                            after_misbehaviour: false,
                        },
                    )
                    .unwrap();
                    if state.frozen {
                        client.frozen_height = Some(height(1));
                    }
                    reply_to
                        .send(Ok((AnyClientState::Tendermint(client), None)))
                        .unwrap();
                }
                ChainRequest::QueryConsensusStateHeights { reply_to, .. } => {
                    state.height_listings += 1;
                    reply_to
                        .send(if state.discovery_fails {
                            Err(Error::query("discovery unavailable".into()))
                        } else {
                            Ok(state.retained.keys().copied().collect())
                        })
                        .unwrap();
                }
                ChainRequest::QueryConsensusState {
                    request, reply_to, ..
                } => {
                    let result = state
                        .retained
                        .get(&request.consensus_height)
                        .map(|timestamp| {
                            (
                                AnyConsensusState::Tendermint(TmConsensusState::new(
                                    CommitmentRoot::from_bytes(&[1; 32]),
                                    tendermint::Time::from_unix_timestamp(*timestamp as i64, 0)
                                        .unwrap(),
                                    tendermint::Hash::Sha256([2; 32]),
                                )),
                                None,
                            )
                        });
                    reply_to
                        .send(result.ok_or_else(|| Error::query("missing root".into())))
                        .unwrap();
                }
                ChainRequest::QueryChannel { reply_to, .. } => {
                    state.channel_queries += 1;
                    use ibc_relayer_types::core::ics04_channel::channel::{
                        Counterparty, UpgradeState,
                    };
                    reply_to
                        .send(Ok((
                            ChannelEnd::new(
                                ChannelState::Open(UpgradeState::NotUpgrading),
                                Ordering::Unordered,
                                Counterparty::new(
                                    PortId::transfer(),
                                    Some(ChannelId::new(if source { 7 } else { 0 })),
                                ),
                                vec![ConnectionId::new(0)],
                                "ics20-1".parse().unwrap(),
                                1.into(),
                            ),
                            None,
                        )))
                        .unwrap();
                }
                ChainRequest::BuildPacketProofs {
                    height,
                    sequence,
                    reply_to,
                    ..
                } => {
                    state.queries.push((height, sequence));
                    reply_to
                        .send(Ok(Proofs::new(
                            CommitmentProofBytes::try_from(MerkleProof {
                                proofs: vec![Default::default()],
                            })
                            .unwrap(),
                            None,
                            None,
                            None,
                            None,
                            height.increment(),
                        )
                        .unwrap()))
                        .unwrap();
                }
                ChainRequest::QueryUnreceivedPackets { request, reply_to } => {
                    reply_to
                        .send(Ok(request.packet_commitment_sequences))
                        .unwrap();
                }
                ChainRequest::QueryUnreceivedAcknowledgement { request, reply_to } => {
                    state.ack_queries.push(request.packet_ack_sequences.clone());
                    reply_to
                        .send(if state.fail_acks {
                            Err(Error::query("unavailable".into()))
                        } else {
                            Ok(request.packet_ack_sequences)
                        })
                        .unwrap();
                }
                ChainRequest::QueryPacketCommitment {
                    request,
                    include_proof,
                    reply_to,
                } => {
                    // Fixed Cosmos commitment for packet(), independent of the
                    // implementation that checks the queried leaf.
                    let value = hex::decode(
                        "b95cce9c191f4bbbfbdcd9d465f83805bcd2dbacd07a44cd20f4f9ddff39dfe0",
                    )
                    .unwrap();
                    reply_to
                        .send(leaf_reply(
                            &mut state,
                            request.height,
                            request.sequence,
                            include_proof,
                            value,
                        ))
                        .unwrap();
                }
                ChainRequest::QueryPacketAcknowledgement {
                    request,
                    include_proof,
                    reply_to,
                } => {
                    let value = Sha256::digest(b"{\"result\":\"AQ==\"}").to_vec();
                    reply_to
                        .send(leaf_reply(
                            &mut state,
                            request.height,
                            request.sequence,
                            include_proof,
                            value,
                        ))
                        .unwrap();
                }
                ChainRequest::BuildHeader {
                    trusted_height,
                    target_height,
                    reply_to,
                    ..
                } => {
                    let mut signed: tendermint::block::signed_header::SignedHeader =
                        serde_json::from_str(include_str!(
                            "../../../relayer-types/tests/support/signed_header.json"
                        ))
                        .unwrap();
                    signed.header.height = target_height.revision_height().try_into().unwrap();
                    signed.header.chain_id = source_id.as_str().parse().unwrap();
                    signed.header.time = tendermint::Time::from_unix_timestamp(100, 0).unwrap();
                    let built = (
                        AnyHeader::Tendermint(TmHeader {
                            signed_header: signed,
                            validator_set: tendermint::validator::Set::without_proposer(vec![]),
                            trusted_height,
                            trusted_validator_set: tendermint::validator::Set::without_proposer(
                                vec![],
                            ),
                        }),
                        vec![],
                    );
                    if let Some((started, release)) = state.pause_header.take() {
                        started.send(target_height).unwrap();
                        thread::spawn(move || {
                            release.recv().unwrap();
                            reply_to.send(Ok(built)).unwrap();
                        });
                    } else {
                        reply_to.send(Ok(built)).unwrap();
                    }
                }
                ChainRequest::SendMessagesAndWaitCommit {
                    tracked_msgs,
                    reply_to,
                } => {
                    assert_eq!(tracked_msgs.msgs.len(), 1);
                    let update = ibc_proto::ibc::core::client::v1::MsgUpdateClient::decode(
                        tracked_msgs.msgs[0].value.as_slice(),
                    )
                    .unwrap();
                    let header = ibc_proto::ibc::lightclients::tendermint::v1::Header::decode(
                        update.client_message.unwrap().value.as_slice(),
                    )
                    .unwrap();
                    let target =
                        height(header.signed_header.unwrap().header.unwrap().height as u64);
                    state.updates.push(target);
                    state.retained.insert(target, 100);
                    reply_to
                        .send(Ok(vec![IbcEventWithHeight::new(
                            IbcEvent::NewBlock(NewBlock::new(height(100))),
                            height(100),
                        )]))
                        .unwrap();
                }
                ChainRequest::SendMessagesAndWaitCheckTx {
                    tracked_msgs,
                    reply_to,
                } => {
                    state.packets.push(tracked_msgs.msgs);
                    reply_to.send(Ok(vec![])).unwrap();
                }
                ChainRequest::QueryPacketDelay { request, reply_to } => {
                    assert!(!source, "only query the Cardano ledger");
                    assert_eq!(request.client_id.as_str(), "07-tendermint-0");
                    assert_eq!(request.connection_id, ConnectionId::new(0));
                    state.delay_queries.push(request.proof_height);
                    reply_to
                        .send(
                            state
                                .remaining
                                .ok_or_else(|| Error::query("Gateway unavailable".into())),
                        )
                        .unwrap();
                }
                unexpected => panic!("unexpected proof-selection request: {unexpected:?}"),
            }
        }
    });
    (handle, worker)
}

fn leaf_reply(
    state: &mut State,
    query: QueryHeight,
    sequence: Sequence,
    proof: IncludeProof,
    mut value: Vec<u8>,
) -> Result<(Vec<u8>, Option<MerkleProof>), Error> {
    if let QueryHeight::Specific(height) = query {
        state.queries.push((height, sequence));
        if state.unavailable_proofs {
            return Err(Error::query("pruned source state".into()));
        }
        if state
            .missing
            .contains(&(height.revision_height(), sequence.as_u64()))
        {
            value.clear();
        }
        if state.wrong_leaf {
            value = vec![0; 32];
        }
    }
    Ok((
        value,
        matches!(proof, IncludeProof::Yes).then(|| MerkleProof {
            proofs: vec![Default::default()],
        }),
    ))
}

struct Fixture {
    path: RelayPath<BaseChainHandle, BaseChainHandle>,
    state: Arc<Mutex<State>>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, AtomicOrdering::Relaxed);
        let config: crate::config::Config = toml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config.toml"
        )))
        .unwrap();
        let mut cosmos = config.chains[0].clone();
        let ChainConfig::CosmosSdk(ref mut config) = cosmos else {
            panic!("Cosmos fixture")
        };
        config.id = ChainId::from_string(&format!("proof-reuse-{n}-0"));
        let source_id = config.id.clone();
        let cardano: ChainConfig = serde_json::from_value(serde_json::json!({
            "type": "Cardano", "id": format!("cardano-proof-reuse-{n}"), "gateway_url": "http://127.0.0.1:1",
            "network_id": 0, "key_name": "unused-test-key"
        })).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let (source, a) = runtime(cosmos, source_id.clone(), state.clone());
        let (destination, b) = runtime(cardano, source_id, state.clone());
        let limits =
            serde_json::from_value(serde_json::json!({"enabled": false, "size": "32768 B"}))
                .unwrap();
        let path = RelayPath::new(
            Channel {
                ordering: Ordering::Unordered,
                a_side: ChannelSide::new(
                    source,
                    "08-cardano-probabilistic-0".parse().unwrap(),
                    ConnectionId::new(0),
                    PortId::transfer(),
                    Some(ChannelId::new(0)),
                    Some("ics20-1".parse().unwrap()),
                ),
                b_side: ChannelSide::new(
                    destination,
                    "07-tendermint-0".parse().unwrap(),
                    ConnectionId::new(0),
                    PortId::transfer(),
                    Some(ChannelId::new(7)),
                    Some("ics20-1".parse().unwrap()),
                ),
                connection_delay: Duration::ZERO,
            },
            false,
            LinkParameters {
                src_port_id: PortId::transfer(),
                src_channel_id: ChannelId::new(0),
                max_memo_size: limits,
                max_receiver_size: limits,
                exclude_src_sequences: vec![],
            },
        )
        .unwrap();
        Self {
            path,
            state,
            workers: vec![a, b],
        }
    }

    fn finish(self) {
        drop(self.path);
        for worker in self.workers {
            worker.join().unwrap();
        }
    }
}

#[test]
fn mixed_receives_and_acks_at_different_event_heights_share_one_update() {
    let mut fixture = Fixture::new();
    fixture
        .path
        .dst_operational_data
        .push_back(operation(1, 8, false, Duration::ZERO));
    fixture
        .path
        .dst_operational_data
        .push_back(operation(2, 12, true, Duration::ZERO));
    fixture.path.execute_schedule().unwrap();
    {
        let state = fixture.state.lock().unwrap();
        assert_eq!(state.updates, vec![height(40)]);
        assert_eq!(state.packets.len(), 2);
        let receive = ibc_proto::ibc::core::channel::v1::MsgRecvPacket::decode(
            state.packets[0][0].value.as_slice(),
        )
        .unwrap();
        let ack = ibc_proto::ibc::core::channel::v1::MsgAcknowledgement::decode(
            state.packets[1][0].value.as_slice(),
        )
        .unwrap();
        assert_eq!(receive.proof_height, Some(height(40).into()));
        assert_eq!(ack.proof_height, Some(height(40).into()));
        assert!(state.queries.iter().all(|(h, _)| *h == height(39)));
    }
    fixture.finish();
}

#[test]
fn retained_roots_win_over_a_new_update_and_proofs_are_requeried() {
    let fixture = Fixture::new();
    fixture
        .state
        .lock()
        .unwrap()
        .retained
        .insert(height(25), 95);
    let original = operation(1, 8, false, Duration::ZERO);
    let mut ready = VecDeque::from([original.clone(), operation(2, 12, true, Duration::ZERO)]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert!(ready.iter().all(|op| op.proofs_height == height(24)));
    assert_eq!(
        ready[0].batch[0].event_with_height,
        original.batch[0].event_with_height
    );
    assert_ne!(ready[0].batch[0].msg, original.batch[0].msg);
    assert!(fixture.state.lock().unwrap().updates.is_empty());
    fixture.finish();
}

#[test]
fn missing_or_changed_leaves_and_pruned_proofs_preserve_original_messages() {
    for failure in 0..3 {
        let fixture = Fixture::new();
        let original = operation(1, 8, false, Duration::ZERO);
        {
            let mut state = fixture.state.lock().unwrap();
            state.missing.insert((39, 1));
            state.wrong_leaf = failure == 1;
            state.unavailable_proofs = failure == 2;
        }
        let mut ready = VecDeque::from([original.clone()]);
        fixture.path.reuse_cardano_proof_heights(&mut ready);
        assert_eq!(ready[0].proofs_height, original.proofs_height);
        assert_eq!(ready[0].batch[0].msg, original.batch[0].msg);
        fixture.finish();
    }
}

#[test]
fn leaf_unavailable_for_one_packet_does_not_prevent_other_ready_work() {
    let fixture = Fixture::new();
    fixture.state.lock().unwrap().missing.insert((39, 1));
    let mut ready = VecDeque::from([
        operation(1, 8, false, Duration::ZERO),
        operation(2, 12, true, Duration::ZERO),
    ]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready[0].proofs_height, height(8));
    assert_eq!(ready[1].proofs_height, height(39));
    fixture.finish();
}

#[test]
fn stale_roots_frozen_clients_discovery_failures_and_future_events_are_not_reused() {
    for case in 0..4 {
        let fixture = Fixture::new();
        {
            let mut state = fixture.state.lock().unwrap();
            state
                .retained
                .insert(height(25), if case == 0 { 1 } else { 95 });
            // Keep the client itself fresh while the older candidate is stale.
            if case == 0 {
                state.retained.insert(height(35), 99);
                state.missing.insert((34, 1));
            }
            state.frozen = case == 1;
            state.discovery_fails = case == 2;
        }
        let original = operation(1, if case == 3 { 40 } else { 8 }, false, Duration::ZERO);
        let mut ready = VecDeque::from([original.clone()]);
        fixture.path.reuse_cardano_proof_heights(&mut ready);
        if case == 0 {
            assert_eq!(ready[0].proofs_height, height(39));
        } else {
            assert_eq!(ready[0].batch[0].msg, original.batch[0].msg);
        }
        fixture.finish();
    }
}

#[test]
fn cardano_delay_uses_the_exact_consensus_record_for_fresh_and_retained_proofs() {
    for (fresh, acknowledgement) in [(true, false), (false, true)] {
        let fixture = Fixture::new();
        if !fresh {
            let mut state = fixture.state.lock().unwrap();
            state.retained.insert(height(9), 95);
            state.retained.insert(height(12), 96);
        }
        let op = operation(1, 8, acknowledgement, Duration::from_secs(10));
        fixture.path.schedule_operational_data(op).unwrap();
        let fetch = || fixture.path.try_fetch_scheduled_operational_data();
        assert!(fetch().unwrap().1.is_empty());
        fixture.state.lock().unwrap().remaining = None;
        assert!(fetch().is_err());
        assert_eq!(fixture.path.dst_operational_data.len(), 1);
        fixture.state.lock().unwrap().remaining = Some(Duration::ZERO);
        assert_eq!(fetch().unwrap().1.len(), 1);
        {
            let state = fixture.state.lock().unwrap();
            assert_eq!(state.updates.len(), usize::from(fresh));
            assert_eq!(state.delay_queries, vec![height(9); 3]);
        }
        fixture.finish();
    }
}

#[test]
fn timeout_waits_on_cardano_as_source_and_zero_delay_skips_the_query() {
    let mut fixture = Fixture::new();
    fixture.path.channel = fixture.path.channel.flipped();
    let mut timeout = operation(1, 4, false, Duration::from_secs(10));
    timeout.target = OperationalDataTarget::Source;
    // A route that originally had zero delay can acquire one after upgrading.
    fixture.path.independent_source_submission = true;
    fixture.path.channel.connection_delay = Duration::from_secs(10);
    assert!(fixture.path.retry_at_height(timeout, height(3)).is_none());
    fixture.path.execute_schedule().unwrap();
    assert_eq!(fixture.path.src_operational_data.len(), 1);
    fixture.state.lock().unwrap().remaining = Some(Duration::ZERO);
    assert!(fixture
        .path
        .fetch_scheduled_operational_data()
        .unwrap()
        .is_some());
    let mut immediate = operation(1, 4, false, Duration::ZERO);
    immediate.target = OperationalDataTarget::Source;
    assert!(fixture.path.delay_elapsed(&immediate).unwrap());
    assert_eq!(
        fixture.state.lock().unwrap().delay_queries,
        vec![height(5); 2]
    );
    fixture.finish();
}

#[test]
fn delayed_work_cannot_borrow_another_roots_elapsed_delay() {
    let fixture = Fixture::new();
    fixture
        .state
        .lock()
        .unwrap()
        .retained
        .insert(height(25), 95);
    let original = operation(1, 8, false, Duration::from_secs(10));
    let mut ready = VecDeque::from([original.clone()]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready[0].proofs_height, original.proofs_height);
    assert_eq!(ready[0].batch[0].msg, original.batch[0].msg);
    fixture.state.lock().unwrap().remaining = None;
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready[0].proofs_height, original.proofs_height);
    fixture.state.lock().unwrap().remaining = Some(Duration::ZERO);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready[0].proofs_height, height(24));
    fixture.finish();
}

#[test]
fn acknowledgement_entries_are_packed_after_reproving_to_a_common_height() {
    let fixture = Fixture::new();
    let mut ready = VecDeque::from([
        operation(1, 8, true, Duration::ZERO),
        operation(2, 12, false, Duration::ZERO),
        operation(3, 13, true, Duration::ZERO),
        operation(4, 14, true, Duration::ZERO),
    ]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    let packed = fixture.path.pack_cardano_acknowledgements(ready);
    assert_eq!(packed.len(), 2);
    assert_eq!(packed[0].batch.len(), 1);
    assert!(matches!(
        packed[0].batch[0].event_with_height.event,
        IbcEvent::SendPacket(_)
    ));
    assert_eq!(packed[1].batch.len(), 3);
    assert!(packed[1].batch.iter().all(|transit| matches!(
        transit.event_with_height.event,
        IbcEvent::WriteAcknowledgement(_)
    )));
    fixture.finish();
}

#[test]
fn an_update_in_progress_is_preferred_to_a_newer_available_state() {
    let fixture = Fixture::new();
    let (started_tx, started_rx) = crossbeam_channel::bounded(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded(1);
    fixture.state.lock().unwrap().pause_header = Some((started_tx, release_rx));
    let client = ForeignClient::restore(
        fixture.path.dst_client_id().clone(),
        fixture.path.dst_chain().clone(),
        fixture.path.src_chain().clone(),
    );
    let updater = thread::spawn(move || client.wait_and_build_update_client_for_proof(height(30)));
    assert_eq!(
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        height(30)
    );
    let mut ready = VecDeque::from([
        operation(1, 8, false, Duration::ZERO),
        operation(2, 12, true, Duration::ZERO),
    ]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert!(ready
        .iter()
        .all(|operation| operation.proofs_height == height(29)));
    release_tx.send(()).unwrap();
    assert!(updater.join().unwrap().unwrap().is_empty());
    assert_eq!(fixture.state.lock().unwrap().updates, vec![height(30)]);
    // Once the worker finishes, its root is discovered from chain state rather
    // than from a permanent successful-update cache.
    fixture.finish();
}

#[test]
fn rolled_back_roots_are_not_reused_on_the_next_dispatch() {
    let fixture = Fixture::new();
    fixture
        .state
        .lock()
        .unwrap()
        .retained
        .insert(height(25), 95);
    let original = operation(1, 8, false, Duration::ZERO);
    let mut first = VecDeque::from([original.clone()]);
    fixture.path.reuse_cardano_proof_heights(&mut first);
    assert_eq!(first[0].proofs_height, height(24));
    fixture.state.lock().unwrap().retained.remove(&height(25));
    let mut second = VecDeque::from([original]);
    fixture.path.reuse_cardano_proof_heights(&mut second);
    assert_eq!(second[0].proofs_height, height(39));
    fixture.finish();
}

#[test]
fn expired_receives_and_missing_acknowledgement_leaves_keep_their_original_proofs() {
    let fixture = Fixture::new();
    let mut receive = operation(1, 8, false, Duration::ZERO);
    let IbcEvent::SendPacket(ref mut event) = receive.batch[0].event_with_height.event else {
        unreachable!()
    };
    event.packet.timeout_timestamp = time(50);
    fixture.state.lock().unwrap().missing.insert((39, 2));
    let ack = operation(2, 12, true, Duration::ZERO);
    let mut ready = VecDeque::from([receive.clone(), ack.clone()]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready[0].batch[0].msg, receive.batch[0].msg);
    assert_eq!(ready[1].batch[0].msg, ack.batch[0].msg);
    assert!(!fixture
        .state
        .lock()
        .unwrap()
        .queries
        .iter()
        .any(|(_, sequence)| *sequence == Sequence::from(1)));
    fixture.finish();
}

#[test]
fn acknowledgement_packing_preserves_incompatible_heights_errors_and_ordered_channels() {
    let mut fixture = Fixture::new();
    let mut failed = operation(3, 8, true, Duration::ZERO);
    let IbcEvent::WriteAcknowledgement(ref mut event) = failed.batch[0].event_with_height.event
    else {
        unreachable!()
    };
    event.ack = b"{\"error\":\"failed\"}".to_vec();
    let ready = VecDeque::from([
        operation(1, 8, true, Duration::ZERO),
        operation(2, 12, true, Duration::ZERO),
        failed,
    ]);
    assert_eq!(fixture.path.pack_cardano_acknowledgements(ready).len(), 3);
    fixture.path.channel.ordering = Ordering::Ordered;
    let ready = VecDeque::from([
        operation(1, 8, true, Duration::ZERO),
        operation(2, 8, true, Duration::ZERO),
    ]);
    assert_eq!(fixture.path.pack_cardano_acknowledgements(ready).len(), 2);
    fixture.finish();
}

#[test]
fn packet_commitments_include_both_timeout_height_components() {
    let mut bounded = packet(1);
    bounded.timeout_height = TimeoutHeight::At(Height::new(1, 200).unwrap());
    assert_eq!(
        hex::encode(packet_commitment(&bounded)),
        "fdab2eec51c0ba0fff1d7d3d96b1974bb35d6e94090564d9a2a0eec59c83c78c"
    );
}

#[test]
fn recovery_reuses_an_accepted_root_before_the_scan_with_fresh_proofs() {
    for preserve in [false, true] {
        let mut fixture = Fixture::new();
        {
            let mut state = fixture.state.lock().unwrap();
            state.source_height = 2117;
            state.retained.insert(height(1669), 95);
        }
        let events = (31..=40)
            .map(|n| {
                operation(n, 1653, false, Duration::ZERO)
                    .batch
                    .remove(0)
                    .event_with_height
            })
            .collect();
        let tracked = TrackedEvents::cleared(
            events,
            TrackingId::new_packet_clearing(),
            height(2079),
            preserve,
        );
        fixture.path.events_to_operational_data(tracked).unwrap();
        fixture.path.execute_schedule().unwrap();
        {
            let state = fixture.state.lock().unwrap();
            assert_eq!(state.updates.len(), usize::from(!preserve));
            let proof = if preserve { 1669 } else { 2117 };
            assert_eq!(state.packets.len(), 1);
            assert_eq!(state.packets[0].len(), 10);
            for (i, msg) in state.packets[0].iter().enumerate() {
                let receive =
                    ibc_proto::ibc::core::channel::v1::MsgRecvPacket::decode(msg.value.as_slice())
                        .unwrap();
                assert_eq!(receive.proof_height, Some(height(proof).into()));
                assert_eq!(state.queries[i], (height(2079), (31 + i as u64).into()));
                assert_eq!(
                    state.queries[10 + i],
                    (height(proof - 1), (31 + i as u64).into())
                );
            }
        }
        fixture.finish();
    }
}

#[test]
fn later_packets_do_not_block_reuse_of_a_retained_root() {
    let fixture = Fixture::new();
    fixture
        .state
        .lock()
        .unwrap()
        .retained
        .insert(height(25), 95);
    let mut op = operation(1, 10, false, Duration::ZERO);
    op.proofs_height = height(36);
    op.batch
        .extend(operation(2, 28, false, Duration::ZERO).batch);
    let mut ready = VecDeque::from([op]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready.len(), 2);
    assert_eq!(ready[0].proofs_height, height(24));
    assert_eq!(ready[1].proofs_height, height(39));
    assert_eq!(
        fixture.state.lock().unwrap().queries,
        vec![(height(24), 1.into()), (height(39), 2.into())]
    );
    fixture.finish();
}

#[test]
fn acknowledgement_checks_are_bounded_per_snapshot_and_errors_are_retried() {
    let fixture = Fixture::new();
    let events: Vec<_> = (1..=65)
        .map(|n| {
            operation(n, 8, true, Duration::ZERO)
                .batch
                .remove(0)
                .event_with_height
        })
        .collect();
    let check = || fixture.path.packet_checks(events.iter(), Some(height(100)));
    let first = check().unwrap();
    assert_eq!(first.acknowledgements.unwrap().len(), 65);
    {
        let mut state = fixture.state.lock().unwrap();
        assert_eq!(state.channel_queries, 1);
        assert_eq!(
            state.ack_queries.iter().map(Vec::len).collect_vec(),
            vec![50, 15]
        );
        state.fail_acks = true;
    }
    assert!(check().is_err());
    fixture.state.lock().unwrap().fail_acks = false;
    assert_eq!(check().unwrap().acknowledgements.unwrap().len(), 65);
    assert_eq!(fixture.state.lock().unwrap().ack_queries.len(), 5);
    fixture.finish();
}

#[test]
fn discovery_queues_live_and_recovered_events_while_the_executor_waits() {
    let mut fixture = Fixture::new();
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    let (started_tx, started_rx) = crossbeam_channel::bounded(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded(1);
    fixture.state.lock().unwrap().pause_header = Some((started_tx, release_rx));
    executor
        .dst_operational_data
        .push_back(operation(1, 8, false, Duration::ZERO));
    let waiting = thread::spawn(move || {
        executor.execute_schedule().unwrap();
        executor
    });
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    for n in [2, 2, 3] {
        fixture
            .path
            .events_to_operational_data(operation(n, 10, false, Duration::ZERO).into_events())
            .unwrap();
    }
    assert_eq!(rx.len(), 3);
    assert!(!fixture.path.has_pending_work());
    assert!(fixture.state.lock().unwrap().packets.is_empty());
    release_tx.send(()).unwrap();
    let mut executor = waiting.join().unwrap();
    executor
        .collect_cardano_events(&rx, &mut VecDeque::new())
        .unwrap();
    executor.execute_schedule().unwrap();
    assert!(rx.is_empty());
    assert_eq!(fixture.state.lock().unwrap().packets.len(), 3);
    drop(executor);
    fixture.finish();
}

#[test]
fn a_newer_pending_update_defers_only_the_uncovered_packets() {
    let fixture = Fixture::new();
    let (started_tx, started_rx) = crossbeam_channel::bounded(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded(1);
    fixture.state.lock().unwrap().pause_header = Some((started_tx, release_rx));
    let client = fixture.path.restore_dst_client();
    let updater = thread::spawn(move || client.wait_and_build_update_client_for_proof(height(35)));
    assert_eq!(
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        height(35)
    );
    let older = operation(2, 4, true, Duration::ZERO);
    let stale = operation(1, 20, false, Duration::ZERO);
    assert!(!fixture.path.newer_update_pending(&older));
    assert!(fixture.path.newer_update_pending(&stale));
    assert!(!fixture
        .path
        .newer_update_pending(&operation(3, 38, false, Duration::ZERO)));
    let mut ready = VecDeque::from([stale, older]);
    fixture.path.reuse_cardano_proof_heights(&mut ready);
    assert_eq!(ready[0].proofs_height, height(4));
    assert_eq!(ready[1].proofs_height, height(34));
    assert!(fixture.state.lock().unwrap().packets.is_empty());
    release_tx.send(()).unwrap();
    updater.join().unwrap().unwrap();
    fixture
        .path
        .execute_schedule_for_target_chain(ready.into_iter(), OperationalDataTarget::Destination)
        .map_err(|(_, e)| e)
        .unwrap();
    assert_eq!(fixture.state.lock().unwrap().updates, vec![height(35)]);
    assert_eq!(fixture.state.lock().unwrap().packets.len(), 2);
    fixture.finish();
}

#[test]
fn a_busy_path_can_start_the_next_root_without_submitting_a_packet() {
    let mut fixture = Fixture::new();
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    let (started_tx, started_rx) = crossbeam_channel::bounded(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded(1);
    fixture.state.lock().unwrap().pause_header = Some((started_tx, release_rx));
    let client = fixture.path.restore_dst_client();
    let first = thread::spawn(move || client.wait_and_build_update_client_for_proof(height(15)));
    assert_eq!(
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        height(15)
    );
    let (next_tx, next_rx) = crossbeam_channel::bounded(1);
    let (finish_tx, finish_rx) = crossbeam_channel::bounded(1);
    fixture.state.lock().unwrap().pause_header = Some((next_tx, finish_rx));
    let item = operation(2, 20, false, Duration::ZERO);
    fixture
        .path
        .update_schedule(EventBatch {
            chain_id: fixture.path.src_chain().id(),
            height: height(20),
            tracking_id: item.tracking_id,
            events: item.into_events().events,
        })
        .unwrap();
    assert_eq!(
        next_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        height(40)
    );
    assert_eq!(rx.len(), 1);
    assert!(fixture.state.lock().unwrap().packets.is_empty());
    release_tx.send(()).unwrap();
    first.join().unwrap().unwrap();
    finish_tx.send(()).unwrap();
    executor
        .collect_cardano_events(&rx, &mut VecDeque::new())
        .unwrap();
    executor.execute_schedule().unwrap();
    assert_eq!(
        fixture.state.lock().unwrap().updates,
        vec![height(15), height(40)]
    );
    assert_eq!(fixture.state.lock().unwrap().packets.len(), 1);
    drop(executor);
    fixture.finish();
}

#[test]
fn an_invalid_or_already_covered_hint_does_not_spend_an_update() {
    let mut fixture = Fixture::new();
    for (event_height, ack, wrong_leaf) in [(4, false, false), (18, true, false), (19, false, true)]
    {
        fixture.state.lock().unwrap().wrong_leaf = wrong_leaf;
        fixture
            .path
            .prepare_receive_root(
                operation(1, event_height, ack, Duration::ZERO)
                    .batch
                    .remove(0)
                    .event_with_height,
            )
            .unwrap();
    }
    assert!(fixture.state.lock().unwrap().updates.is_empty());
    fixture.finish();
}

#[test]
fn acknowledgement_query_failure_keeps_the_batch_for_retry() {
    let mut fixture = Fixture::new();
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    let mut op = operation(1, 8, true, Duration::ZERO);
    op.batch.extend(operation(2, 8, true, Duration::ZERO).batch);
    fixture
        .path
        .events_to_operational_data(op.into_events())
        .unwrap();
    let mut retry = VecDeque::new();
    fixture.state.lock().unwrap().fail_acks = true;
    executor.collect_cardano_events(&rx, &mut retry).unwrap();
    assert_eq!(retry.len(), 1);
    assert!(!executor.has_pending_work());
    fixture.state.lock().unwrap().fail_acks = false;
    executor.collect_cardano_events(&rx, &mut retry).unwrap();
    assert!(retry.is_empty());
    executor.execute_schedule().unwrap();
    assert_eq!(fixture.state.lock().unwrap().packets[0].len(), 2);
    drop(executor);
    fixture.finish();
}

#[test]
fn newer_send_can_supersede_a_hint_without_losing_packets() {
    let (packets, pending) = crossbeam_channel::unbounded();
    let (next_receive, hints) = crossbeam_channel::bounded(1);
    let discovery = CardanoDiscovery {
        packets,
        next_receive,
        queued: hints.clone(),
    };
    for (id, h) in [(1, 1625), (2, 1725), (3, 1650)] {
        let batch = operation(id, h, false, Duration::ZERO).into_events();
        discovery.suggest_root(batch.events()[0].clone());
        discovery.packets.send(batch).unwrap();
    }
    assert_eq!(hints.try_recv().unwrap().height, height(1725));
    assert!(hints.is_empty());
    assert_eq!(pending.try_iter().count(), 3);
}

#[test]
fn queued_groups_share_initial_checks_and_preserve_individual_proof_heights() {
    let mut fixture = Fixture::new();
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    let mut retry = VecDeque::new();
    for (seq, h, ack) in [(1, 8, true), (1, 10, false), (2, 11, true), (2, 11, true)] {
        fixture
            .path
            .events_to_operational_data(operation(seq, h, ack, Duration::ZERO).into_events())
            .unwrap();
    }
    executor.collect_cardano_events(&rx, &mut retry).unwrap();
    assert!(retry.is_empty());
    assert_eq!(executor.dst_operational_data.len(), 3);
    // A later recovery scan can contain the same packet at a newer height.
    fixture
        .path
        .events_to_operational_data(operation(1, 12, false, Duration::ZERO).into_events())
        .unwrap();
    executor.collect_cardano_events(&rx, &mut retry).unwrap();
    assert_eq!(executor.dst_operational_data.len(), 3);
    {
        let state = fixture.state.lock().unwrap();
        assert_eq!(
            state.ack_queries,
            vec![vec![Sequence::from(1), Sequence::from(2)]]
        );
        assert_eq!(
            state.queries,
            vec![
                (height(8), 1.into()),
                (height(10), 1.into()),
                (height(11), 2.into())
            ]
        );
    }
    drop(executor);
    fixture.finish();
}

#[test]
fn failed_shared_acknowledgement_query_still_prepares_the_receive() {
    let mut fixture = Fixture::new();
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    let mut retry = VecDeque::new();
    for (seq, ack) in [(1, true), (2, false)] {
        fixture
            .path
            .events_to_operational_data(operation(seq, 10, ack, Duration::ZERO).into_events())
            .unwrap();
    }
    fixture.state.lock().unwrap().fail_acks = true;
    executor.collect_cardano_events(&rx, &mut retry).unwrap();
    assert_eq!(retry.len(), 1);
    assert_eq!(executor.dst_operational_data.len(), 1);
    assert_eq!(
        fixture.state.lock().unwrap().queries,
        vec![(height(10), 2.into())]
    );
    fixture.state.lock().unwrap().fail_acks = false;
    executor.collect_cardano_events(&rx, &mut retry).unwrap();
    assert!(retry.is_empty());
    assert_eq!(executor.dst_operational_data.len(), 2);
    drop(executor);
    fixture.finish();
}

#[test]
fn late_receive_interrupts_packed_acks_without_starving_either_direction() {
    let mut ack = operation(10, 8, true, Duration::ZERO);
    for n in 11..16 {
        ack.batch
            .extend(operation(n, 8, true, Duration::ZERO).batch);
    }
    let mut ready = VecDeque::from([ack]);
    let mut streak = 0;
    let sequences = |op: OperationalData| {
        op.batch
            .into_iter()
            .map(|m| u64::from(m.event_with_height.event.packet().unwrap().sequence))
            .collect::<Vec<_>>()
    };
    let pop = |queue: &mut VecDeque<_>, streak: &mut usize| {
        sequences(cardano_proofs::next_packet(queue, streak).unwrap())
    };
    assert_eq!(pop(&mut ready, &mut streak), [10, 11]);
    let mut recv = operation(1, 8, false, Duration::ZERO);
    for n in 2..=6 {
        recv.batch
            .extend(operation(n, 8, false, Duration::ZERO).batch);
    }
    ready.push_back(recv);
    assert_eq!(pop(&mut ready, &mut streak), [1, 2, 3, 4]);
    assert_eq!(pop(&mut ready, &mut streak), [12, 13]);
    assert_eq!(pop(&mut ready, &mut streak), [5, 6]);
    assert_eq!(pop(&mut ready, &mut streak), [14, 15]);
    assert!(ready.is_empty());
}

#[test]
fn prepares_a_new_receive_during_submission_without_starting_a_second_writer() {
    let mut fixture = Fixture::new();
    let (started_tx, started_rx) = crossbeam_channel::bounded(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded(1);
    fixture.state.lock().unwrap().pause_header = Some((started_tx, release_rx));
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    executor
        .dst_operational_data
        .push_back(operation(1, 8, false, Duration::ZERO));
    executor.dispatch_cardano_packet().unwrap();
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    fixture
        .path
        .events_to_operational_data(operation(2, 10, false, Duration::ZERO).into_events())
        .unwrap();
    executor
        .collect_cardano_events(&rx, &mut VecDeque::new())
        .unwrap();
    assert!(executor.cardano_submission_busy().unwrap());
    assert!(executor.prepared_packets);
    assert_eq!(executor.dst_operational_data.len(), 1);
    executor.dispatch_cardano_packet().unwrap();
    assert!(fixture.state.lock().unwrap().packets.is_empty());
    release_tx.send(()).unwrap();
    for _ in 0..2 {
        let deadline = Instant::now() + Duration::from_secs(5);
        while executor.cardano_submission_busy().unwrap() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        executor.dispatch_cardano_packet().unwrap();
    }
    assert_eq!(fixture.state.lock().unwrap().packets.len(), 2);
    drop(executor);
    fixture.finish();
}

#[test]
fn one_height_listing_keeps_unconfirmed_work_out_of_the_ready_queue() {
    let mut fixture = Fixture::new();
    let path = &mut fixture.path;
    path.receive_streak = 4;
    let mut queue = VecDeque::from([
        operation(9, 20, true, Duration::ZERO),
        operation(10, 20, false, Duration::ZERO),
        operation(11, 4, false, Duration::ZERO),
        operation(12, 4, false, Duration::ZERO),
    ]);
    assert_eq!(
        path.select_cardano_packet(&mut queue)
            .unwrap()
            .proofs_height,
        height(4)
    );
    assert_eq!(fixture.state.lock().unwrap().height_listings, 1);
    assert_eq!(queue.len(), 3);
    // The next turn observes a new header and a rollback of the previous one.
    fixture.state.lock().unwrap().retained = BTreeMap::from([(height(21), 95)]);
    path.receive_streak = 4;
    let next = path.select_cardano_packet(&mut queue).unwrap();
    assert_eq!(next.proofs_height, height(20));
    assert!(matches!(
        next.batch[0].event_with_height.event,
        IbcEvent::WriteAcknowledgement(_)
    ));
    assert_eq!(fixture.state.lock().unwrap().height_listings, 2);
    assert_eq!(queue.len(), 2);
    fixture.finish();
}

#[test]
fn an_ack_turn_is_due_even_when_the_fourth_receive_is_in_a_new_group() {
    let mut streak = 3;
    let mut receives = operation(2, 4, false, Duration::ZERO);
    receives
        .batch
        .extend(operation(3, 4, false, Duration::ZERO).batch);
    let mut queue = VecDeque::from([receives, operation(4, 4, true, Duration::ZERO)]);
    assert_eq!(
        cardano_proofs::next_packet(&mut queue, &mut streak)
            .unwrap()
            .batch
            .len(),
        1
    );
    assert_eq!(streak, 4);
    let next = cardano_proofs::next_packet(&mut queue, &mut streak).unwrap();
    assert!(matches!(
        next.batch[0].event_with_height.event,
        IbcEvent::WriteAcknowledgement(_)
    ));
    assert_eq!(streak, 0);
    assert_eq!(queue.len(), 1);
}

#[test]
fn a_new_ack_does_not_wait_for_a_second_group_of_receives() {
    let mut streak = 0;
    let mut receives = operation(1, 4, false, Duration::ZERO);
    for seq in 2..=8 {
        receives
            .batch
            .extend(operation(seq, 4, false, Duration::ZERO).batch);
    }
    let mut queue = VecDeque::from([receives]);
    let first = cardano_proofs::next_packet(&mut queue, &mut streak).unwrap();
    assert_eq!(first.batch.len(), 4);
    queue.push_back(operation(1, 4, true, Duration::ZERO));
    let next = cardano_proofs::next_packet(&mut queue, &mut streak).unwrap();
    assert!(matches!(
        next.batch[0].event_with_height.event,
        IbcEvent::WriteAcknowledgement(_)
    ));
    assert_eq!(queue.front().unwrap().batch.len(), 4);
}

#[test]
fn an_independent_queue_keeps_the_channel_alive_until_the_last_reply() {
    let mut fixture = Fixture::new();
    let (mut executor, rx) = fixture.path.separate_cardano_discovery().unwrap().unwrap();
    assert!(!fixture.path.cardano_executor_active());
    fixture
        .path
        .events_to_operational_data(operation(1, 8, true, Duration::ZERO).into_events())
        .unwrap();
    assert!(fixture.path.cardano_executor_active());
    executor
        .collect_cardano_events(&rx, &mut VecDeque::new())
        .unwrap();
    assert!(rx.is_empty());
    executor.finish_cardano_pass(false);
    assert!(fixture.path.cardano_executor_active());
    executor.dispatch_cardano_packet().unwrap();
    assert!(executor.dst_operational_data.is_empty());
    executor.finish_cardano_pass(false);
    assert!(fixture.path.cardano_executor_active());
    let deadline = Instant::now() + Duration::from_secs(5);
    while executor.cardano_submission_busy().unwrap() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    executor.finish_cardano_pass(true);
    assert!(fixture.path.cardano_executor_active());
    executor.finish_cardano_pass(false);
    assert!(!fixture.path.cardano_executor_active());
    drop(executor);
    fixture.finish();
}
