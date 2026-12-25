//! Keep the worker's real route and queues across cutover and query failures.
//! Only chain-runtime replies are fixtures.
use super::*;
use std::sync::{Arc, Mutex};
use std::thread;

use ibc_relayer_types::core::ics02_client::events::{Attributes, UpdateClient};
use ibc_relayer_types::core::ics03_connection::connection::{ConnectionEnd, Counterparty};
use ibc_relayer_types::core::ics04_channel::channel::Counterparty as ChannelCounterparty;
use ibc_relayer_types::core::ics23_commitment::commitment::CommitmentPrefix;
use ibc_relayer_types::core::ics23_commitment::merkle::MerkleProof;
use prost::Message;

use crate::chain::handle::{BaseChainHandle, ChainRequest};
use crate::error::Error as RelayerError;

#[derive(Default)]
struct Replies {
    switched: [bool; 2],
    unavailable: bool,
    mismatched: bool,
    packet_query_fails: bool,
    height: u64,
    status_queries: usize,
    channel_queries: usize,
    preparation_outage: bool,
    client_query_outage: bool,
    roots: Vec<Height>,
    proof_queries: Vec<(Height, Sequence)>,
    missing_proof: Option<Sequence>,
    submitted: Vec<Any>,
    submission_error: bool,
    already_received: Option<Sequence>,
    receipt_queries: Vec<Vec<Sequence>>,
    receipt_outage: bool,
}

fn height(n: u64) -> Height {
    Height::new(0, n).unwrap()
}

fn client(side: usize, replacement: bool) -> ClientId {
    let kind = ["07-tendermint", "08-cardano-probabilistic"][side];
    format!("{kind}-{}", u8::from(replacement)).parse().unwrap()
}

fn hop(side: usize, replacement: bool) -> ConnectionId {
    ConnectionId::new(if replacement { [1, 7][side] } else { 0 })
}

fn runtime(
    config: ChainConfig,
    side: usize,
    replies: Arc<Mutex<Replies>>,
) -> (BaseChainHandle, thread::JoinHandle<()>) {
    let (sender, receiver) = crossbeam_channel::unbounded();
    let handle = BaseChainHandle::new(config.id().clone(), sender);
    let worker = thread::spawn(move || {
        for (_, request) in receiver {
            let mut state = replies.lock().unwrap();
            match request {
                ChainRequest::Config { reply_to } => reply_to.send(Ok(config.clone())).unwrap(),
                ChainRequest::QueryApplicationStatus { reply_to } => {
                    state.status_queries += 1;
                    if side == 0 && state.preparation_outage {
                        reply_to
                            .send(Err(RelayerError::query(
                                "Ogmios WebSocket connection timed out after 10000ms".into(),
                            )))
                            .unwrap();
                        continue;
                    }
                    let answer = if state.packet_query_fails && state.status_queries > 2 {
                        Err(RelayerError::query(
                            "packet regeneration unavailable".into(),
                        ))
                    } else {
                        Ok(ChainStatus {
                            height: height(state.height),
                            timestamp: Timestamp::from_nanoseconds(110_000_000_000).unwrap(),
                        })
                    };
                    reply_to.send(answer).unwrap();
                }
                ChainRequest::QueryChannel {
                    request, reply_to, ..
                } => {
                    assert!(
                        matches!(request.height, QueryHeight::Specific(h) if h == height(state.height))
                    );
                    assert_eq!(request.channel_id, ChannelId::new([0, 7][side]));
                    state.channel_queries += 1;
                    let answer = if state.unavailable {
                        Err(RelayerError::query("channel query unavailable".into()))
                    } else {
                        Ok((
                            ChannelEnd::new(
                                ChannelState::Open(ibc_relayer_types::core::ics04_channel::channel::UpgradeState::NotUpgrading),
                                if state.mismatched { Ordering::Ordered } else { Ordering::Unordered },
                                ChannelCounterparty::new(
                                    if state.mismatched { "wrong-port".parse().unwrap() } else { PortId::transfer() },
                                    if state.mismatched { None } else { Some(ChannelId::new([7, 0][side])) },
                                ),
                                vec![hop(side, state.switched[side])],
                                if state.mismatched && side == 1 { "wrong-version" } else { "ics20-1" }.parse().unwrap(),
                                Sequence::from(1),
                            ),
                            None,
                        ))
                    };
                    reply_to.send(answer).unwrap();
                }
                ChainRequest::QueryConnection {
                    request, reply_to, ..
                } => {
                    let switched = state.switched[side];
                    assert!(
                        matches!(request.height, QueryHeight::Specific(h) if h == height(state.height))
                    );
                    assert_eq!(request.connection_id, hop(side, switched));
                    reply_to
                        .send(Ok((
                            ConnectionEnd::new(
                                ConnectionState::Open,
                                client(side, switched),
                                Counterparty::new(
                                    client(1 - side, switched),
                                    Some(hop(1 - side, switched)),
                                    CommitmentPrefix::try_from(b"ibc".to_vec()).unwrap(),
                                ),
                                vec![],
                                Duration::ZERO,
                            ),
                            None,
                        )))
                        .unwrap();
                }
                ChainRequest::QueryUnreceivedPackets { request, reply_to } => {
                    state
                        .receipt_queries
                        .push(request.packet_commitment_sequences.clone());
                    if state.receipt_outage {
                        reply_to
                            .send(Err(RelayerError::query("receipt lookup failed".into())))
                            .unwrap();
                        continue;
                    }
                    let pending = request
                        .packet_commitment_sequences
                        .into_iter()
                        .filter(|sequence| state.already_received != Some(*sequence))
                        .collect();
                    reply_to.send(Ok(pending)).unwrap();
                }
                ChainRequest::QueryUnreceivedAcknowledgement { request, reply_to } => {
                    reply_to.send(Ok(request.packet_ack_sequences)).unwrap();
                }
                ChainRequest::QueryPacketAcknowledgement {
                    request,
                    include_proof,
                    reply_to,
                } => {
                    assert_eq!(side, 0);
                    assert!(matches!(include_proof, IncludeProof::Yes));
                    assert_eq!(request.channel_id, ChannelId::new(0));
                    let QueryHeight::Specific(height) = request.height else {
                        panic!("expected an exact acknowledgement proof height");
                    };
                    state.proof_queries.push((height, request.sequence));
                    reply_to
                        .send(Ok((
                            br#"{"result":"AQ=="}"#.to_vec(),
                            Some(MerkleProof {
                                proofs: vec![Default::default()],
                            }),
                        )))
                        .unwrap();
                }
                ChainRequest::QueryPacketCommitment {
                    request,
                    include_proof,
                    reply_to,
                } => {
                    let QueryHeight::Specific(height) = request.height else {
                        reply_to.send(Ok((vec![1; 32], None))).unwrap();
                        continue;
                    };
                    assert!(matches!(include_proof, IncludeProof::Yes));
                    state.proof_queries.push((height, request.sequence));
                    // ICS-04 commitment for the packet in preparation_test_packet.
                    let value = hex::decode(
                        "d9200820b9e7ce4167adabf98e7458d6b26c07ab617687989aa7fbc7bcf7d2e3",
                    )
                    .unwrap();
                    let proof =
                        (state.missing_proof != Some(request.sequence)).then(|| MerkleProof {
                            proofs: vec![Default::default()],
                        });
                    reply_to.send(Ok((value, proof))).unwrap();
                }
                ChainRequest::BuildPacketProofs {
                    height: proof_height,
                    reply_to,
                    ..
                } => {
                    assert_eq!(proof_height, height(33));
                    reply_to
                        .send(Ok(ibc_relayer_types::proofs::Proofs::new(
                            vec![9, 8, 7].try_into().unwrap(),
                            None,
                            None,
                            None,
                            None,
                            proof_height,
                        )
                        .unwrap()))
                        .unwrap();
                }
                ChainRequest::Signer { reply_to } => {
                    reply_to
                        .send(Ok("fixture-signer".parse().unwrap()))
                        .unwrap();
                }
                ChainRequest::QueryClientState { reply_to, .. } => {
                    if state.client_query_outage {
                        reply_to
                            .send(Err(RelayerError::query("client query unavailable".into())))
                            .unwrap();
                        continue;
                    }
                    let mut client = super::delayed_height_tests::cardano_client();
                    if let crate::client_state::AnyClientState::Probabilistic(c) = &mut client {
                        if let Some(latest) = state.roots.iter().max() {
                            c.latest_height = *latest;
                        }
                        c.latest_checkpoint_height = Some(height(state.height));
                    }
                    reply_to.send(Ok((client, None))).unwrap();
                }
                ChainRequest::QueryConsensusStateHeights { reply_to, .. } => {
                    reply_to.send(Ok(state.roots.clone())).unwrap();
                }
                ChainRequest::QueryConsensusState {
                    request, reply_to, ..
                } => {
                    let answer = if state.roots.contains(&request.consensus_height) {
                        Ok((crate::consensus_state::AnyConsensusState::Probabilistic(
                            ibc_relayer_types::clients::ics08_cardano_probabilistic::consensus_state::ConsensusState {
                                verification_generation: 1,
                                checkpoint_reference: vec![],
                                packet_state_reference: vec![],
                                root: ibc_relayer_types::core::ics23_commitment::commitment::CommitmentRoot::from_bytes(&[1; 32]),
                                timestamp: 100_000_000_000,
                                accepted_block_hash: "01".repeat(32),
                                accepted_epoch: 7,
                                unique_pools_count: 1,
                                unique_stake_bps: 10_000,
                                security_score_bps: 10_000,
                            }), None))
                    } else {
                        Err(RelayerError::query("packet root not yet retained".into()))
                    };
                    reply_to.send(answer).unwrap();
                }
                ChainRequest::QueryClientStatus { reply_to, .. } => {
                    reply_to.send(Ok(None)).unwrap();
                }
                ChainRequest::QueryProbabilisticVerification {
                    request, reply_to, ..
                } => {
                    assert_eq!(
                        request.kind,
                        crate::chain::cardano::epoch_usability::QUERY_EPOCH_USABILITY
                    );
                    let response = serde_json::json!({"status":"usable","epoch":request.epoch,"generation":request.generation,"revision":0,"height":state.height,"timestamp":110_000_000_000u64});
                    reply_to
                        .send(Ok(serde_json::to_vec(&response).unwrap()))
                        .unwrap();
                }
                ChainRequest::SendMessagesAndWaitCommit {
                    tracked_msgs,
                    reply_to,
                } => {
                    assert!(tracked_msgs.msgs.is_empty(), "the root is already retained");
                    reply_to.send(Ok(vec![])).unwrap();
                }
                ChainRequest::QueryPacketEventDataFromTxs {
                    request: QueryTxRequest::Client(request),
                    reply_to,
                } => {
                    assert_eq!(request.consensus_height, height(40));
                    reply_to
                        .send(Ok(vec![IbcEventWithHeight::new(
                            IbcEvent::UpdateClient(UpdateClient::from(Attributes {
                                client_id: request.client_id,
                                client_type: ClientType::CardanoProbabilistic,
                                consensus_height: request.consensus_height,
                            })),
                            height(59),
                        )]))
                        .unwrap();
                }
                ChainRequest::QueryHostConsensusState { request, reply_to } => {
                    use ibc_relayer_types::clients::ics07_tendermint::consensus_state::ConsensusState;
                    assert!(matches!(request.height, QueryHeight::Specific(h) if h == height(59)));
                    reply_to.send(Ok(crate::consensus_state::AnyConsensusState::Tendermint(
                        ConsensusState::new(
                            ibc_relayer_types::core::ics23_commitment::commitment::CommitmentRoot::from_bytes(&[1; 32]),
                            tendermint::Time::from_unix_timestamp(109, 0).unwrap(),
                            tendermint::Hash::Sha256([2; 32]),
                        ),
                    ))).unwrap();
                }
                ChainRequest::SendMessagesAndWaitCheckTx {
                    tracked_msgs,
                    reply_to,
                } => {
                    assert_eq!(side, 1, "fresh receives must target the destination");
                    state.submitted.extend(tracked_msgs.msgs);
                    let answer = if state.submission_error {
                        Err(RelayerError::send_tx(
                            "submission timed out with unknown outcome".into(),
                        ))
                    } else {
                        Ok(vec![])
                    };
                    reply_to.send(answer).unwrap();
                }
                unexpected => panic!("unexpected route request: {unexpected:?}"),
            }
        }
    });
    (handle, worker)
}

struct Fixture {
    path: RelayPath<BaseChainHandle, BaseChainHandle>,
    replies: Arc<Mutex<Replies>>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new(reverse: bool) -> Self {
        let cosmos: crate::config::Config = toml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config.toml"
        )))
        .unwrap();
        let cardano = serde_json::from_value(serde_json::json!({
            "type": "Cardano", "id": "cardano-0", "gateway_url": "http://127.0.0.1:1",
            "network_id": 0, "key_name": "unused-test-key"
        }))
        .unwrap();
        let replies = Arc::new(Mutex::new(Replies {
            height: 60,
            ..Replies::default()
        }));
        let (cardano, cardano_runtime) = runtime(cardano, 0, replies.clone());
        let (cosmos, cosmos_runtime) = runtime(cosmos.chains[0].clone(), 1, replies.clone());
        let sides = [cardano, cosmos]
            .into_iter()
            .enumerate()
            .map(|(side, chain)| {
                ChannelSide::new(
                    chain,
                    client(side, false),
                    hop(side, false),
                    PortId::transfer(),
                    Some(ChannelId::new([0, 7][side])),
                    Some("ics20-1".parse().unwrap()),
                )
            })
            .collect::<Vec<_>>();
        let mut sides = sides.into_iter();
        let (cardano, cosmos) = (sides.next().unwrap(), sides.next().unwrap());
        let (a_side, b_side) = if reverse {
            (cosmos, cardano)
        } else {
            (cardano, cosmos)
        };
        let limits =
            serde_json::from_value(serde_json::json!({"enabled": false, "size": "32768 B"}))
                .unwrap();
        let path = RelayPath::new(
            Channel {
                ordering: Ordering::Unordered,
                a_side,
                b_side,
                connection_delay: Duration::ZERO,
            },
            false,
            LinkParameters {
                src_port_id: PortId::transfer(),
                src_channel_id: ChannelId::new(if reverse { 7 } else { 0 }),
                max_memo_size: limits,
                max_receiver_size: limits,
                exclude_src_sequences: vec![],
            },
        )
        .unwrap();
        Self {
            path,
            replies,
            workers: vec![cardano_runtime, cosmos_runtime],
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
fn existing_packet_path_adopts_both_replacement_connections_and_clients() {
    for reverse in [false, true] {
        let mut fixture = Fixture::new(reverse);
        fixture.replies.lock().unwrap().switched = [true, true];
        fixture.path.refresh_channel_route().unwrap();
        let (source, destination) = if reverse { (1, 0) } else { (0, 1) };
        assert_eq!(fixture.path.src_connection_id(), &hop(source, true));
        assert_eq!(fixture.path.dst_connection_id(), &hop(destination, true));
        assert_eq!(fixture.path.src_client_id(), &client(source, true));
        assert_eq!(fixture.path.dst_client_id(), &client(destination, true));
        assert_eq!(
            fixture.path.src_channel_id(),
            &ChannelId::new([0, 7][source])
        );
        fixture.path.refresh_channel_route().unwrap();
        assert_eq!(fixture.replies.lock().unwrap().channel_queries, 2);
        fixture.finish();
    }
}

#[test]
fn partial_cutover_and_outage_retry_without_reverting_the_open_endpoint() {
    let mut fixture = Fixture::new(false);
    fixture.replies.lock().unwrap().switched = [true, false];
    assert!(fixture.path.refresh_channel_route().is_err());
    assert_eq!(fixture.path.src_connection_id(), &hop(0, false));
    fixture.replies.lock().unwrap().unavailable = true;
    assert!(fixture.path.refresh_channel_route().is_err());
    {
        let mut replies = fixture.replies.lock().unwrap();
        replies.unavailable = false;
        replies.switched = [true, true];
    }
    // Retry at the same heights. Failed observations must never be cached.
    fixture.path.refresh_channel_route().unwrap();
    assert_eq!(fixture.path.src_connection_id(), &hop(0, true));
    fixture.finish();
}

#[test]
fn queued_messages_survive_failed_rebuild_on_the_replacement_route() {
    let mut fixture = Fixture::new(false);
    let mut data = OperationalData::new(
        height(33),
        OperationalDataTarget::Destination,
        TrackingId::new_static("queued-before-upgrade"),
        Duration::ZERO,
    );
    data.push(TransitMessage {
        event_with_height: IbcEventWithHeight::new(
            IbcEvent::SendPacket(SendPacket {
                packet: Packet {
                    sequence: Sequence::from(1),
                    source_port: PortId::transfer(),
                    source_channel: ChannelId::new(0),
                    destination_port: PortId::transfer(),
                    destination_channel: ChannelId::new(7),
                    data: b"retained work".to_vec(),
                    timeout_height:
                        ibc_relayer_types::core::ics04_channel::timeout::TimeoutHeight::Never,
                    timeout_timestamp: Timestamp::from_nanoseconds(200_000_000_000).unwrap(),
                },
            }),
            height(33),
        ),
        msg: Any {
            type_url: "/test/retained-packet".into(),
            value: vec![1, 2, 3],
        },
    });
    fixture.path.dst_operational_data.push_back(data.clone());
    // First cache unchanged heights. Then fail only the query used to rebuild
    // packet messages, after both new connections have been authenticated.
    fixture.path.refresh_channel_route().unwrap();
    {
        let mut replies = fixture.replies.lock().unwrap();
        replies.switched = [true, true];
        replies.height += 1;
        replies.status_queries = 0;
    }
    // Fail the third status query, after both latest heights and connection
    // replies. The original bytes and proof height must survive regeneration.
    fixture.replies.lock().unwrap().packet_query_fails = true;
    assert!(fixture.path.refresh_channel_route().is_err());
    assert_eq!(fixture.path.src_connection_id(), &hop(0, false));
    let retained = fixture.path.dst_operational_data.clone_vec();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].batch[0].msg, data.batch[0].msg);
    assert_eq!(retained[0].proofs_height, height(33));
    assert_eq!(
        retained[0].tracking_id.to_string(),
        data.tracking_id.to_string()
    );
    assert_eq!(fixture.replies.lock().unwrap().channel_queries, 4);
    fixture.replies.lock().unwrap().packet_query_fails = false;
    fixture.path.refresh_channel_route().unwrap();
    assert_eq!(fixture.path.src_connection_id(), &hop(0, true));
    let rebuilt = fixture.path.dst_operational_data.clone_vec();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].batch.len(), 1);
    assert_eq!(
        rebuilt[0].batch[0].event_with_height,
        data.batch[0].event_with_height
    );
    assert_eq!(
        rebuilt[0].batch[0].msg.type_url,
        "/ibc.core.channel.v1.MsgRecvPacket"
    );
    assert_eq!(rebuilt[0].proofs_height, height(33));
    assert_eq!(
        rebuilt[0].tracking_id.to_string(),
        data.tracking_id.to_string()
    );
    fixture.finish();
}

#[test]
fn route_rejection_identifies_every_mismatch_and_retries_same_heights() {
    for reverse in [false, true] {
        let mut fixture = Fixture::new(reverse);
        fixture.replies.lock().unwrap().mismatched = true;
        let error = fixture
            .path
            .refresh_channel_route()
            .unwrap_err()
            .to_string();
        for side in ["source", "destination"] {
            for field in [
                "counterparty.port_id",
                "counterparty.channel_id",
                "ordering",
            ] {
                assert!(
                    error.contains(&format!("{side}.{field} expected=")),
                    "{error}"
                );
            }
        }
        assert!(error.contains("destination.version expected="), "{error}");
        assert!(error.contains("actual=None"), "{error}");
        assert!(error.contains("wrong-port"), "{error}");
        assert!(error.contains("wrong-version"), "{error}");
        assert_eq!(error.matches(" at 0-60").count(), 2, "{error}");
        assert!(fixture.path.route_heights.is_none());
        fixture.replies.lock().unwrap().mismatched = false;
        fixture.path.refresh_channel_route().unwrap();
        assert_eq!(fixture.replies.lock().unwrap().channel_queries, 4);
        fixture.finish();
    }
}

#[test]
fn fresh_receives_progress_while_a_cardano_refund_is_pending_or_failed() {
    let mut fixture = Fixture::new(false);
    let refund = OperationalData::new(
        height(33),
        OperationalDataTarget::Source,
        TrackingId::new_static("older-refund"),
        Duration::ZERO,
    );
    let (sender, reply) = crossbeam_channel::bounded(1);
    fixture.path.source_submission = Some(PacketSubmission {
        operation: refund,
        reply,
    });
    fixture
        .path
        .src_operational_data
        .push_back(OperationalData::new(
            height(33),
            OperationalDataTarget::Source,
            TrackingId::new_static("next-refund"),
            Duration::ZERO,
        ));
    for sequence in 22..=24 {
        // The update and connection delay for this receive are already satisfied.
        let mut receive = OperationalData::new(
            height(33),
            OperationalDataTarget::Destination,
            TrackingId::new_static("fresh-receive"),
            Duration::from_nanos(1),
        );
        receive.set_update_height(height(33));
        receive
            .set_scheduled_time(fixture.path.dst_time_latest().unwrap() - Duration::from_secs(1));
        receive.push(TransitMessage {
            event_with_height: IbcEventWithHeight::new(
                IbcEvent::SendPacket(SendPacket {
                    packet: Packet {
                        sequence: Sequence::from(sequence),
                        source_port: PortId::transfer(),
                        source_channel: ChannelId::new(0),
                        destination_port: PortId::transfer(),
                        destination_channel: ChannelId::new(7),
                        data: vec![],
                        timeout_height:
                            ibc_relayer_types::core::ics04_channel::timeout::TimeoutHeight::Never,
                        timeout_timestamp: Timestamp::from_nanoseconds(200_000_000_000).unwrap(),
                    },
                }),
                height(33),
            ),
            msg: Any {
                type_url: "/ibc.core.channel.v1.MsgRecvPacket".into(),
                value: vec![],
            },
        });
        if sequence == 24 {
            sender
                .send(Err(LinkError::relayer(RelayerError::send_tx(
                    "refund signing rejected".into(),
                ))))
                .unwrap();
        }
        fixture.path.dst_operational_data.push_back(receive);
        fixture.path.execute_schedule().unwrap();
        assert_eq!(
            fixture.replies.lock().unwrap().submitted.len(),
            (sequence - 21) as usize
        );
        assert_eq!(fixture.path.source_submission.is_some(), sequence < 24);
        assert_eq!(
            fixture.path.src_operational_data.len(),
            1,
            "only one refund can be in flight"
        );
    }
    fixture.finish();
}

#[test]
fn idle_schedule_does_not_query_an_unavailable_route() {
    let Fixture {
        path,
        replies,
        workers,
    } = Fixture::new(false);
    replies.lock().unwrap().unavailable = true;
    let packet = crate::object::Packet {
        src_chain_id: path.src_chain().id(),
        dst_chain_id: path.dst_chain().id(),
        src_channel_id: path.src_channel_id().clone(),
        src_port_id: path.src_port_id().clone(),
    };
    let mut link = crate::link::Link { a_to_b: path };
    assert!(crate::worker::packet::handle_execute_schedule(
        &mut link,
        &packet,
        crate::link::Resubmit::from_clear_interval(100),
    )
    .is_ok());
    assert_eq!(replies.lock().unwrap().status_queries, 0);
    assert_eq!(replies.lock().unwrap().channel_queries, 0);

    // Real queued work must still authenticate the route before submitting.
    link.a_to_b
        .src_operational_data
        .push_back(OperationalData::new(
            height(33),
            OperationalDataTarget::Source,
            TrackingId::new_static("refund"),
            Duration::ZERO,
        ));
    assert!(crate::worker::packet::handle_execute_schedule(
        &mut link,
        &packet,
        crate::link::Resubmit::from_clear_interval(100),
    )
    .is_err());
    assert!(link.a_to_b.has_pending_work());
    assert!(replies.lock().unwrap().channel_queries > 0);
    assert_eq!(replies.lock().unwrap().submitted.len(), 0);
    drop(link);
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn non_clearing_blocks_are_forwarded_even_when_the_route_is_unavailable() {
    let Fixture {
        path,
        replies,
        workers,
    } = Fixture::new(false);
    replies.lock().unwrap().unavailable = true;
    let link = Arc::new(Mutex::new(crate::link::Link { a_to_b: path }));
    let (sender, receiver) = crossbeam_channel::unbounded();
    let (forward, forwarded) = crossbeam_channel::unbounded();
    let task = crate::worker::packet::spawn_clear_cmd_worker(
        receiver,
        link.clone(),
        false,
        100,
        100,
        forward,
    );
    for n in 61..65 {
        sender
            .send(crate::worker::WorkerCmd::NewBlock {
                height: height(n),
                new_block: ibc_relayer_types::core::ics02_client::events::NewBlock::new(height(n)),
            })
            .unwrap();
        assert!(
            matches!(forwarded.recv_timeout(Duration::from_secs(3)).unwrap(),
            crate::worker::WorkerCmd::NewBlock { height: h, .. } if h == height(n))
        );
    }
    task.shutdown_and_wait();
    assert_eq!(replies.lock().unwrap().status_queries, 0);
    assert_eq!(replies.lock().unwrap().channel_queries, 0);
    drop(link);
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn in_flight_refunds_and_confirmations_keep_the_schedule_active() {
    let mut fixture = Fixture::new(false);
    assert!(!fixture.path.has_pending_work());
    let refund = OperationalData::new(
        height(33),
        OperationalDataTarget::Source,
        TrackingId::new_static("refund"),
        Duration::ZERO,
    );
    let (_sender, reply) = crossbeam_channel::bounded(1);
    fixture.path.source_submission = Some(PacketSubmission {
        operation: refund.clone(),
        reply,
    });
    assert!(fixture.path.has_pending_work());
    fixture.path.source_submission = None;
    fixture.path.confirm_txes = true;
    for pending in [
        &fixture.path.pending_txs_src.pending_queue,
        &fixture.path.pending_txs_dst.pending_queue,
    ] {
        pending.push_back(crate::link::pending::PendingData {
            original_od: refund.clone(),
            tx_hashes: crate::link::TxHashes(vec![]),
            submit_time: std::time::Instant::now(),
            error_events: vec![],
        });
        assert!(fixture.path.has_pending_work());
        pending.take();
        assert!(!fixture.path.has_pending_work());
    }
    fixture.finish();
}

#[test]
fn waiting_for_a_refund_polls_completion_without_competing_route_queries() {
    let Fixture {
        path,
        replies,
        workers,
    } = Fixture::new(false);
    let packet = crate::object::Packet {
        src_chain_id: path.src_chain().id(),
        dst_chain_id: path.dst_chain().id(),
        src_channel_id: path.src_channel_id().clone(),
        src_port_id: path.src_port_id().clone(),
    };
    let mut link = crate::link::Link { a_to_b: path };
    let (sender, reply) = crossbeam_channel::bounded(1);
    link.a_to_b.source_submission = Some(PacketSubmission {
        operation: OperationalData::new(
            height(33),
            OperationalDataTarget::Source,
            TrackingId::new_static("refund"),
            Duration::ZERO,
        ),
        reply,
    });
    replies.lock().unwrap().unavailable = true;
    assert!(crate::worker::packet::handle_execute_schedule(
        &mut link,
        &packet,
        crate::link::Resubmit::from_clear_interval(100),
    )
    .is_ok());
    assert!(link.a_to_b.source_submission.is_some());
    sender
        .send(Ok(relay_sender::AsyncReply { responses: vec![] }))
        .unwrap();
    assert!(crate::worker::packet::handle_execute_schedule(
        &mut link,
        &packet,
        crate::link::Resubmit::from_clear_interval(100),
    )
    .is_ok());
    assert!(link.a_to_b.source_submission.is_none());
    assert_eq!(replies.lock().unwrap().status_queries, 0);
    assert_eq!(replies.lock().unwrap().channel_queries, 0);
    // Destination work still needs route authentication even during a refund.
    let (_sender, reply) = crossbeam_channel::bounded(1);
    link.a_to_b.source_submission = Some(PacketSubmission {
        operation: OperationalData::new(
            height(33),
            OperationalDataTarget::Source,
            TrackingId::new_static("another-refund"),
            Duration::ZERO,
        ),
        reply,
    });
    link.a_to_b
        .dst_operational_data
        .push_back(OperationalData::new(
            height(33),
            OperationalDataTarget::Destination,
            TrackingId::new_static("receive"),
            Duration::ZERO,
        ));
    assert!(crate::worker::packet::handle_execute_schedule(
        &mut link,
        &packet,
        crate::link::Resubmit::from_clear_interval(100),
    )
    .is_err());
    assert!(replies.lock().unwrap().channel_queries > 0);
    assert_eq!(replies.lock().unwrap().submitted.len(), 0);
    drop(link);
    for worker in workers {
        worker.join().unwrap();
    }
}

fn readiness_query_error() -> LinkError {
    LinkError::query("cardano-preview".parse().unwrap(), RelayerError::query(
        "Gateway query_client_state failed: Current HostState root is not yet stability-accepted for proof generation (queryClientState)".into(),
    ))
}

#[test]
fn refund_readiness_retry_preserves_work_until_the_query_recovers() {
    use std::cell::Cell;
    let now = Cell::new(Instant::now());
    let attempts = Cell::new(0);
    let delays = std::cell::RefCell::new(vec![]);
    let result = retry_cardano_refund_preparation(
        Duration::from_secs(120),
        || {
            attempts.set(attempts.get() + 1);
            if attempts.get() < 3 {
                Err(readiness_query_error())
            } else {
                Ok("refund submitted")
            }
        },
        || now.get(),
        |delay| {
            delays.borrow_mut().push(delay);
            now.set(now.get() + delay);
        },
    );
    assert_eq!(result.unwrap(), "refund submitted");
    assert_eq!(attempts.get(), 3);
    assert_eq!(*delays.borrow(), vec![Duration::from_secs(30); 2]);
}

#[test]
fn refund_readiness_retry_stops_at_the_configured_wait_budget() {
    use std::cell::Cell;
    let now = Cell::new(Instant::now());
    let attempts = Cell::new(0);
    let start = now.get();
    let result: Result<(), _> = retry_cardano_refund_preparation(
        Duration::from_secs(45),
        || {
            attempts.set(attempts.get() + 1);
            Err(readiness_query_error())
        },
        || now.get(),
        |delay| now.set(now.get() + delay),
    );
    assert!(result.is_err());
    assert_eq!(attempts.get(), 2);
    assert_eq!(now.get() - start, Duration::from_secs(45));
}

#[test]
fn refund_readiness_retry_does_not_repeat_submission_or_unrelated_errors() {
    for error in [
        LinkError::channel(ChannelError::submit(
            "cardano-preview".parse().unwrap(),
            RelayerError::send_tx("Ogmios WebSocket connection timed out after 10000ms".into()),
        )),
        LinkError::relayer(RelayerError::send_tx(
            "submission outcome unknown: Current HostState root is not yet stability-accepted"
                .into(),
        )),
        LinkError::query(
            "cardano-preview".parse().unwrap(),
            RelayerError::query("client is frozen".into()),
        ),
    ] {
        let mut error = Some(error);
        let result: Result<(), _> = retry_cardano_refund_preparation(
            Duration::from_secs(120),
            || Err(error.take().expect("must not repeat this operation")),
            Instant::now,
            |_| panic!("must not retry this error"),
        );
        assert!(result.is_err());
    }
}

#[test]
fn refund_preparation_retries_ogmios_route_query_timeout() {
    use std::cell::Cell;
    let now = Cell::new(Instant::now());
    let attempts = Cell::new(0);
    let result = retry_cardano_refund_preparation(
        Duration::from_secs(120),
        || {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                Err(LinkError::channel(ChannelError::query(
                    "cardano-preview".parse().unwrap(),
                    RelayerError::query(
                        "Failed to query channel: Ogmios WebSocket connection timed out after 10000ms".into(),
                    ),
                )))
            } else {
                Ok("refund submitted")
            }
        },
        || now.get(),
        |delay| now.set(now.get() + delay),
    );
    assert_eq!(result.unwrap(), "refund submitted");
    assert_eq!(attempts.get(), 2);
}

fn preparation_test_packet(sequence: u64) -> OperationalData {
    let mut data = OperationalData::new(
        height(33),
        OperationalDataTarget::Destination,
        TrackingId::new_static("preparation-retry"),
        Duration::ZERO,
    );
    data.push(TransitMessage {
        event_with_height: IbcEventWithHeight::new(
            IbcEvent::SendPacket(SendPacket {
                packet: Packet {
                    sequence: Sequence::from(sequence),
                    source_port: PortId::transfer(),
                    source_channel: ChannelId::new(0),
                    destination_port: PortId::transfer(),
                    destination_channel: ChannelId::new(7),
                    data: b"packet".to_vec(),
                    timeout_height:
                        ibc_relayer_types::core::ics04_channel::timeout::TimeoutHeight::Never,
                    timeout_timestamp: Timestamp::from_nanoseconds(200_000_000_000).unwrap(),
                },
            }),
            height(33),
        ),
        msg: Any {
            type_url: "/ibc.core.channel.v1.MsgRecvPacket".into(),
            value: vec![sequence as u8],
        },
    });
    data
}

#[test]
fn skipped_cardano_heights_are_reproved_and_sent_in_the_same_schedule() {
    use ibc_proto::ibc::core::channel::v1::MsgRecvPacket;
    let mut fixture = Fixture::new(false);
    {
        let mut state = fixture.replies.lock().unwrap();
        state.height = 6476;
        state.roots = vec![height(6400), height(6409)];
    }
    for sequence in 1..=8 {
        let mut data = preparation_test_packet(sequence);
        data.proofs_height = height(6401 + (sequence - 1) / 2);
        data.batch[0].event_with_height.height = data.proofs_height;
        fixture.path.dst_operational_data.push_back(data);
    }

    fixture.path.execute_schedule().unwrap();
    assert!(!fixture.path.has_pending_work());
    {
        let state = fixture.replies.lock().unwrap();
        assert_eq!(state.submitted.len(), 8);
        assert_eq!(state.proof_queries.len(), 8);
        for (i, msg) in state.submitted.iter().enumerate() {
            let sequence = i as u64 + 1;
            let packet = MsgRecvPacket::decode(msg.value.as_slice()).unwrap();
            assert_eq!(packet.packet.unwrap().sequence, sequence);
            assert_eq!(state.proof_queries[i], (height(6409), sequence.into()));
            assert_eq!(packet.proof_height, Some(height(6409).into()));
            assert_eq!(packet.proof_commitment, [10, 0]);
        }
    }
    fixture.finish();
}

#[test]
fn rebuilt_acknowledgement_waits_for_the_new_connection_delay() {
    use ibc_proto::ibc::core::channel::v1::MsgAcknowledgement;
    let mut fixture = Fixture::new(false);
    fixture.replies.lock().unwrap().roots.push(height(40));
    let mut data = OperationalData::new(
        height(33),
        OperationalDataTarget::Destination,
        TrackingId::new_static("delayed-ack"),
        Duration::from_secs(10),
    );
    let mut message = preparation_test_packet(1).batch.remove(0);
    let mut packet = message.event_with_height.event.packet().unwrap().clone();
    std::mem::swap(&mut packet.source_channel, &mut packet.destination_channel);
    message.event_with_height.event = IbcEvent::WriteAcknowledgement(WriteAcknowledgement {
        packet,
        ack: br#"{"result":"AQ=="}"#.to_vec(),
    });
    data.push(message);

    fixture.path.schedule_operational_data(data).unwrap();
    fixture.path.execute_schedule().unwrap();
    assert!(fixture.replies.lock().unwrap().submitted.is_empty());
    let queued = fixture.path.dst_operational_data.clone_vec();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].proofs_height, height(40));
    assert_eq!(queued[0].batch[0].event_with_height.height, height(33));
    let ack = MsgAcknowledgement::decode(queued[0].batch[0].msg.value.as_slice()).unwrap();
    assert_eq!(ack.proof_height, Some(height(40).into()));
    assert_eq!(ack.acknowledgement, br#"{"result":"AQ=="}"#);
    fixture.finish();
}

#[test]
fn missing_replacement_proof_keeps_the_whole_batch_for_the_next_schedule() {
    let mut fixture = Fixture::new(false);
    let mut batch = preparation_test_packet(1);
    batch.batch.extend(preparation_test_packet(2).batch);
    fixture.path.dst_operational_data.push_back(batch);
    {
        let mut state = fixture.replies.lock().unwrap();
        state.roots = vec![height(30)];
        state.missing_proof = Some(2.into());
    }

    // The checkpoint at 60 has no packet root and 30 predates the packets.
    fixture.path.execute_schedule().unwrap();
    assert!(fixture.path.has_pending_work());
    {
        let mut state = fixture.replies.lock().unwrap();
        assert!(state.proof_queries.is_empty());
        state.roots.push(height(40));
    }

    // A missing leaf for packet 2 must not block an unrelated ready packet.
    let mut ready = preparation_test_packet(3);
    ready.proofs_height = height(40);
    ready.batch[0].event_with_height.height = height(40);
    fixture.path.dst_operational_data.push_back(ready);
    fixture.path.execute_schedule().unwrap();
    {
        let mut state = fixture.replies.lock().unwrap();
        assert_eq!(state.submitted.len(), 1);
        assert_eq!(state.submitted[0].value, [3]);
        assert_eq!(state.proof_queries.len(), 2);
        state.missing_proof = None;
    }
    fixture.path.execute_schedule().unwrap();
    assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 3);
    assert!(!fixture.path.has_pending_work());
    fixture.finish();
}

#[test]
fn preparation_query_failure_keeps_current_and_later_packets_for_next_execution() {
    let mut fixture = Fixture::new(false);
    for sequence in [28, 29] {
        fixture
            .path
            .dst_operational_data
            .push_back(preparation_test_packet(sequence));
    }
    fixture.replies.lock().unwrap().preparation_outage = true;
    for _ in 0..2 {
        let error = fixture.path.execute_schedule().unwrap_err();
        assert!(error.is_retryable_preparation(), "{error}");
        assert!(fixture.path.has_pending_work());
        let retained = fixture.path.dst_operational_data.clone_vec();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].batch[0].msg.value, vec![28]);
        assert_eq!(retained[1].batch[0].msg.value, vec![29]);
        assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 0);
    }
    // The provider recovers and the shared client now retains the proof root.
    // Use the existing queue, without clearing packets or restarting the worker.
    {
        let mut replies = fixture.replies.lock().unwrap();
        replies.preparation_outage = false;
        replies.roots.push(height(33));
    }
    fixture.path.execute_schedule().unwrap();
    assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 2);
    assert!(!fixture.path.has_pending_work());
    fixture.path.execute_schedule().unwrap();
    assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 2);
    fixture.finish();
}

#[test]
fn ambiguous_submission_is_not_requeued_as_a_preparation_failure() {
    let mut fixture = Fixture::new(false);
    fixture
        .path
        .dst_operational_data
        .push_back(preparation_test_packet(28));
    {
        let mut replies = fixture.replies.lock().unwrap();
        replies.roots.push(height(33));
        replies.submission_error = true;
    }
    let error = fixture.path.execute_schedule().unwrap_err();
    assert!(!error.is_retryable_preparation());
    assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 1);
    fixture.path.execute_schedule().unwrap();
    assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 1);
    fixture.finish();
}

#[test]
fn collected_cardano_operations_survive_client_query_failure() {
    let mut fixture = Fixture::new(true);
    fixture.replies.lock().unwrap().client_query_outage = true;
    for sequence in [28, 29] {
        fixture
            .path
            .dst_operational_data
            .push_back(preparation_test_packet(sequence));
    }
    let error = fixture.path.execute_schedule().unwrap_err();
    assert!(error.is_retryable_preparation());
    let retained = fixture.path.dst_operational_data.clone_vec();
    assert_eq!(retained.len(), 2);
    assert_eq!(retained[0].batch[0].msg.value, vec![28]);
    assert_eq!(retained[1].batch[0].msg.value, vec![29]);
    assert_eq!(fixture.replies.lock().unwrap().submitted.len(), 0);
    fixture.finish();
}

fn superseded_update() -> LinkError {
    LinkError::client(ForeignClientError::superseded_cardano_update(
        height(34),
        height(40),
        RelayerError::send_tx("shared update failed".into()),
    ))
}

#[test]
fn superseded_update_reproves_only_outstanding_receives_at_the_accepted_header() {
    use ibc_proto::ibc::core::channel::v1::MsgRecvPacket;
    let fixture = Fixture::new(true);
    {
        let mut state = fixture.replies.lock().unwrap();
        state.roots = vec![height(34), height(40)];
        state.already_received = Some(11.into());
    }
    let mut op = preparation_test_packet(11);
    op.batch.extend(preparation_test_packet(12).batch);
    fixture
        .path
        .prepare_with_cardano_proof_retry(&mut op, |ready| {
            if ready.proofs_height == height(33) {
                return Err(superseded_update());
            }
            assert_eq!(ready.proofs_height, height(39));
            assert_eq!(ready.batch.len(), 1);
            let receive = MsgRecvPacket::decode(ready.batch[0].msg.value.as_slice()).unwrap();
            assert_eq!(receive.packet.unwrap().sequence, 12);
            assert_eq!(receive.proof_height, Some(height(40).into()));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        fixture.replies.lock().unwrap().proof_queries,
        vec![(height(39), 12.into())]
    );
    fixture.finish();
}

#[test]
fn unavailable_replacement_keeps_the_original_receive_retryable() {
    let fixture = Fixture::new(true);
    fixture.replies.lock().unwrap().roots = vec![height(34)];
    let mut op = preparation_test_packet(11);
    let error = fixture
        .path
        .prepare_with_cardano_proof_retry(&mut op, |_| Err::<(), _>(superseded_update()))
        .unwrap_err();
    assert!(error.is_retryable_preparation());
    assert_eq!(op.proofs_height, height(33));
    assert_eq!(op.batch.len(), 1);
    assert!(fixture.replies.lock().unwrap().submitted.is_empty());
    fixture.finish();
}

#[test]
fn cardano_receipts_are_batched_per_refresh_and_failures_preserve_the_queue() {
    let fixture = Fixture::new(true);
    for sequence in 1..=10 {
        fixture
            .path
            .dst_operational_data
            .push_back(preparation_test_packet(sequence));
    }
    fixture.replies.lock().unwrap().receipt_outage = true;
    assert!(fixture.path.refresh_schedule().is_err());
    assert_eq!(fixture.path.dst_operational_data.clone_vec().len(), 10);
    {
        let mut state = fixture.replies.lock().unwrap();
        state.receipt_outage = false;
        state.already_received = Some(1.into());
    }
    fixture.path.refresh_schedule().unwrap();
    assert_eq!(fixture.path.dst_operational_data.clone_vec().len(), 9);
    fixture.replies.lock().unwrap().already_received = Some(2.into());
    fixture.path.refresh_schedule().unwrap();
    assert_eq!(fixture.path.dst_operational_data.clone_vec().len(), 8);
    {
        let state = fixture.replies.lock().unwrap();
        assert_eq!(state.receipt_queries.len(), 3);
        assert_eq!(state.receipt_queries[1].len(), 10);
        assert_eq!(state.receipt_queries[2].len(), 9);
        assert!(!state.receipt_queries[2].contains(&1.into()));
    }
    fixture.finish();
}
