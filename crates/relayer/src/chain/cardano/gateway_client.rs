//! gRPC client for Cardano Gateway
//!
//! This module provides a client for interacting with the Cardano Gateway service,
//! which handles Cardano blockchain queries, transaction building, and submission.

use super::error::Error;
use super::generated::ibc::cardano::v1::{
    cardano_msg_client::CardanoMsgClient, BuildHostStateHeartbeatRequest,
    BuildHostStateHeartbeatResponse, MsgPrunePacketHistory, ObserveTxRequest, ObserveTxResponse,
    SubmitSignedTxRequest, SubmitSignedTxResponse, TendermintUpdateTxChain,
};
use super::generated::ibc::core::channel::v1::msg_client::MsgClient as GenChannelMsgClient;
use super::generated::ibc::core::client::v1::msg_client::MsgClient as GenClientMsgClient;
use super::generated::ibc::core::connection::v1::msg_client::MsgClient as GenConnectionMsgClient;
use crate::chain::requests::Paginate;
use crate::client_state::AnyClientState;
use ibc_proto::cosmos::base::query::v1beta1::{PageRequest, PageResponse};
use ibc_proto::google::protobuf::Any as ProtoAny;
use ibc_proto::ibc::core::channel::v1::query_client::QueryClient as ChannelQueryClient;
use ibc_proto::ibc::core::channel::v1::{
    PacketState, QueryPacketAcknowledgementsResponse, QueryPacketCommitmentsResponse,
};
use ibc_proto::ibc::core::channel::v1::{
    QueryChannelClientStateRequest, QueryChannelClientStateResponse, QueryChannelRequest,
    QueryChannelsRequest, QueryChannelsResponse, QueryConnectionChannelsRequest,
    QueryNextSequenceReceiveRequest, QueryPacketAcknowledgementRequest,
    QueryPacketAcknowledgementsRequest, QueryPacketCommitmentRequest,
    QueryPacketCommitmentsRequest, QueryPacketReceiptRequest, QueryUnreceivedAcksRequest,
    QueryUnreceivedPacketsRequest, QueryUpgradeErrorRequest, QueryUpgradeErrorResponse,
    QueryUpgradeRequest, QueryUpgradeResponse,
};
use ibc_proto::ibc::core::client::v1::query_client::QueryClient as ClientQueryClient;
use ibc_proto::ibc::core::client::v1::Height as RawHeight;
use ibc_proto::ibc::core::client::v1::{
    QueryClientStateRequest, QueryClientStateResponse, QueryClientStatesRequest,
    QueryConsensusStateHeightsRequest, QueryConsensusStateHeightsResponse,
    QueryConsensusStateRequest, QueryConsensusStateResponse, QueryConsensusStatesRequest,
    QueryConsensusStatesResponse,
};
use ibc_proto::ibc::core::connection::v1::query_client::QueryClient as ConnectionQueryClient;
use ibc_proto::ibc::core::connection::v1::{
    QueryClientConnectionsRequest, QueryConnectionRequest, QueryConnectionsRequest,
};
use ibc_relayer_types::clients::{
    ics07_tendermint::{
        header::TENDERMINT_HEADER_TYPE_URL, misbehaviour::TENDERMINT_MISBEHAVIOR_TYPE_URL,
    },
    ics08_cardano_probabilistic::{
        header::PROBABILISTIC_HEADER_TYPE_URL, misbehaviour::PROBABILISTIC_MISBEHAVIOUR_TYPE_URL,
    },
};
use ibc_relayer_types::core::ics02_client::header::AnyHeader;
use ibc_relayer_types::Height;
use prost::Message;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use tonic::metadata::AsciiMetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::service::Interceptor;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Uri};
use tonic::{Request, Status};

const GATEWAY_HEADER_GRPC_MESSAGE_LIMIT: usize = 64 * 1024 * 1024;
const CARDANO_NATIVE_ASSET_MAX_QUANTITY: u64 = u64::MAX;
const PRUNE_PACKET_HISTORY_TYPE_URL: &str = "/ibc.cardano.v1.MsgPrunePacketHistory";

struct PacketPage {
    packets: Vec<PacketState>,
    height: Option<RawHeight>,
    pagination: Option<PageResponse>,
}

async fn collect_packet_pages<F, Fut>(
    pagination: Paginate,
    mut snapshot: Option<Height>,
    mut fetch: F,
) -> Result<(Vec<PacketState>, RawHeight), Error>
where
    F: FnMut(PageRequest, Option<Height>) -> Fut,
    Fut: std::future::Future<Output = Result<PacketPage, Error>>,
{
    let (per_page, total) = pagination.get_values();
    let page_size = if per_page == 0 {
        100
    } else {
        per_page.min(4096)
    };
    let mut packets = Vec::new();
    let mut key = Vec::new();
    let mut seen = std::collections::HashSet::new();
    loop {
        let limit = if total == 0 {
            page_size
        } else {
            page_size.min(total - packets.len() as u64)
        };
        let page = fetch(
            PageRequest {
                key,
                offset: 0,
                limit,
                count_total: false,
                reverse: false,
            },
            snapshot,
        )
        .await?;
        let raw_height = page
            .height
            .ok_or_else(|| Error::GatewayClient("packet page has no snapshot height".into()))?;
        let height = Height::try_from(raw_height).map_err(|error| {
            Error::GatewayClient(format!("invalid packet page height: {error}"))
        })?;
        if snapshot.is_some_and(|previous| previous != height) {
            return Err(Error::GatewayClient(
                "packet pagination snapshot height changed".into(),
            ));
        }
        snapshot = Some(height);
        key = page
            .pagination
            .map(|page| page.next_key)
            .unwrap_or_default();
        if !key.is_empty() && (page.packets.is_empty() || !seen.insert(key.clone())) {
            return Err(Error::GatewayClient(
                "packet pagination made no progress".into(),
            ));
        }
        packets.extend(page.packets);
        if total > 0 {
            packets.truncate(total as usize);
        }
        if key.is_empty() || (total > 0 && packets.len() as u64 >= total) {
            return Ok((packets, raw_height));
        }
    }
}

/// Certifies drained packet lanes of a flushing Cardano transfer channel. Only
/// the Cardano Gateway serves it, in the `ibc.core.channel.v1.Msg` service.
pub const CHANNEL_UPGRADE_FLUSH_TYPE_URL: &str = "/ibc.core.channel.v1.MsgChannelUpgradeFlush";

/// The Gateway's channel-upgrade messages carry the unsigned Cardano
/// transaction in `unsigned_tx`, unlike their ibc-go responses.
macro_rules! channel_upgrade_tx {
    ($name:ident, $msg:ident, $method:ident, $label:literal) => {
        async fn $name(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
            use super::generated::ibc::core::channel::v1::$msg;
            use prost::Message;

            let msg = $msg::decode(&message_data[..])
                .map_err(|e| Error::Transaction(format!("Failed to decode {}: {}", $label, e)))?;
            let description = format!(
                "{} (port: {}, channel: {})",
                $label, msg.port_id, msg.channel_id
            );
            let response = GenChannelMsgClient::new(self.channel.clone())
                .$method(tonic::Request::new(msg))
                .await?
                .into_inner();
            let unsigned_tx = response.unsigned_tx.ok_or_else(|| {
                Error::Transaction(format!("No unsigned_tx in {} response", $label))
            })?;
            let cbor_hex = String::from_utf8(unsigned_tx.value)
                .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;
            tracing::info!(
                "{}: received unsigned CBOR (length: {})",
                description,
                cbor_hex.len()
            );
            Ok(UnsignedTx {
                cbor_hex,
                description,
            })
        }
    };
}
const LEGACY_TENDERMINT_UPDATE_STEP_TYPE_URL: &str = "/ibc.cardano.v1.TendermintUpdateStep";
pub const TENDERMINT_UPDATE_TX_CHAIN_TYPE_URL: &str = "/ibc.cardano.v1.TendermintUpdateTxChain";
pub const TENDERMINT_UPDATE_TX_CHAIN_VERSION: u32 = 1;
pub const MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH: usize = 100;

/// An unsigned IBC transaction and its role in a possibly staged update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltIbcTxKind {
    Singleton,
    ReceiveNoop,
    AcknowledgementNoop,
    TendermintUpdateChain,
    LegacyTendermintUpdateStep,
}

#[derive(Debug, Clone)]
pub struct BuiltIbcTx {
    pub transactions: Vec<UnsignedTx>,
    pub kind: BuiltIbcTxKind,
    pub rebuild_after_submission: bool,
}

/// Unsigned transaction response from Gateway
#[derive(Debug, Clone)]
pub struct UnsignedTx {
    pub cbor_hex: String,
    pub description: String,
}

impl UnsignedTx {
    pub fn from_packet_batch(
        batch: &super::generated::ibc::cardano::v1::BuildPacketBatchResponse,
    ) -> Result<Self, Error> {
        let unsigned = batch
            .unsigned_tx
            .as_ref()
            .ok_or_else(|| Error::Transaction("Gateway batch has no transaction".into()))?;
        // Gateway sends UTF-8 hexadecimal text in Any.value, as it does for
        // ordinary IBC transactions. Hex-encoding these bytes corrupts the CBOR.
        let cbor_hex = std::str::from_utf8(&unsigned.value).map_err(|error| {
            Error::Transaction(format!(
                "Gateway returned invalid UTF-8 in batch transaction: {error}"
            ))
        })?;
        validate_unsigned_tx_cbor(cbor_hex, 0)?;
        Ok(Self {
            cbor_hex: cbor_hex.to_string(),
            description: batch.stage.clone(),
        })
    }
}

/// Transaction submission response from Gateway
#[derive(Debug, Clone)]
pub struct TxSubmitResponse {
    pub tx_hash: String,
    pub height: Option<Height>,
    pub events: Vec<IbcEvent>,
}

#[derive(Debug, Clone)]
pub struct HostStateHeartbeatBuild {
    pub heartbeat_required: bool,
    pub current_epoch: u64,
    pub host_state_epoch: u64,
    pub next_check_delay_ms: u64,
    pub unsigned_tx: Option<UnsignedTx>,
}

/// A denomination trace returned by the ibc-go v10 `Query/Denom` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDenom {
    pub path: String,
    pub base_denom: String,
}

impl ResolvedDenom {
    pub fn full_denom(&self) -> String {
        if self.path.is_empty() {
            self.base_denom.clone()
        } else {
            format!("{}/{}", self.path, self.base_denom)
        }
    }
}

// ibc-proto 0.51 still exposes the pre-v10 Query/DenomTrace messages. These
// small prost types are the wire-compatible ibc-go v10 Query/Denom messages
// served by the Cardano Gateway. Keeping them private avoids exposing a second
// protobuf API while Hermes remains on ibc-proto 0.51.
#[derive(Clone, PartialEq, prost::Message)]
struct QueryDenomRequest {
    #[prost(string, tag = "1")]
    hash: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct QueryDenomResponse {
    #[prost(message, optional, tag = "1")]
    denom: Option<GatewayDenom>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GatewayDenom {
    #[prost(string, tag = "1")]
    base: String,
    #[prost(message, repeated, tag = "3")]
    trace: Vec<GatewayDenomHop>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GatewayDenomHop {
    #[prost(string, tag = "1")]
    port_id: String,
    #[prost(string, tag = "2")]
    channel_id: String,
}

/// Simplified IBC event structure for Gateway responses
#[derive(Debug, Clone)]
pub struct IbcEvent {
    pub event_type: String,
    pub attributes: Vec<(String, String)>,
}

fn describe_update_client_message(type_url: Option<&str>) -> String {
    match type_url {
        Some(TENDERMINT_HEADER_TYPE_URL) => "MsgUpdateClient<TendermintHeader>".to_string(),
        Some(TENDERMINT_MISBEHAVIOR_TYPE_URL) => {
            "MsgUpdateClient<TendermintMisbehaviour>".to_string()
        }
        Some(PROBABILISTIC_HEADER_TYPE_URL) => "MsgUpdateClient<ProbabilisticHeader>".to_string(),
        Some(PROBABILISTIC_MISBEHAVIOUR_TYPE_URL) => {
            "MsgUpdateClient<ProbabilisticMisbehaviour>".to_string()
        }
        Some(other) => format!("MsgUpdateClient<{}>", other),
        None => "MsgUpdateClient<missing-client-message>".to_string(),
    }
}

fn validate_unsigned_tx_cbor(cbor_hex: &str, index: usize) -> Result<(), Error> {
    if cbor_hex.is_empty() || cbor_hex.len() % 2 != 0 || hex::decode(cbor_hex).is_err() {
        return Err(Error::Transaction(format!(
            "Gateway returned invalid unsigned transaction CBOR hex at chain index {index}"
        )));
    }
    Ok(())
}

fn decode_update_client_transactions(
    client_message_type_url: Option<&str>,
    unsigned_tx: prost_types::Any,
    description: &str,
) -> Result<BuiltIbcTx, Error> {
    if unsigned_tx.type_url == LEGACY_TENDERMINT_UPDATE_STEP_TYPE_URL {
        if client_message_type_url != Some(TENDERMINT_HEADER_TYPE_URL) {
            return Err(Error::Transaction(format!(
                "Gateway returned the legacy Tendermint update marker for {}, but staged execution is only supported for MsgUpdateClient<TendermintHeader>",
                describe_update_client_message(client_message_type_url)
            )));
        }
        let cbor_hex = String::from_utf8(unsigned_tx.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {e}")))?;
        validate_unsigned_tx_cbor(&cbor_hex, 0)?;
        return Ok(BuiltIbcTx {
            transactions: vec![UnsignedTx {
                cbor_hex,
                description: description.to_string(),
            }],
            kind: BuiltIbcTxKind::LegacyTendermintUpdateStep,
            rebuild_after_submission: false,
        });
    }

    if unsigned_tx.type_url != TENDERMINT_UPDATE_TX_CHAIN_TYPE_URL {
        let cbor_hex = String::from_utf8(unsigned_tx.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {e}")))?;
        validate_unsigned_tx_cbor(&cbor_hex, 0)?;
        return Ok(BuiltIbcTx {
            transactions: vec![UnsignedTx {
                cbor_hex,
                description: description.to_string(),
            }],
            kind: BuiltIbcTxKind::Singleton,
            rebuild_after_submission: false,
        });
    }

    if !matches!(
        client_message_type_url,
        Some(TENDERMINT_HEADER_TYPE_URL | TENDERMINT_MISBEHAVIOR_TYPE_URL)
    ) {
        return Err(Error::Transaction(format!(
            "Gateway returned {} for {}, but transaction chaining is only supported for Tendermint headers or misbehaviour",
            TENDERMINT_UPDATE_TX_CHAIN_TYPE_URL,
            describe_update_client_message(client_message_type_url)
        )));
    }

    let chain = TendermintUpdateTxChain::decode(unsigned_tx.value.as_slice()).map_err(|e| {
        Error::Transaction(format!(
            "Failed to decode Tendermint update transaction chain: {e}"
        ))
    })?;
    if chain.version != TENDERMINT_UPDATE_TX_CHAIN_VERSION {
        return Err(Error::Transaction(format!(
            "Unsupported Tendermint update transaction chain version {}; expected {}",
            chain.version, TENDERMINT_UPDATE_TX_CHAIN_VERSION
        )));
    }
    if chain.unsigned_tx_cbor.is_empty()
        || chain.unsigned_tx_cbor.len() > MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH
    {
        return Err(Error::Transaction(format!(
            "Tendermint update transaction chain length must be between 1 and {} (got {})",
            MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH,
            chain.unsigned_tx_cbor.len()
        )));
    }

    let total = chain.unsigned_tx_cbor.len();
    let transactions = chain
        .unsigned_tx_cbor
        .into_iter()
        .enumerate()
        .map(|(index, cbor_hex)| {
            validate_unsigned_tx_cbor(&cbor_hex, index)?;
            Ok(UnsignedTx {
                cbor_hex,
                description: format!("{description} (chain transaction {}/{total})", index + 1),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;

    Ok(BuiltIbcTx {
        transactions,
        kind: BuiltIbcTxKind::TendermintUpdateChain,
        rebuild_after_submission: chain.rebuild_after_submission,
    })
}

/// Client for communicating with Cardano Gateway
#[derive(Clone)]
pub struct GatewayClient {
    endpoint: String,
    channel: InterceptedService<Channel, GatewayAuthInterceptor>,
    initialization_channel: InterceptedService<Channel, GatewayAuthInterceptor>,
    proof_channel: InterceptedService<Channel, GatewayAuthInterceptor>,
}

#[derive(Clone)]
struct GatewayAuthInterceptor {
    authorization: Option<AsciiMetadataValue>,
}

impl Interceptor for GatewayAuthInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(authorization) = &self.authorization {
            request
                .metadata_mut()
                .insert("authorization", authorization.clone());
        }

        Ok(request)
    }
}

impl GatewayClient {
    pub async fn build_packet_batch(
        &self,
        signer: &str,
        port: &str,
        channel: &str,
        intent_hash: &str,
    ) -> Result<super::generated::ibc::cardano::v1::BuildPacketBatchResponse, Error> {
        let mut client = CardanoMsgClient::new(self.channel.clone());
        Ok(client
            .build_packet_batch(tonic::Request::new(
                super::generated::ibc::cardano::v1::BuildPacketBatchRequest {
                    signer: signer.to_string(),
                    port_id: port.to_string(),
                    channel_id: channel.to_string(),
                    intent_tx_hash: intent_hash.to_string(),
                    acknowledgements: vec![],
                },
            ))
            .await?
            .into_inner())
    }

    pub async fn build_acknowledgement_batch(
        &self,
        signer: &str,
        port: &str,
        channel: &str,
        acknowledgements: Vec<Vec<u8>>,
    ) -> Result<super::generated::ibc::cardano::v1::BuildPacketBatchResponse, Error> {
        let mut client = CardanoMsgClient::new(self.channel.clone());
        Ok(client
            .build_packet_batch(tonic::Request::new(
                super::generated::ibc::cardano::v1::BuildPacketBatchRequest {
                    signer: signer.to_owned(),
                    port_id: port.to_owned(),
                    channel_id: channel.to_owned(),
                    intent_tx_hash: String::new(),
                    acknowledgements,
                },
            ))
            .await?
            .into_inner())
    }

    /// Create a new Gateway client and establish a gRPC connection
    pub async fn new(endpoint: String) -> Result<Self, Error> {
        Self::new_with_security(endpoint, None, None).await
    }

    /// Create a Gateway client with optional private-CA trust and bearer authentication.
    pub async fn new_with_security(
        endpoint: String,
        tls_ca_file: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
    ) -> Result<Self, Error> {
        tracing::info!("Connecting to Cardano Gateway at {}", endpoint);

        let channel_endpoint = Channel::from_shared(endpoint.clone())
            .map_err(|e| Error::GatewayClient(format!("invalid Gateway endpoint: {e}")))?;
        let use_tls = validate_gateway_endpoint(channel_endpoint.uri())?;

        let channel_endpoint = if use_tls {
            let mut tls_config = ClientTlsConfig::new().with_native_roots();
            if let Some(ca_file) = tls_ca_file.as_deref() {
                let ca_pem = read_gateway_file(ca_file, "TLS CA certificate")?;
                tls_config = tls_config.ca_certificate(Certificate::from_pem(ca_pem));
            }
            channel_endpoint.tls_config(tls_config).map_err(|e| {
                Error::GatewayClient(format!("invalid Gateway TLS configuration: {e}"))
            })?
        } else {
            if tls_ca_file.is_some() {
                return Err(Error::GatewayClient(
                    "gateway_tls_ca_file requires an https:// Gateway endpoint".to_string(),
                ));
            }
            tracing::warn!(
                "Using plaintext gRPC for loopback Cardano Gateway endpoint {}; do not expose this connection to an untrusted network",
                endpoint
            );
            channel_endpoint
        };

        let authorization = auth_token_file
            .as_deref()
            .map(read_gateway_auth_token)
            .transpose()?;
        // Observation normally polls for up to 180 seconds. Bound transport work
        // as well, including a stalled server or response body.
        // Public-network bootstrap gathers historical pool and Mithril evidence.
        // Keep its longer deadline separate from packet and observation RPCs.
        let initialization_channel = InterceptedService::new(
            channel_endpoint
                .clone()
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(1800))
                .connect_lazy(),
            GatewayAuthInterceptor {
                authorization: authorization.clone(),
            },
        );
        // Historical IBC proofs perform several authenticated history reads.
        // Give read-only proof queries their own finite budget without extending
        // transaction construction, submission, or observation deadlines.
        let proof_channel = InterceptedService::new(
            channel_endpoint
                .clone()
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(600))
                .connect_lazy(),
            GatewayAuthInterceptor {
                authorization: authorization.clone(),
            },
        );
        let channel = channel_endpoint
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(210))
            .connect()
            .await?;
        let channel = InterceptedService::new(channel, GatewayAuthInterceptor { authorization });

        Ok(Self {
            endpoint,
            channel,
            initialization_channel,
            proof_channel,
        })
    }

    fn request_with_query_height<T>(
        message: T,
        query_height: Option<Height>,
    ) -> Result<tonic::Request<T>, Error> {
        let mut request = tonic::Request::new(message);
        if let Some(height) = query_height {
            let metadata_height: AsciiMetadataValue =
                height.revision_height().to_string().parse().map_err(|e| {
                    Error::GatewayClient(format!("invalid query height metadata: {e}"))
                })?;
            request
                .metadata_mut()
                .insert("x-cosmos-block-height", metadata_height);
        }
        Ok(request)
    }

    /// Query the latest block height from the Gateway
    pub async fn query_latest_height(&self) -> Result<Height, Error> {
        use super::generated::ibc::core::client::v1::{
            query_client::QueryClient, QueryLatestHeightRequest,
        };

        let mut client = QueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryLatestHeightRequest {});

        let response = client.latest_height(request).await?.into_inner();

        tracing::debug!("Queried latest height: {}", response.height);

        // Height format: revision_number-revision_height
        // For Cardano, we use revision_number = 0
        Height::new(0, response.height)
            .map_err(|e| Error::Query(format!("Invalid height {}: {}", response.height, e)))
    }

    pub async fn query_application_status(
        &self,
    ) -> Result<crate::chain::endpoint::ChainStatus, Error> {
        use super::generated::ibc::core::client::v1::{
            query_client::QueryClient, QueryLatestHeightRequest,
        };
        let mut client = QueryClient::new(self.proof_channel.clone());
        let mut request = tonic::Request::new(QueryLatestHeightRequest {});
        request
            .metadata_mut()
            .insert("x-cardano-include-timestamp", "true".parse().unwrap());
        let response = client.latest_height(request).await?;
        Self::accepted_status(response.get_ref().height, response.metadata())
    }

    fn accepted_status(
        height: u64,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<crate::chain::endpoint::ChainStatus, Error> {
        let raw = metadata
            .get("x-cardano-block-timestamp-ns")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                Error::Query("Gateway did not return the accepted block timestamp".into())
            })?;
        let nanos = raw
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| Error::Query("Invalid accepted block timestamp".into()))?;
        let timestamp = ibc_relayer_types::timestamp::Timestamp::from_nanoseconds(nanos)
            .map_err(|error| Error::Query(format!("Invalid accepted block timestamp: {error}")))?;
        let height = Height::new(0, height).map_err(|error| Error::Query(error.to_string()))?;
        Ok(crate::chain::endpoint::ChainStatus { height, timestamp })
    }

    /// Query the canonical Cardano client state/consensus state for creating a new client.
    pub async fn query_new_client(
        &self,
        height: u64,
        initialization_sequence: u32,
    ) -> Result<super::generated::ibc::core::client::v1::QueryNewClientResponse, Error> {
        self.query_new_client_with_timeout(
            height,
            initialization_sequence,
            std::time::Duration::from_secs(1800),
        )
        .await
    }

    async fn query_new_client_with_timeout(
        &self,
        height: u64,
        initialization_sequence: u32,
        timeout: std::time::Duration,
    ) -> Result<super::generated::ibc::core::client::v1::QueryNewClientResponse, Error> {
        use super::generated::ibc::core::client::v1::{
            query_client::QueryClient, QueryNewClientRequest,
        };

        let mut client = QueryClient::new(self.initialization_channel.clone());
        let mut request = tonic::Request::new(QueryNewClientRequest {
            height,
            initialization_sequence,
        });
        request.set_timeout(timeout);
        let response = tokio::time::timeout(timeout, client.new_client(request))
            .await
            .map_err(|_| Error::Query("Gateway client initialization timed out".into()))??
            .into_inner();

        Ok(response)
    }

    /// Query client state for a specific client ID
    fn set_include_proof<T>(request: &mut tonic::Request<T>, include_proof: bool) {
        if !include_proof {
            request
                .metadata_mut()
                .insert("x-cardano-include-proof", "false".parse().unwrap());
        }
    }

    pub async fn query_client_state(
        &self,
        client_id: &str,
        query_height: Option<Height>,
    ) -> Result<QueryClientStateResponse, Error> {
        self.query_client_state_with_proof(client_id, query_height, true)
            .await
    }

    pub async fn query_client_state_with_proof(
        &self,
        client_id: &str,
        query_height: Option<Height>,
        include_proof: bool,
    ) -> Result<QueryClientStateResponse, Error> {
        let mut client = ClientQueryClient::new(self.proof_channel.clone());

        let mut request = Self::request_with_query_height(
            QueryClientStateRequest {
                client_id: client_id.to_string(),
            },
            query_height,
        )?;

        Self::set_include_proof(&mut request, include_proof);

        let response = client.client_state(request).await?.into_inner();

        Ok(response)
    }

    /// Query consensus state for a specific client ID and height
    pub async fn query_consensus_state(
        &self,
        client_id: &str,
        height: Height,
        query_height: Option<Height>,
    ) -> Result<QueryConsensusStateResponse, Error> {
        self.query_consensus_state_with_proof(client_id, height, query_height, true)
            .await
    }

    pub async fn query_consensus_state_with_proof(
        &self,
        client_id: &str,
        height: Height,
        query_height: Option<Height>,
        include_proof: bool,
    ) -> Result<QueryConsensusStateResponse, Error> {
        let mut client = ClientQueryClient::new(self.proof_channel.clone());

        let mut request = Self::request_with_query_height(
            QueryConsensusStateRequest {
                client_id: client_id.to_string(),
                revision_number: height.revision_number(),
                revision_height: height.revision_height(),
                latest_height: false,
            },
            query_height,
        )?;

        Self::set_include_proof(&mut request, include_proof);

        let response = client.consensus_state(request).await?.into_inner();

        Ok(response)
    }

    /// List the counterparty heights stored at one accepted Cardano block.
    pub async fn query_consensus_state_heights(
        &self,
        request: QueryConsensusStateHeightsRequest,
    ) -> Result<QueryConsensusStateHeightsResponse, Error> {
        let at = self.query_latest_height().await?;
        let mut client = ClientQueryClient::new(self.proof_channel.clone());
        let query = Self::request_with_query_height(request.clone(), Some(at))?;
        let status = match client.consensus_state_heights(query).await {
            Ok(response) => return Ok(response.into_inner()),
            Err(status) => status,
        };

        let fallback = Self::consensus_states_fallback(request, at, status)?;
        let states = client.consensus_states(fallback).await?.into_inner();
        Ok(QueryConsensusStateHeightsResponse {
            consensus_state_heights: states
                .consensus_states
                .into_iter()
                .filter_map(|s| s.height)
                .collect(),
            pagination: states.pagination,
        })
    }

    // A timeout or outage must not trigger another, larger query.
    fn consensus_states_fallback(
        request: QueryConsensusStateHeightsRequest,
        at: Height,
        status: tonic::Status,
    ) -> Result<tonic::Request<QueryConsensusStatesRequest>, Error> {
        if status.code() != tonic::Code::Unimplemented {
            return Err(status.into());
        }
        Self::request_with_query_height(
            QueryConsensusStatesRequest {
                client_id: request.client_id,
                pagination: request.pagination,
            },
            Some(at),
        )
    }

    /// Query all consensus states for a specific client ID.
    pub async fn query_consensus_states(
        &self,
        request: QueryConsensusStatesRequest,
    ) -> Result<QueryConsensusStatesResponse, Error> {
        let at = self.query_latest_height().await?;
        let mut client = ClientQueryClient::new(self.proof_channel.clone());
        let request = Self::request_with_query_height(request, Some(at))?;
        Ok(client.consensus_states(request).await?.into_inner())
    }

    /// Query header at a specific height
    ///
    /// This is required for building headers used in `MsgUpdateClient`.
    pub async fn query_header(
        &self,
        trusted_height: Height,
        height: Height,
    ) -> Result<AnyHeader, Error> {
        self.query_header_with_mode(trusted_height, height, false)
            .await
    }

    pub async fn query_header_with_mode(
        &self,
        trusted_height: Height,
        height: Height,
        checkpoint_only: bool,
    ) -> Result<AnyHeader, Error> {
        self.query_header_with_context(trusted_height, height, checkpoint_only, Vec::new())
            .await
    }

    /// Independent evidence uses the destination's historical checkpoint hint.
    /// Never substitute observer history or the latest post-proposal client.
    pub async fn query_challenge_header(
        &self,
        trusted_height: Height,
        height: Height,
        probabilistic: bool,
        context: Option<Vec<u8>>,
    ) -> Result<AnyHeader, Error> {
        let bytes = if probabilistic {
            context.filter(|bytes| !bytes.is_empty()).ok_or_else(|| {
                Error::Query("Historical Cardano challenge context is unavailable".to_owned())
            })?
        } else {
            Vec::new()
        };
        if trusted_height >= height {
            return Err(Error::Query(
                "Challenge trusted height must precede target height".to_owned(),
            ));
        }
        self.query_header_with_context(trusted_height, height, probabilistic, bytes)
            .await
    }

    pub async fn query_header_for_client(
        &self,
        trusted_height: Height,
        height: Height,
        client: &AnyClientState,
    ) -> Result<AnyHeader, Error> {
        let bytes = match client {
            AnyClientState::Probabilistic(state) => {
                use ibc_relayer_types::clients::ics08_cardano_probabilistic::raw;
                use prost::Message;
                raw::ClientState::from(state.clone()).encode_to_vec()
            }
            _ => Vec::new(),
        };
        self.query_header_with_context(trusted_height, height, false, bytes)
            .await
    }

    async fn query_header_with_context(
        &self,
        trusted_height: Height,
        height: Height,
        checkpoint_only: bool,
        probabilistic_client_state: Vec<u8>,
    ) -> Result<AnyHeader, Error> {
        use super::generated::ibc::core::types::v1::query_client::QueryClient as TypesQueryClient;
        use super::generated::ibc::core::types::v1::QueryIbcHeaderRequest;

        // Cardano headers include proof data and can exceed tonic's 4 MiB default.
        let mut client = TypesQueryClient::new(self.proof_channel.clone())
            .max_decoding_message_size(GATEWAY_HEADER_GRPC_MESSAGE_LIMIT);

        let effective_trusted_height = if trusted_height < height {
            trusted_height
        } else {
            height
                .decrement()
                .map_err(|_| {
                    Error::Query(format!(
                        "invalid Cardano header query heights: trusted height {} must be less than target height {}",
                        trusted_height, height
                    ))
                })?
        };

        let request = tonic::Request::new(QueryIbcHeaderRequest {
            trusted_height: effective_trusted_height.revision_height(),
            height: height.revision_height(),
            checkpoint_only,
            probabilistic_client_state,
        });

        let response = client.ibc_header(request).await?.into_inner();

        let header_any = response
            .header
            .ok_or_else(|| Error::Query("No header in response".to_string()))?;

        let header_any = ProtoAny {
            type_url: header_any.type_url,
            value: header_any.value,
        };

        header_any
            .try_into()
            .map_err(|e: ibc_relayer_types::core::ics02_client::error::Error| {
                Error::Ibc(e.to_string())
            })
    }

    /// A zero target with checkpoint_only requests maintenance from the indexed tip.
    /// Ordinary latest-height and consensus queries retain their proof-height meaning.
    pub async fn query_maintenance_header(
        &self,
        state: &ibc_relayer_types::clients::ics08_cardano_probabilistic::client_state::ClientState,
    ) -> Result<Option<AnyHeader>, Error> {
        use super::generated::ibc::core::types::v1::{
            query_client::QueryClient, QueryIbcHeaderRequest,
        };
        use ibc_relayer_types::clients::ics08_cardano_probabilistic::raw;
        use prost::Message;
        let mut client = QueryClient::new(self.proof_channel.clone())
            .max_decoding_message_size(GATEWAY_HEADER_GRPC_MESSAGE_LIMIT);
        let response = client
            .ibc_header(QueryIbcHeaderRequest {
                trusted_height: state.latest_verified_height().revision_height(),
                height: 0,
                checkpoint_only: true,
                probabilistic_client_state: raw::ClientState::from(state.clone()).encode_to_vec(),
            })
            .await?
            .into_inner();
        let Some(header) = response.header else {
            return Ok(None);
        };
        ProtoAny {
            type_url: header.type_url,
            value: header.value,
        }
        .try_into()
        .map(Some)
        .map_err(
            |error: ibc_relayer_types::core::ics02_client::error::Error| {
                Error::Ibc(error.to_string())
            },
        )
    }

    /// Mithril certificates that extend a client's anchor at `mithril_epoch`,
    /// as a `MithrilStakeCertificates` client message.
    pub async fn query_mithril_stake_certificates(
        &self,
        mithril_epoch: u64,
    ) -> Result<Option<ProtoAny>, Error> {
        use super::generated::ibc::core::types::v1::{
            query_client::QueryClient, QueryMithrilStakeCertificatesRequest,
        };
        let mut client = QueryClient::new(self.proof_channel.clone())
            .max_decoding_message_size(GATEWAY_HEADER_GRPC_MESSAGE_LIMIT);
        let response = client
            .mithril_stake_certificates(QueryMithrilStakeCertificatesRequest { mithril_epoch })
            .await?
            .into_inner();
        Ok(response.client_message.map(|message| ProtoAny {
            type_url: message.type_url,
            value: message.value,
        }))
    }

    /// Query block results at a specific height.
    pub async fn query_block_results(
        &self,
        height: u64,
    ) -> Result<super::generated::ibc::core::types::v1::QueryBlockResultsResponse, Error> {
        use super::generated::ibc::core::types::v1::query_client::QueryClient as TypesQueryClient;
        use super::generated::ibc::core::types::v1::QueryBlockResultsRequest;

        let mut client = TypesQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryBlockResultsRequest { height });
        let response = client.block_results(request).await?.into_inner();

        Ok(response)
    }

    /// Search for blocks containing packet-related events.
    pub async fn query_block_search(
        &self,
        packet_src_channel: String,
        packet_dst_channel: String,
        packet_sequence: String,
        limit: u64,
    ) -> Result<super::generated::ibc::core::types::v1::QueryBlockSearchResponse, Error> {
        self.query_block_search_page(
            packet_src_channel,
            packet_dst_channel,
            packet_sequence,
            limit,
            1,
        )
        .await
    }

    /// Search for blocks containing packet-related events, returning all pages.
    pub async fn query_block_search_all(
        &self,
        packet_src_channel: String,
        packet_dst_channel: String,
        packet_sequence: String,
        limit: u64,
    ) -> Result<super::generated::ibc::core::types::v1::QueryBlockSearchResponse, Error> {
        let mut page = 1u64;
        let mut blocks = Vec::new();
        let mut total_count = None;

        loop {
            let response = self
                .query_block_search_page(
                    packet_src_channel.clone(),
                    packet_dst_channel.clone(),
                    packet_sequence.clone(),
                    limit,
                    page,
                )
                .await?;

            if total_count.is_none() {
                total_count = Some(response.total_count);
            }

            let page_is_empty = response.blocks.is_empty();
            blocks.extend(response.blocks);

            let total = total_count.unwrap_or(0);
            if total == 0 || blocks.len() as u64 >= total {
                break;
            }

            // Defensive: avoid infinite pagination if server returns empty pages.
            if page > 1 && page_is_empty {
                break;
            }

            page = page.saturating_add(1);
        }

        Ok(
            super::generated::ibc::core::types::v1::QueryBlockSearchResponse {
                total_count: total_count.unwrap_or(blocks.len() as u64),
                blocks,
            },
        )
    }

    async fn query_block_search_page(
        &self,
        packet_src_channel: String,
        packet_dst_channel: String,
        packet_sequence: String,
        limit: u64,
        page: u64,
    ) -> Result<super::generated::ibc::core::types::v1::QueryBlockSearchResponse, Error> {
        use super::generated::ibc::core::types::v1::query_client::QueryClient as TypesQueryClient;
        use super::generated::ibc::core::types::v1::QueryBlockSearchRequest;

        let mut client = TypesQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryBlockSearchRequest {
            packet_src_channel,
            packet_dst_channel,
            packet_sequence,
            limit,
            page,
        });

        let response = client.block_search(request).await?.into_inner();
        Ok(response)
    }

    /// Query a transaction by hash.
    pub async fn query_transaction_by_hash(
        &self,
        hash: String,
    ) -> Result<super::generated::ibc::core::types::v1::QueryTransactionByHashResponse, Error> {
        use super::generated::ibc::core::types::v1::query_client::QueryClient as TypesQueryClient;
        use super::generated::ibc::core::types::v1::QueryTransactionByHashRequest;

        let mut client = TypesQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryTransactionByHashRequest { hash });
        let response = client.transaction_by_hash(request).await?.into_inner();
        Ok(response)
    }

    /// Query the client state associated with a channel.
    pub async fn query_channel_client_state(
        &self,
        port_id: &str,
        channel_id: &str,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryChannelClientStateRequest {
            port_id: port_id.to_string(),
            channel_id: channel_id.to_string(),
        });

        let response: QueryChannelClientStateResponse =
            client.channel_client_state(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query connection state
    pub async fn query_connection(
        &self,
        connection_id: &str,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        self.query_connection_with_proof(connection_id, query_height, true)
            .await
    }

    pub async fn query_connection_with_proof(
        &self,
        connection_id: &str,
        query_height: Option<Height>,
        include_proof: bool,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ConnectionQueryClient::new(self.proof_channel.clone());

        let mut request = Self::request_with_query_height(
            QueryConnectionRequest {
                connection_id: connection_id.to_string(),
            },
            query_height,
        )?;

        Self::set_include_proof(&mut request, include_proof);

        let response = client.connection(request).await?.into_inner();

        // Return serialized connection
        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query all connections
    pub async fn query_connections(&self) -> Result<Vec<u8>, Error> {
        let mut client = ConnectionQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryConnectionsRequest { pagination: None });

        let response = client.connections(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query channel state
    pub async fn query_channel(
        &self,
        port_id: &str,
        channel_id: &str,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        self.query_channel_with_proof(port_id, channel_id, query_height, true)
            .await
    }

    fn channel_request(
        port_id: &str,
        channel_id: &str,
        query_height: Option<Height>,
        include_proof: bool,
    ) -> Result<tonic::Request<QueryChannelRequest>, Error> {
        let mut request = Self::request_with_query_height(
            QueryChannelRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
            },
            query_height,
        )?;
        Self::set_include_proof(&mut request, include_proof);
        Ok(request)
    }

    pub async fn query_channel_with_proof(
        &self,
        port_id: &str,
        channel_id: &str,
        query_height: Option<Height>,
        include_proof: bool,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());
        let request = Self::channel_request(port_id, channel_id, query_height, include_proof)?;
        let response = client.channel(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query the upgrade a channel has in progress, as `ibc.core.channel.v1.Query/Upgrade`.
    pub async fn query_upgrade(
        &self,
        port_id: &str,
        channel_id: &str,
        query_height: Option<Height>,
    ) -> Result<QueryUpgradeResponse, Error> {
        let request = Self::request_with_query_height(
            QueryUpgradeRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
            },
            query_height,
        )?;
        Ok(ChannelQueryClient::new(self.proof_channel.clone())
            .upgrade(request)
            .await?
            .into_inner())
    }

    /// Query a channel's latest upgrade error receipt, as `Query/UpgradeError`.
    pub async fn query_upgrade_error(
        &self,
        port_id: &str,
        channel_id: &str,
        query_height: Option<Height>,
    ) -> Result<QueryUpgradeErrorResponse, Error> {
        let request = Self::request_with_query_height(
            QueryUpgradeErrorRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
            },
            query_height,
        )?;
        Ok(ChannelQueryClient::new(self.proof_channel.clone())
            .upgrade_error(request)
            .await?
            .into_inner())
    }

    /// Query all channels
    pub async fn query_channels(&self) -> Result<Vec<u8>, Error> {
        use ibc_proto::cosmos::base::query::v1beta1::PageRequest;
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());
        let mut key = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut channels = QueryChannelsResponse::default();
        loop {
            let response = client
                .channels(tonic::Request::new(QueryChannelsRequest {
                    pagination: Some(PageRequest {
                        key,
                        offset: 0,
                        limit: 100,
                        count_total: false,
                        reverse: false,
                    }),
                }))
                .await?
                .into_inner();
            key = Self::append_channel_page(&mut channels, response)?;
            if key.is_empty() {
                break;
            }
            if !seen.insert(key.clone()) {
                return Err(Error::GatewayClient(
                    "repeated channel pagination cursor".into(),
                ));
            }
        }
        Ok(channels.encode_to_vec())
    }

    fn append_channel_page(
        channels: &mut QueryChannelsResponse,
        page: QueryChannelsResponse,
    ) -> Result<Vec<u8>, Error> {
        let height = page
            .height
            .as_ref()
            .ok_or_else(|| Error::GatewayClient("channel page has no snapshot height".into()))?;
        Height::try_from(*height).map_err(|error| {
            Error::GatewayClient(format!("invalid channel page snapshot height: {error}"))
        })?;
        if channels
            .height
            .as_ref()
            .is_some_and(|previous| previous != height)
        {
            return Err(Error::GatewayClient(
                "channel pagination snapshot height changed".into(),
            ));
        }
        channels.height = page.height;
        channels.channels.extend(page.channels);
        Ok(page
            .pagination
            .map(|page| page.next_key)
            .unwrap_or_default())
    }

    /// Query all clients
    pub async fn query_clients(&self) -> Result<Vec<u8>, Error> {
        let mut client = ClientQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryClientStatesRequest { pagination: None });

        let response = client.client_states(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Resolve an ICS-20 hash through the standard ibc-go v10 `Query/Denom`
    /// endpoint and cryptographically bind the response to the requested hash.
    ///
    /// The Gateway is not trusted to choose the full denomination used by the
    /// signing policy. A response is accepted only when its canonical full denom
    /// hashes to the exact SHA-256 value requested by Hermes.
    pub async fn query_denom(&self, hash: &str) -> Result<ResolvedDenom, Error> {
        let expected_hash = parse_ibc_denom_hash(hash)?;
        let mut client = tonic::client::Grpc::new(self.channel.clone());
        client.ready().await.map_err(|_| {
            Error::GatewayClient("Gateway denomination query service was not ready".to_string())
        })?;

        let codec = tonic::codec::ProstCodec::default();
        let path =
            http::uri::PathAndQuery::from_static("/ibc.applications.transfer.v1.Query/Denom");
        let mut request = tonic::Request::new(QueryDenomRequest {
            hash: hex::encode_upper(expected_hash),
        });
        request.extensions_mut().insert(tonic::GrpcMethod::new(
            "ibc.applications.transfer.v1.Query",
            "Denom",
        ));

        let response: tonic::Response<QueryDenomResponse> =
            client.unary(request, path, codec).await?;
        let denom = response.into_inner().denom.ok_or_else(|| {
            Error::GatewayClient(format!(
                "Gateway returned an empty denomination for hash {hash}"
            ))
        })?;

        resolve_gateway_denom(denom, expected_hash)
    }

    /// Query connections associated with a client
    pub async fn query_client_connections(&self, client_id: &str) -> Result<Vec<u8>, Error> {
        let mut client = ConnectionQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryClientConnectionsRequest {
            client_id: client_id.to_string(),
        });

        let response = client.client_connections(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query channels associated with a connection
    pub async fn query_connection_channels(&self, connection_id: &str) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryConnectionChannelsRequest {
            connection: connection_id.to_string(),
            pagination: None,
        });

        let response = client.connection_channels(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query packet commitment
    pub async fn query_packet_commitment(
        &self,
        port_id: &str,
        channel_id: &str,
        sequence: u64,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = Self::request_with_query_height(
            QueryPacketCommitmentRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
                sequence,
            },
            query_height,
        )?;

        let response = client.packet_commitment(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Enumerate commitments at one accepted Gateway snapshot.
    pub async fn query_packet_commitments(
        &self,
        port_id: &str,
        channel_id: &str,
        pagination: Paginate,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        let (commitments, height) =
            collect_packet_pages(pagination, query_height, |page, height| async move {
                let request = Self::request_with_query_height(
                    QueryPacketCommitmentsRequest {
                        port_id: port_id.to_string(),
                        channel_id: channel_id.to_string(),
                        pagination: Some(page),
                    },
                    height,
                )?;
                let response = ChannelQueryClient::new(self.proof_channel.clone())
                    .packet_commitments(request)
                    .await?
                    .into_inner();
                Ok(PacketPage {
                    packets: response.commitments,
                    height: response.height,
                    pagination: response.pagination,
                })
            })
            .await?;
        Ok(QueryPacketCommitmentsResponse {
            commitments,
            pagination: None,
            height: Some(height),
        }
        .encode_to_vec())
    }

    /// Query packet receipt
    pub async fn query_packet_receipt(
        &self,
        port_id: &str,
        channel_id: &str,
        sequence: u64,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = Self::request_with_query_height(
            QueryPacketReceiptRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
                sequence,
            },
            query_height,
        )?;

        let response = client.packet_receipt(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query packet acknowledgement
    pub async fn query_packet_acknowledgement(
        &self,
        port_id: &str,
        channel_id: &str,
        sequence: u64,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = Self::request_with_query_height(
            QueryPacketAcknowledgementRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
                sequence,
            },
            query_height,
        )?;

        let response = client.packet_acknowledgement(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Filter pending sequences before paging through one accepted snapshot.
    pub async fn query_packet_acknowledgements(
        &self,
        port_id: &str,
        channel_id: &str,
        sequences: Vec<u64>,
        pagination: Paginate,
    ) -> Result<Vec<u8>, Error> {
        let (acknowledgements, height) = collect_packet_pages(pagination, None, |page, height| {
            let sequences = sequences.clone();
            async move {
                let request = Self::request_with_query_height(
                    QueryPacketAcknowledgementsRequest {
                        port_id: port_id.to_string(),
                        channel_id: channel_id.to_string(),
                        pagination: Some(page),
                        packet_commitment_sequences: sequences,
                    },
                    height,
                )?;
                let response = ChannelQueryClient::new(self.proof_channel.clone())
                    .packet_acknowledgements(request)
                    .await?
                    .into_inner();
                Ok(PacketPage {
                    packets: response.acknowledgements,
                    height: response.height,
                    pagination: response.pagination,
                })
            }
        })
        .await?;
        Ok(QueryPacketAcknowledgementsResponse {
            acknowledgements,
            pagination: None,
            height: Some(height),
        }
        .encode_to_vec())
    }

    /// Query unreceived packets
    pub async fn query_unreceived_packets(
        &self,
        port_id: &str,
        channel_id: &str,
        sequences: Vec<u64>,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryUnreceivedPacketsRequest {
            port_id: port_id.to_string(),
            channel_id: channel_id.to_string(),
            packet_commitment_sequences: sequences,
        });

        let response = client.unreceived_packets(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query unreceived acknowledgements
    pub async fn query_unreceived_acknowledgements(
        &self,
        port_id: &str,
        channel_id: &str,
        sequences: Vec<u64>,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = tonic::Request::new(QueryUnreceivedAcksRequest {
            port_id: port_id.to_string(),
            channel_id: channel_id.to_string(),
            packet_ack_sequences: sequences,
        });

        let response = client.unreceived_acks(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Query next sequence receive for a channel
    pub async fn query_next_sequence_receive(
        &self,
        port_id: &str,
        channel_id: &str,
        query_height: Option<Height>,
    ) -> Result<Vec<u8>, Error> {
        let mut client = ChannelQueryClient::new(self.proof_channel.clone());

        let request = Self::request_with_query_height(
            QueryNextSequenceReceiveRequest {
                port_id: port_id.to_string(),
                channel_id: channel_id.to_string(),
            },
            query_height,
        )?;

        let response = client.next_sequence_receive(request).await?.into_inner();

        Ok(prost::Message::encode_to_vec(&response))
    }

    /// Build unsigned transaction for IBC message via Gateway
    /// Gateway returns CBOR hex that Hermes will sign
    ///
    /// This method routes IBC messages to the appropriate Gateway Msg service based on the type_url.
    /// The type_url format is: "/ibc.core.{module}.v1.Msg{Operation}"
    pub async fn build_ibc_tx(
        &self,
        type_url: &str,
        message_data: Vec<u8>,
    ) -> Result<BuiltIbcTx, Error> {
        tracing::info!(
            "Building unsigned transaction for message type: {}",
            type_url
        );

        // Route based on type_url
        let transaction = match type_url {
            // IBC Client messages
            "/ibc.core.client.v1.MsgCreateClient" => {
                self.build_create_client_tx(message_data).await
            }
            "/ibc.core.client.v1.MsgUpdateClient" => {
                return self.build_update_client_tx(message_data).await;
            }
            "/ibc.core.client.v1.MsgRecoverClient" => {
                self.build_recover_client_tx(message_data).await
            }
            "/ibc.core.client.v1.MsgUpgradeClient" => {
                self.build_upgrade_client_tx(message_data).await
            }

            // IBC Connection messages
            "/ibc.core.connection.v1.MsgConnectionOpenInit" => {
                self.build_connection_open_init_tx(message_data).await
            }
            "/ibc.core.connection.v1.MsgConnectionOpenTry" => {
                self.build_connection_open_try_tx(message_data).await
            }
            "/ibc.core.connection.v1.MsgConnectionOpenAck" => {
                self.build_connection_open_ack_tx(message_data).await
            }
            "/ibc.core.connection.v1.MsgConnectionOpenConfirm" => {
                self.build_connection_open_confirm_tx(message_data).await
            }

            // IBC Channel messages
            "/ibc.core.channel.v1.MsgChannelOpenInit" => {
                self.build_channel_open_init_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelOpenTry" => {
                self.build_channel_open_try_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelOpenAck" => {
                self.build_channel_open_ack_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelOpenConfirm" => {
                self.build_channel_open_confirm_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelCloseInit" => {
                self.build_channel_close_init_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelCloseConfirm" => {
                self.build_channel_close_confirm_tx(message_data).await
            }

            // IBC channel upgrade messages
            "/ibc.core.channel.v1.MsgChannelUpgradeInit" => {
                self.build_channel_upgrade_init_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelUpgradeTry" => {
                self.build_channel_upgrade_try_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelUpgradeAck" => {
                self.build_channel_upgrade_ack_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelUpgradeConfirm" => {
                self.build_channel_upgrade_confirm_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelUpgradeOpen" => {
                self.build_channel_upgrade_open_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelUpgradeTimeout" => {
                self.build_channel_upgrade_timeout_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgChannelUpgradeCancel" => {
                self.build_channel_upgrade_cancel_tx(message_data).await
            }
            CHANNEL_UPGRADE_FLUSH_TYPE_URL => {
                self.build_channel_upgrade_flush_tx(message_data).await
            }

            // IBC Packet messages
            "/ibc.core.channel.v1.MsgRecvPacket" => {
                return self.build_recv_packet_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgAcknowledgement" => {
                return self.build_acknowledgement_tx(message_data).await
            }
            "/ibc.core.channel.v1.MsgTimeout" => self.build_timeout_tx(message_data).await,
            "/ibc.core.channel.v1.MsgTimeoutOnClose" => {
                self.build_timeout_on_close_tx(message_data).await
            }
            PRUNE_PACKET_HISTORY_TYPE_URL => self.build_prune_packet_history_tx(message_data).await,

            // IBC Transfer messages
            "/ibc.applications.transfer.v1.MsgTransfer" => {
                self.build_transfer_tx(message_data).await
            }

            // Unknown message type
            _ => {
                tracing::error!("Unsupported message type: {}", type_url);
                Err(Error::Transaction(format!(
                    "Unsupported message type: {}",
                    type_url
                )))
            }
        }?;

        Ok(BuiltIbcTx {
            transactions: vec![transaction],
            kind: BuiltIbcTxKind::Singleton,
            rebuild_after_submission: false,
        })
    }

    //
    // Helper methods for building each message type
    //

    async fn build_create_client_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::client::v1::MsgCreateClient;
        use prost::Message;

        let msg = MsgCreateClient::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgCreateClient: {}", e)))?;

        let mut client = GenClientMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.create_client(request).await?.into_inner();

        // Extract unsigned CBOR from response
        // Gateway returns unsigned_tx as google.protobuf.Any with CBOR hex in the value field
        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in CreateClient response".to_string())
        })?;

        // The value field contains the CBOR hex string
        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "CreateClient: received unsigned CBOR (length: {}), client_id: {}",
            cbor_hex.len(),
            response.client_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgCreateClient (client_id: {})", response.client_id),
        })
    }

    async fn build_update_client_tx(&self, message_data: Vec<u8>) -> Result<BuiltIbcTx, Error> {
        use super::generated::ibc::core::client::v1::MsgUpdateClient;
        use prost::Message;

        let msg = MsgUpdateClient::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgUpdateClient: {}", e)))?;

        let client_id = msg.client_id.clone();
        let client_message_type_url = msg
            .client_message
            .as_ref()
            .map(|client_message| client_message.type_url.clone());
        let message_description =
            describe_update_client_message(client_message_type_url.as_deref());

        let mut client = GenClientMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.update_client(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in UpdateClient response".to_string())
        })?;

        tracing::info!(
            "{}: received unsigned transaction payload (length: {}), client_id: {}",
            message_description,
            unsigned_tx_any.value.len(),
            client_id
        );

        decode_update_client_transactions(
            client_message_type_url.as_deref(),
            unsigned_tx_any,
            &format!("{message_description} (client_id: {client_id})"),
        )
    }

    async fn build_recover_client_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::client::v1::MsgRecoverClient;
        use prost::Message;

        let msg = MsgRecoverClient::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgRecoverClient: {e}")))?;

        let subject_client_id = msg.subject_client_id.clone();
        let substitute_client_id = msg.substitute_client_id.clone();

        let mut client = GenClientMsgClient::new(self.channel.clone());
        let response = client
            .recover_client(tonic::Request::new(msg))
            .await?
            .into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in RecoverClient response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {e}")))?;

        tracing::info!(
            "RecoverClient: received unsigned CBOR (length: {}), subject_client_id: {}, substitute_client_id: {}",
            cbor_hex.len(),
            subject_client_id,
            substitute_client_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgRecoverClient (subject_client_id: {subject_client_id}, substitute_client_id: {substitute_client_id})"
            ),
        })
    }

    async fn build_upgrade_client_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::client::v1::MsgUpgradeClient;
        use prost::Message;

        let msg = MsgUpgradeClient::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgUpgradeClient: {e}")))?;

        let client_id = msg.client_id.clone();

        let mut client = GenClientMsgClient::new(self.channel.clone());
        let response = client
            .upgrade_client(tonic::Request::new(msg))
            .await?
            .into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in UpgradeClient response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {e}")))?;

        tracing::info!(
            "UpgradeClient: received unsigned CBOR (length: {}), client_id: {}",
            cbor_hex.len(),
            client_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgUpgradeClient (client_id: {client_id})"),
        })
    }

    async fn build_connection_open_init_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::connection::v1::MsgConnectionOpenInit;
        use prost::Message;

        let msg = MsgConnectionOpenInit::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgConnectionOpenInit: {}", e))
        })?;

        let client_id = msg.client_id.clone();

        let mut client = GenConnectionMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.connection_open_init(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ConnectionOpenInit response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ConnectionOpenInit: received unsigned CBOR (length: {}), client_id: {}",
            cbor_hex.len(),
            client_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgConnectionOpenInit (client_id: {})", client_id),
        })
    }

    async fn build_connection_open_try_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::connection::v1::MsgConnectionOpenTry;
        use prost::Message;

        let msg = MsgConnectionOpenTry::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgConnectionOpenTry: {}", e))
        })?;

        let client_id = msg.client_id.clone();

        let mut client = GenConnectionMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.connection_open_try(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ConnectionOpenTry response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ConnectionOpenTry: received unsigned CBOR (length: {}), client_id: {}",
            cbor_hex.len(),
            client_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgConnectionOpenTry (client_id: {})", client_id),
        })
    }

    async fn build_connection_open_ack_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::connection::v1::MsgConnectionOpenAck;
        use prost::Message;

        let msg = MsgConnectionOpenAck::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgConnectionOpenAck: {}", e))
        })?;

        let connection_id = msg.connection_id.clone();

        let mut client = GenConnectionMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.connection_open_ack(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ConnectionOpenAck response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ConnectionOpenAck: received unsigned CBOR (length: {}), connection_id: {}",
            cbor_hex.len(),
            connection_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgConnectionOpenAck (connection_id: {})", connection_id),
        })
    }

    async fn build_connection_open_confirm_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::connection::v1::MsgConnectionOpenConfirm;
        use prost::Message;

        let msg = MsgConnectionOpenConfirm::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgConnectionOpenConfirm: {}", e))
        })?;

        let connection_id = msg.connection_id.clone();

        let mut client = GenConnectionMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.connection_open_confirm(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ConnectionOpenConfirm response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ConnectionOpenConfirm: received unsigned CBOR (length: {}), connection_id: {}",
            cbor_hex.len(),
            connection_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgConnectionOpenConfirm (connection_id: {})",
                connection_id
            ),
        })
    }

    async fn build_channel_open_init_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgChannelOpenInit;
        use prost::Message;

        let msg = MsgChannelOpenInit::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgChannelOpenInit: {}", e))
        })?;

        let port_id = msg.port_id.clone();

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.channel_open_init(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ChannelOpenInit response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ChannelOpenInit: received unsigned CBOR (length: {}), port_id: {}, channel_id: {}",
            cbor_hex.len(),
            port_id,
            response.channel_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgChannelOpenInit (port: {}, channel: {})",
                port_id, response.channel_id
            ),
        })
    }

    async fn build_channel_open_try_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgChannelOpenTry;
        use prost::Message;

        let msg = MsgChannelOpenTry::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgChannelOpenTry: {}", e))
        })?;

        let port_id = msg.port_id.clone();

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.channel_open_try(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ChannelOpenTry response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ChannelOpenTry: received unsigned CBOR (length: {}), port_id: {}",
            cbor_hex.len(),
            port_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgChannelOpenTry (port: {})", port_id),
        })
    }

    async fn build_channel_open_ack_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgChannelOpenAck;
        use prost::Message;

        let msg = MsgChannelOpenAck::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgChannelOpenAck: {}", e))
        })?;

        let port_id = msg.port_id.clone();
        let channel_id = msg.channel_id.clone();

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.channel_open_ack(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ChannelOpenAck response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ChannelOpenAck: received unsigned CBOR (length: {}), port_id: {}, channel_id: {}",
            cbor_hex.len(),
            port_id,
            channel_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgChannelOpenAck (port: {}, channel: {})",
                port_id, channel_id
            ),
        })
    }

    async fn build_channel_open_confirm_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgChannelOpenConfirm;
        use prost::Message;

        let msg = MsgChannelOpenConfirm::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgChannelOpenConfirm: {}", e))
        })?;

        let port_id = msg.port_id.clone();
        let channel_id = msg.channel_id.clone();

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.channel_open_confirm(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ChannelOpenConfirm response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ChannelOpenConfirm: received unsigned CBOR (length: {}), port_id: {}, channel_id: {}",
            cbor_hex.len(),
            port_id,
            channel_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgChannelOpenConfirm (port: {}, channel: {})",
                port_id, channel_id
            ),
        })
    }

    async fn build_channel_close_init_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgChannelCloseInit;
        use prost::Message;

        let msg = MsgChannelCloseInit::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgChannelCloseInit: {}", e))
        })?;

        let port_id = msg.port_id.clone();
        let channel_id = msg.channel_id.clone();

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.channel_close_init(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ChannelCloseInit response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ChannelCloseInit: received unsigned CBOR (length: {}), port_id: {}, channel_id: {}",
            cbor_hex.len(),
            port_id,
            channel_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgChannelCloseInit (port: {}, channel: {})",
                port_id, channel_id
            ),
        })
    }

    async fn build_channel_close_confirm_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgChannelCloseConfirm;
        use prost::Message;

        let msg = MsgChannelCloseConfirm::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgChannelCloseConfirm: {}", e))
        })?;

        let port_id = msg.port_id.clone();
        let channel_id = msg.channel_id.clone();

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.channel_close_confirm(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in ChannelCloseConfirm response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "ChannelCloseConfirm: received unsigned CBOR (length: {}), port_id: {}, channel_id: {}",
            cbor_hex.len(),
            port_id,
            channel_id
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgChannelCloseConfirm (port: {}, channel: {})",
                port_id, channel_id
            ),
        })
    }

    channel_upgrade_tx!(
        build_channel_upgrade_init_tx,
        MsgChannelUpgradeInit,
        channel_upgrade_init,
        "MsgChannelUpgradeInit"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_try_tx,
        MsgChannelUpgradeTry,
        channel_upgrade_try,
        "MsgChannelUpgradeTry"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_ack_tx,
        MsgChannelUpgradeAck,
        channel_upgrade_ack,
        "MsgChannelUpgradeAck"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_confirm_tx,
        MsgChannelUpgradeConfirm,
        channel_upgrade_confirm,
        "MsgChannelUpgradeConfirm"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_open_tx,
        MsgChannelUpgradeOpen,
        channel_upgrade_open,
        "MsgChannelUpgradeOpen"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_timeout_tx,
        MsgChannelUpgradeTimeout,
        channel_upgrade_timeout,
        "MsgChannelUpgradeTimeout"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_cancel_tx,
        MsgChannelUpgradeCancel,
        channel_upgrade_cancel,
        "MsgChannelUpgradeCancel"
    );
    channel_upgrade_tx!(
        build_channel_upgrade_flush_tx,
        MsgChannelUpgradeFlush,
        channel_upgrade_flush,
        "MsgChannelUpgradeFlush"
    );

    async fn build_recv_packet_tx(&self, message_data: Vec<u8>) -> Result<BuiltIbcTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgRecvPacket;
        use prost::Message;

        let msg = MsgRecvPacket::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgRecvPacket: {}", e)))?;

        let sequence = msg
            .packet
            .as_ref()
            .ok_or_else(|| Error::Transaction("MsgRecvPacket missing packet".to_string()))?
            .sequence;

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.recv_packet(request).await?.into_inner();
        Self::receive_build(response, sequence)
    }

    fn receive_build(
        response: super::generated::ibc::core::channel::v1::MsgRecvPacketResponse,
        sequence: u64,
    ) -> Result<BuiltIbcTx, Error> {
        use super::generated::ibc::core::channel::v1::ResponseResultType;
        match ResponseResultType::try_from(response.result) {
            Ok(ResponseResultType::Noop) if response.unsigned_tx.is_none() => {
                return Ok(BuiltIbcTx {
                    transactions: vec![],
                    kind: BuiltIbcTxKind::ReceiveNoop,
                    rebuild_after_submission: false,
                });
            }
            Ok(ResponseResultType::Unspecified | ResponseResultType::Success) => {}
            _ => return Err(Error::Transaction("Invalid RecvPacket result".into())),
        }
        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in RecvPacket response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "RecvPacket: received unsigned CBOR (length: {}), sequence: {}",
            cbor_hex.len(),
            sequence
        );

        Ok(BuiltIbcTx {
            transactions: vec![UnsignedTx {
                cbor_hex,
                description: packet_transaction_description(
                    &unsigned_tx_any.type_url,
                    "MsgRecvPacket",
                    sequence,
                )?,
            }],
            kind: BuiltIbcTxKind::Singleton,
            rebuild_after_submission: false,
        })
    }

    async fn build_acknowledgement_tx(&self, message_data: Vec<u8>) -> Result<BuiltIbcTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgAcknowledgement;
        use prost::Message;

        let msg = MsgAcknowledgement::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgAcknowledgement: {}", e))
        })?;

        let sequence = msg
            .packet
            .as_ref()
            .ok_or_else(|| Error::Transaction("MsgAcknowledgement missing packet".to_string()))?
            .sequence;

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.acknowledgement(request).await?.into_inner();

        Self::acknowledgement_build(response, sequence)
    }

    fn acknowledgement_build(
        response: super::generated::ibc::core::channel::v1::MsgAcknowledgementResponse,
        sequence: u64,
    ) -> Result<BuiltIbcTx, Error> {
        use super::generated::ibc::core::channel::v1::ResponseResultType;
        match ResponseResultType::try_from(response.result) {
            Ok(ResponseResultType::Noop) if response.unsigned_tx.is_none() => {
                return Ok(BuiltIbcTx {
                    transactions: vec![],
                    kind: BuiltIbcTxKind::AcknowledgementNoop,
                    rebuild_after_submission: false,
                });
            }
            Ok(ResponseResultType::Unspecified | ResponseResultType::Success) => {}
            _ => return Err(Error::Transaction("Invalid Acknowledgement result".into())),
        }
        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in Acknowledgement response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "Acknowledgement: received unsigned CBOR (length: {}), sequence: {}",
            cbor_hex.len(),
            sequence
        );

        Ok(BuiltIbcTx {
            transactions: vec![UnsignedTx {
                cbor_hex,
                description: packet_transaction_description(
                    &unsigned_tx_any.type_url,
                    "MsgAcknowledgement",
                    sequence,
                )?,
            }],
            kind: BuiltIbcTxKind::Singleton,
            rebuild_after_submission: false,
        })
    }

    async fn build_transfer_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use ibc_proto::ibc::applications::transfer::v1::MsgTransfer;
        use prost::Message;

        let msg = MsgTransfer::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgTransfer: {}", e)))?;

        let gateway_msg = cardano_transfer_request(&msg)?;

        tracing::info!(
            "Preparing transfer request for gateway: source_port={} source_channel={} receiver={} sender={} token={:?} amount={:?} timeout_height={:?} timeout_timestamp={} memo_len={}",
            msg.source_port,
            msg.source_channel,
            msg.receiver,
            gateway_msg.sender,
            gateway_msg.token.as_ref().map(|token| token.denom.as_str()),
            gateway_msg.token.as_ref().map(|token| token.amount),
            gateway_msg.timeout_height
                .as_ref()
                .map(|height| format!("{}-{}", height.revision_number, height.revision_height)),
            msg.timeout_timestamp,
            msg.memo.len(),
        );

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(gateway_msg);

        let response = client.transfer(request).await?.into_inner();

        let unsigned_tx_any = response
            .unsigned_tx
            .ok_or_else(|| Error::Transaction("No unsigned_tx in Transfer response".to_string()))?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "Transfer: received unsigned CBOR (length: {}), source_channel: {}",
            cbor_hex.len(),
            msg.source_channel
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!("MsgTransfer (channel: {})", msg.source_channel),
        })
    }

    async fn build_timeout_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgTimeout;
        use prost::Message;

        let msg = MsgTimeout::decode(&message_data[..])
            .map_err(|e| Error::Transaction(format!("Failed to decode MsgTimeout: {}", e)))?;

        let sequence = msg
            .packet
            .as_ref()
            .ok_or_else(|| Error::Transaction("MsgTimeout missing packet".to_string()))?
            .sequence;

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.timeout(request).await?.into_inner();

        let unsigned_tx_any = response
            .unsigned_tx
            .ok_or_else(|| Error::Transaction("No unsigned_tx in Timeout response".to_string()))?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "Timeout: received unsigned CBOR (length: {}), sequence: {}",
            cbor_hex.len(),
            sequence
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: packet_transaction_description(
                &unsigned_tx_any.type_url,
                "MsgTimeout",
                sequence,
            )?,
        })
    }

    async fn build_timeout_on_close_tx(&self, message_data: Vec<u8>) -> Result<UnsignedTx, Error> {
        use super::generated::ibc::core::channel::v1::MsgTimeoutOnClose;
        use prost::Message;

        let msg = MsgTimeoutOnClose::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgTimeoutOnClose: {}", e))
        })?;

        let sequence = msg
            .packet
            .as_ref()
            .ok_or_else(|| Error::Transaction("MsgTimeoutOnClose missing packet".to_string()))?
            .sequence;

        let mut client = GenChannelMsgClient::new(self.channel.clone());
        let request = tonic::Request::new(msg);

        let response = client.timeout_on_close(request).await?.into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in TimeoutOnClose response".to_string())
        })?;

        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "TimeoutOnClose: received unsigned CBOR (length: {}), sequence: {}",
            cbor_hex.len(),
            sequence
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: packet_transaction_description(
                &unsigned_tx_any.type_url,
                "MsgTimeoutOnClose",
                sequence,
            )?,
        })
    }

    async fn build_prune_packet_history_tx(
        &self,
        message_data: Vec<u8>,
    ) -> Result<UnsignedTx, Error> {
        use prost::Message;

        let msg = MsgPrunePacketHistory::decode(&message_data[..]).map_err(|e| {
            Error::Transaction(format!("Failed to decode MsgPrunePacketHistory: {}", e))
        })?;
        let port_id = msg.port_id.clone();
        let channel_id = msg.channel_id.clone();
        let sequence = msg.sequence;

        let mut client = CardanoMsgClient::new(self.channel.clone());
        let response = client
            .prune_packet_history(tonic::Request::new(msg))
            .await?
            .into_inner();

        let unsigned_tx_any = response.unsigned_tx.ok_or_else(|| {
            Error::Transaction("No unsigned_tx in PrunePacketHistory response".to_string())
        })?;
        let cbor_hex = String::from_utf8(unsigned_tx_any.value)
            .map_err(|e| Error::Transaction(format!("Invalid UTF-8 in unsigned_tx: {}", e)))?;

        tracing::info!(
            "PrunePacketHistory: received unsigned CBOR (length: {}), port_id: {}, channel_id: {}, sequence: {}",
            cbor_hex.len(),
            port_id,
            channel_id,
            sequence
        );

        Ok(UnsignedTx {
            cbor_hex,
            description: format!(
                "MsgPrunePacketHistory (port: {}, channel: {}, sequence: {})",
                port_id, channel_id, sequence
            ),
        })
    }

    /// Ask the Gateway to build a HostState heartbeat after the epoch midpoint
    /// only if no HostState transaction has occurred in that epoch.
    pub async fn build_host_state_heartbeat(
        &self,
        signer: &str,
    ) -> Result<HostStateHeartbeatBuild, Error> {
        let mut client = CardanoMsgClient::new(self.channel.clone());
        let response: BuildHostStateHeartbeatResponse = client
            .build_host_state_heartbeat(tonic::Request::new(BuildHostStateHeartbeatRequest {
                signer: signer.to_string(),
            }))
            .await?
            .into_inner();

        let unsigned_tx = response
            .unsigned_tx
            .map(|tx| {
                String::from_utf8(tx.value)
                    .map(|cbor_hex| UnsignedTx {
                        cbor_hex,
                        description: format!(
                            "HostState heartbeat for Cardano epoch {}",
                            response.current_epoch
                        ),
                    })
                    .map_err(|e| {
                        Error::Transaction(format!(
                            "Invalid UTF-8 in HostState heartbeat unsigned_tx: {e}"
                        ))
                    })
            })
            .transpose()?;

        Ok(HostStateHeartbeatBuild {
            heartbeat_required: response.heartbeat_required,
            current_epoch: response.current_epoch,
            host_state_epoch: response.host_state_epoch,
            next_check_delay_ms: response.next_check_delay_ms,
            unsigned_tx,
        })
    }

    /// Submit a signed transaction to the Cardano blockchain via Gateway
    #[deprecated(
        note = "Hermes must submit exact signed bytes through trusted Ogmios, then call observe_tx"
    )]
    pub async fn submit_signed_tx(&self, signed_tx_cbor: &str) -> Result<TxSubmitResponse, Error> {
        tracing::info!(
            "Submitting signed transaction (CBOR length: {})",
            signed_tx_cbor.len()
        );

        let mut client = CardanoMsgClient::new(self.channel.clone());

        let request = tonic::Request::new(SubmitSignedTxRequest {
            signed_tx_cbor: signed_tx_cbor.to_string(),
            description: "Hermes IBC transaction".to_string(),
        });

        let response: SubmitSignedTxResponse = client.submit_signed_tx(request).await?.into_inner();

        let height = parse_submit_signed_tx_height(&response.height)?;

        // Convert proto events to IbcEvent
        let events = response
            .events
            .into_iter()
            .map(|e| IbcEvent {
                event_type: e.r#type,
                attributes: e.attributes.into_iter().map(|a| (a.key, a.value)).collect(),
            })
            .collect();

        Ok(TxSubmitResponse {
            tx_hash: response.tx_hash,
            height,
            events,
        })
    }

    /// Wait for a transaction submitted through Hermes's trusted node path and
    /// finalize the matching pending Gateway state update by body hash only.
    pub async fn observe_tx(
        &self,
        tx_hash: &str,
        allow_untracked: bool,
    ) -> Result<TxSubmitResponse, Error> {
        self.observe_tx_with_timeout(
            tx_hash,
            allow_untracked,
            std::time::Duration::from_secs(210),
        )
        .await
    }

    async fn observe_tx_with_timeout(
        &self,
        tx_hash: &str,
        allow_untracked: bool,
        timeout: std::time::Duration,
    ) -> Result<TxSubmitResponse, Error> {
        let mut client = CardanoMsgClient::new(self.channel.clone());
        let mut request = tonic::Request::new(ObserveTxRequest {
            tx_hash: tx_hash.to_string(),
            allow_untracked,
        });
        request.set_timeout(timeout);
        // The transport timeout covers response headers. Also bound reading the
        // gRPC response body, retaining the hash at the caller on either failure.
        let response: ObserveTxResponse = tokio::time::timeout(timeout, client.observe_tx(request))
            .await
            .map_err(|_| Error::GatewayStatus {
                code: tonic::Code::DeadlineExceeded,
                message: format!("Gateway observation timed out for transaction {tx_hash}"),
            })??
            .into_inner();

        let height = parse_submit_signed_tx_height(&response.height)?;
        let events = response
            .events
            .into_iter()
            .map(|event| IbcEvent {
                event_type: event.r#type,
                attributes: event
                    .attributes
                    .into_iter()
                    .map(|attribute| (attribute.key, attribute.value))
                    .collect(),
            })
            .collect();

        Ok(TxSubmitResponse {
            tx_hash: response.tx_hash,
            height,
            events,
        })
    }

    /// Get the Gateway endpoint URL
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Query block header at a specific height
    pub async fn query_block_header(&self, _height: Height) -> Result<Vec<u8>, Error> {
        // TODO: Implement block header query
        tracing::warn!("query_block_header: stub implementation");
        Ok(vec![])
    }

    pub async fn query_packet_delay(
        &self,
        request: crate::chain::requests::QueryPacketDelayRequest,
    ) -> Result<std::time::Duration, Error> {
        use super::generated::ibc::cardano::v1::{
            query_client::QueryClient, QueryPacketDelayRequest,
        };
        let response = QueryClient::new(self.proof_channel.clone())
            .packet_delay(QueryPacketDelayRequest {
                connection_id: request.connection_id.to_string(),
                client_id: request.client_id.to_string(),
                revision_number: request.proof_height.revision_number(),
                revision_height: request.proof_height.revision_height(),
            })
            .await?
            .into_inner();
        if response.current_time_ns == 0 || response.earliest_valid_time_ns == 0 {
            return Err(Error::Query(
                "Missing Cardano packet delay timestamp".into(),
            ));
        }
        Ok(std::time::Duration::from_nanos(
            response
                .earliest_valid_time_ns
                .saturating_sub(response.current_time_ns),
        ))
    }

    /// Query IBC events since a given height
    /// Returns events grouped by block height
    pub async fn query_events(
        &self,
        since_height: Height,
    ) -> Result<super::generated::ibc::cardano::v1::QueryEventsResponse, Error> {
        use super::generated::ibc::cardano::v1::{query_client::QueryClient, QueryEventsRequest};

        tracing::debug!("Querying events since height: {}", since_height);

        let mut client = QueryClient::new(self.proof_channel.clone());
        let request = tonic::Request::new(QueryEventsRequest {
            since_height: since_height.revision_height(),
        });

        let response = client.events(request).await?.into_inner();

        tracing::debug!(
            "Received {} block events, current height: {}",
            response.events.len(),
            response.current_height
        );

        Ok(response)
    }
}

fn parse_ibc_denom_hash(value: &str) -> Result<[u8; 32], Error> {
    let hash = value.strip_prefix("ibc/").unwrap_or(value);
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::GatewayClient(format!(
            "invalid ICS-20 denomination hash '{value}': expected 64 hexadecimal characters, optionally prefixed by 'ibc/'"
        )));
    }

    let bytes = hex::decode(hash).map_err(|_| {
        Error::GatewayClient(format!(
            "invalid ICS-20 denomination hash '{value}': expected hexadecimal characters"
        ))
    })?;
    bytes.try_into().map_err(|_| {
        Error::GatewayClient(format!(
            "invalid ICS-20 denomination hash '{value}': expected 32 bytes"
        ))
    })
}

fn resolve_gateway_denom(
    denom: GatewayDenom,
    expected_hash: [u8; 32],
) -> Result<ResolvedDenom, Error> {
    if denom.base.is_empty() {
        return Err(Error::GatewayClient(
            "Gateway returned a denomination with an empty base".to_string(),
        ));
    }

    let mut path_segments = Vec::with_capacity(denom.trace.len() * 2);
    for hop in denom.trace {
        if hop.port_id.is_empty()
            || hop.channel_id.is_empty()
            || hop.port_id.contains('/')
            || hop.channel_id.contains('/')
        {
            return Err(Error::GatewayClient(
                "Gateway returned an invalid denomination trace hop".to_string(),
            ));
        }
        path_segments.push(hop.port_id);
        path_segments.push(hop.channel_id);
    }

    let resolved = ResolvedDenom {
        path: path_segments.join("/"),
        base_denom: denom.base,
    };
    let full_denom = resolved.full_denom();
    let actual_hash: [u8; 32] = Sha256::digest(full_denom.as_bytes()).into();
    if actual_hash != expected_hash {
        return Err(Error::GatewayClient(format!(
            "Gateway denomination response does not match requested ICS-20 hash {}",
            hex::encode_upper(expected_hash)
        )));
    }

    Ok(resolved)
}

fn read_gateway_file(path: &Path, description: &str) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|error| {
        Error::GatewayClient(format!(
            "failed to read Gateway {description} file {}: {error}",
            path.display()
        ))
    })
}

fn read_gateway_auth_token(path: &Path) -> Result<AsciiMetadataValue, Error> {
    let bytes = read_gateway_file(path, "authentication token")?;
    let token = std::str::from_utf8(&bytes).map_err(|error| {
        Error::GatewayClient(format!(
            "Gateway authentication token file {} is not valid UTF-8: {error}",
            path.display()
        ))
    })?;
    authorization_metadata(token)
}

fn authorization_metadata(token: &str) -> Result<AsciiMetadataValue, Error> {
    let token = token.trim();
    if token.is_empty() {
        return Err(Error::GatewayClient(
            "Gateway authentication token must not be empty".to_string(),
        ));
    }

    let mut authorization = format!("Bearer {token}")
        .parse::<AsciiMetadataValue>()
        .map_err(|_| {
            Error::GatewayClient(
                "Gateway authentication token contains characters that are invalid in gRPC metadata"
                    .to_string(),
            )
        })?;
    authorization.set_sensitive(true);
    Ok(authorization)
}

fn validate_gateway_endpoint(uri: &Uri) -> Result<bool, Error> {
    match uri.scheme_str() {
        Some("https") => Ok(true),
        Some("http") => {
            let host = uri.host().ok_or_else(|| {
                Error::GatewayClient("Gateway endpoint must include a host".to_string())
            })?;

            if is_loopback_host(host) {
                Ok(false)
            } else {
                Err(Error::GatewayClient(format!(
                    "refusing plaintext gRPC connection to non-loopback Gateway host '{host}'; use an https:// endpoint"
                )))
            }
        }
        Some(scheme) => Err(Error::GatewayClient(format!(
            "unsupported Gateway endpoint scheme '{scheme}'; use https://, or http:// for loopback only"
        ))),
        None => Err(Error::GatewayClient(
            "Gateway endpoint must include an https:// scheme, or http:// for loopback only"
                .to_string(),
        )),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    matches!(host.parse::<IpAddr>(), Ok(address) if address.is_loopback())
}

fn parse_submit_signed_tx_height(raw_height: &str) -> Result<Option<Height>, Error> {
    if raw_height.is_empty() {
        return Ok(None);
    }

    let (revision_number, revision_height) = raw_height
        .split_once('-')
        .ok_or_else(|| invalid_submit_signed_tx_height(raw_height))?;

    let revision_number = revision_number
        .parse::<u64>()
        .map_err(|_| invalid_submit_signed_tx_height(raw_height))?;
    let revision_height = revision_height
        .parse::<u64>()
        .map_err(|_| invalid_submit_signed_tx_height(raw_height))?;

    Height::new(revision_number, revision_height)
        .map(Some)
        .map_err(|_| invalid_submit_signed_tx_height(raw_height))
}

fn invalid_submit_signed_tx_height(raw_height: &str) -> Error {
    Error::GatewayClient(format!(
        "Gateway returned invalid height string: {}",
        raw_height
    ))
}

fn cardano_transfer_request(
    msg: &ibc_proto::ibc::applications::transfer::v1::MsgTransfer,
) -> Result<super::generated::ibc::core::channel::v1::MsgTransfer, Error> {
    let token = msg
        .token
        .as_ref()
        .ok_or_else(|| Error::Transaction("MsgTransfer missing token".to_string()))?;
    Ok(super::generated::ibc::core::channel::v1::MsgTransfer {
        source_port: msg.source_port.clone(),
        source_channel: msg.source_channel.clone(),
        token: Some(cardano_transfer_token_from_canonical(token)?),
        sender: super::signing_policy::transfer_sender_key_hash(&msg.sender)
            .map_err(Error::Transaction)?,
        receiver: msg.receiver.clone(),
        timeout_height: msg.timeout_height.as_ref().map(|height| {
            super::generated::ibc::core::client::v1::Height {
                revision_number: height.revision_number,
                revision_height: height.revision_height,
            }
        }),
        timeout_timestamp: msg.timeout_timestamp,
        memo: msg.memo.clone(),
        // Keep the complete original address in the separate signer field.
        signer: msg.sender.clone(),
    })
}

/// Convert canonical ICS-20 transfer token data into the Gateway's Cardano transfer token.
///
/// Canonical ICS-20 encodes amounts as decimal strings and Hermes models them as `U256`.
/// The Cardano Gateway transfer protobuf represents voucher quantities as Cardano native
/// asset quantities, which are bounded to `u64`. Validate that protocol constraint before
/// asking the Gateway to build a transfer transaction or create the packet.
fn cardano_transfer_token_from_canonical(
    coin: &ibc_proto::cosmos::base::v1beta1::Coin,
) -> Result<super::generated::ibc::core::channel::v1::Coin, Error> {
    let amount = parse_cardano_native_asset_quantity(&coin.amount, &coin.denom)?;

    Ok(super::generated::ibc::core::channel::v1::Coin {
        denom: coin.denom.clone(),
        amount,
    })
}

fn parse_cardano_native_asset_quantity(amount: &str, denom: &str) -> Result<u64, Error> {
    if amount.is_empty() || !amount.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Transaction(format!(
            "Invalid Cardano MsgTransfer amount '{}' for denom '{}': expected an unsigned base-10 integer string within the Cardano native asset quantity range 0..={} (u64)",
            amount, denom, CARDANO_NATIVE_ASSET_MAX_QUANTITY
        )));
    }

    amount.parse::<u64>().map_err(|_| {
        Error::Transaction(format!(
            "Invalid Cardano MsgTransfer amount '{}' for denom '{}': exceeds the Cardano native asset quantity range 0..={} (u64). Canonical ICS-20 amounts may be larger, but Cardano ICS-20 vouchers are limited to this range",
            amount, denom, CARDANO_NATIVE_ASSET_MAX_QUANTITY
        ))
    })
}

fn packet_transaction_description(
    profile: &str,
    operation: &str,
    sequence: u64,
) -> Result<String, Error> {
    match profile {
        "" => Ok(format!("{operation} (sequence: {sequence})")),
        "/ibc.cardano.v1.InitializePacketLanes" if operation == "MsgRecvPacket" => {
            Ok("InitializePacketLanes".into())
        }
        "/ibc.cardano.v1.ConsolidatePacketLiquidity" => Ok("ConsolidatePacketLiquidity".into()),
        _ => Err(Error::Transaction(format!(
            "Unsupported {operation} transaction profile {profile}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn acknowledgement_noop_requires_an_explicit_result_and_no_transaction() {
        use super::super::generated::ibc::core::channel::v1::{
            MsgAcknowledgementResponse, ResponseResultType,
        };
        let mut response = MsgAcknowledgementResponse::default();
        let build = super::GatewayClient::acknowledgement_build;
        assert!(build(response.clone(), 7).is_err());
        response.result = ResponseResultType::Noop as i32;
        let noop = build(response.clone(), 7).unwrap();
        assert_eq!(noop.kind, super::BuiltIbcTxKind::AcknowledgementNoop);
        assert!(noop.transactions.is_empty());
        response.unsigned_tx = Some(prost_types::Any {
            type_url: String::new(),
            value: b"42".to_vec(),
        });
        assert!(build(response.clone(), 7).is_err());
        response.result = ResponseResultType::Success as i32;
        assert_eq!(
            build(response, 7).unwrap().kind,
            super::BuiltIbcTxKind::Singleton
        );
    }

    #[test]
    fn only_explicit_receive_noop_can_omit_the_transaction() {
        use super::super::generated::ibc::core::channel::v1::{
            MsgRecvPacketResponse, ResponseResultType,
        };
        let mut response = MsgRecvPacketResponse::default();
        assert!(super::GatewayClient::receive_build(response.clone(), 7).is_err());
        response.result = ResponseResultType::Noop as i32;
        let noop = super::GatewayClient::receive_build(response.clone(), 7).unwrap();
        assert_eq!(noop.kind, super::BuiltIbcTxKind::ReceiveNoop);
        assert!(noop.transactions.is_empty());

        response.unsigned_tx = Some(prost_types::Any {
            type_url: String::new(),
            value: b"42".to_vec(),
        });
        assert!(super::GatewayClient::receive_build(response.clone(), 7).is_err());
        for invalid in [ResponseResultType::Failure as i32, 99] {
            response.result = invalid;
            assert!(super::GatewayClient::receive_build(response.clone(), 7).is_err());
        }
        response.result = ResponseResultType::Unspecified as i32;
        assert_eq!(
            super::GatewayClient::receive_build(response, 7)
                .unwrap()
                .transactions
                .len(),
            1
        );
    }

    #[test]
    fn accepted_status_uses_exact_ledger_nanoseconds_and_fails_closed() {
        let mut metadata = tonic::metadata::MetadataMap::new();
        assert!(super::GatewayClient::accepted_status(123, &metadata).is_err());
        for invalid in ["0", "-1", "not-a-time", "18446744073709551616"] {
            metadata.insert("x-cardano-block-timestamp-ns", invalid.parse().unwrap());
            assert!(super::GatewayClient::accepted_status(123, &metadata).is_err());
        }
        metadata.insert(
            "x-cardano-block-timestamp-ns",
            "1795210428123456789".parse().unwrap(),
        );
        let status = super::GatewayClient::accepted_status(123, &metadata).unwrap();
        assert_eq!(status.height.revision_height(), 123);
        assert_eq!(status.timestamp.nanoseconds(), 1795210428123456789);
        assert!(super::GatewayClient::accepted_status(0, &metadata).is_err());
    }

    #[test]
    fn state_only_metadata_preserves_the_requested_height() {
        for include_proof in [true, false] {
            let height =
                ibc_relayer_types::core::ics02_client::height::Height::new(0, 123).unwrap();
            let request = super::GatewayClient::channel_request(
                "transfer",
                "channel-0",
                Some(height),
                include_proof,
            )
            .unwrap();
            assert_eq!(
                request.metadata().get("x-cosmos-block-height").unwrap(),
                "123"
            );
            assert_eq!(
                request.metadata().get("x-cardano-include-proof").is_none(),
                include_proof
            );
            if !include_proof {
                assert_eq!(
                    request.metadata().get("x-cardano-include-proof").unwrap(),
                    "false"
                );
            }
        }
    }

    #[tokio::test]
    async fn client_proof_uses_the_separate_read_channel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let normal = tonic::transport::Channel::from_static("http://127.0.0.1:1").connect_lazy();
        let proof = tonic::transport::Channel::from_shared(endpoint.clone())
            .unwrap()
            .connect_lazy();
        let auth = super::GatewayAuthInterceptor {
            authorization: None,
        };
        let client = super::GatewayClient {
            endpoint,
            channel: tonic::service::interceptor::InterceptedService::new(
                normal.clone(),
                auth.clone(),
            ),
            initialization_channel: tonic::service::interceptor::InterceptedService::new(
                normal,
                auth.clone(),
            ),
            proof_channel: tonic::service::interceptor::InterceptedService::new(proof, auth),
        };
        let request =
            tokio::spawn(async move { client.query_client_state("07-tendermint-0", None).await });
        let (_stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                .await
                .expect("client proof did not use the proof channel")
                .unwrap();
        assert!(!request.is_finished());
        request.abort();
    }

    #[tokio::test]
    async fn observation_times_out_when_gateway_accepts_connection_but_never_replies() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let channel = tonic::transport::Channel::from_shared(endpoint.clone())
            .unwrap()
            .connect_lazy();
        let client = super::GatewayClient {
            proof_channel: tonic::service::interceptor::InterceptedService::new(
                channel.clone(),
                super::GatewayAuthInterceptor {
                    authorization: None,
                },
            ),
            initialization_channel: tonic::service::interceptor::InterceptedService::new(
                channel.clone(),
                super::GatewayAuthInterceptor {
                    authorization: None,
                },
            ),
            endpoint,
            channel: tonic::service::interceptor::InterceptedService::new(
                channel,
                super::GatewayAuthInterceptor {
                    authorization: None,
                },
            ),
        };
        let (connected, accepted) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            connected.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.observe_tx_with_timeout(
                "pending-hash",
                true,
                std::time::Duration::from_millis(100),
            ),
        )
        .await
        .unwrap();
        accepted.await.unwrap();
        assert!(result.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn bootstrap_times_out_when_gateway_accepts_connection_but_never_replies() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let channel = tonic::transport::Channel::from_shared(endpoint.clone())
            .unwrap()
            .connect_lazy();
        let client = super::GatewayClient {
            proof_channel: tonic::service::interceptor::InterceptedService::new(
                channel.clone(),
                super::GatewayAuthInterceptor {
                    authorization: None,
                },
            ),
            initialization_channel: tonic::service::interceptor::InterceptedService::new(
                channel.clone(),
                super::GatewayAuthInterceptor {
                    authorization: None,
                },
            ),
            endpoint,
            channel: tonic::service::interceptor::InterceptedService::new(
                channel,
                super::GatewayAuthInterceptor {
                    authorization: None,
                },
            ),
        };
        let (connected, accepted) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            connected.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.query_new_client_with_timeout(0, 0, std::time::Duration::from_millis(100)),
        )
        .await
        .unwrap();
        accepted.await.unwrap();
        assert!(result.is_err());
        server.abort();
    }

    #[test]
    fn acknowledgement_batch_request_decodes_gateway_wire_fields() {
        use prost::Message;
        let bytes = hex::decode("0a01611201701a01632a0201022a0103").unwrap();
        let request = super::super::generated::ibc::cardano::v1::BuildPacketBatchRequest::decode(
            bytes.as_slice(),
        )
        .unwrap();
        assert_eq!(request.signer, "a");
        assert_eq!(request.channel_id, "c");
        assert_eq!(request.acknowledgements, vec![vec![1, 2], vec![3]]);
    }
    use super::*;
    use ibc_proto::cosmos::base::v1beta1::Coin as ProtoCoin;
    use ibc_proto::ibc::core::client::v1::MsgRecoverClient as CanonicalMsgRecoverClient;
    use ibc_proto::ibc::core::client::v1::MsgUpgradeClient as CanonicalMsgUpgradeClient;
    use prost::Message;

    fn packet_page(sequences: &[u64], next: &[u8], height: u64) -> PacketPage {
        PacketPage {
            packets: sequences
                .iter()
                .map(|sequence| PacketState {
                    port_id: "transfer".into(),
                    channel_id: "channel-0".into(),
                    sequence: *sequence,
                    data: vec![1],
                })
                .collect(),
            height: Some(RawHeight {
                revision_number: 0,
                revision_height: height,
            }),
            pagination: Some(PageResponse {
                next_key: next.to_vec(),
                total: 0,
            }),
        }
    }

    #[tokio::test]
    async fn packet_pages_all_follows_keys_and_pins_the_first_height() {
        let calls = std::cell::Cell::new(0);
        let (packets, height) = collect_packet_pages(Paginate::All, None, |page, height| {
            let call = calls.get();
            calls.set(call + 1);
            assert_eq!(page.limit, 100);
            assert_eq!(page.offset, 0);
            let response = if call == 0 {
                assert!(page.key.is_empty());
                assert!(height.is_none());
                packet_page(&(1..=100).collect::<Vec<_>>(), b"next", 42)
            } else {
                assert_eq!(page.key, b"next");
                assert_eq!(height, Some(Height::new(0, 42).unwrap()));
                packet_page(&[101], b"", 42)
            };
            std::future::ready(Ok(response))
        })
        .await
        .unwrap();
        assert_eq!(calls.get(), 2);
        assert_eq!(packets.len(), 101);
        assert_eq!(packets.last().unwrap().sequence, 101);
        assert_eq!(height.revision_height, 42);
    }

    #[tokio::test]
    async fn packet_pages_reject_repeated_keys_empty_pages_and_changed_heights() {
        for mode in 0..3 {
            let calls = std::cell::Cell::new(0);
            let result = collect_packet_pages(Paginate::All, None, |_, _| {
                let call = calls.get();
                calls.set(call + 1);
                std::future::ready(Ok(if call == 0 {
                    packet_page(&[1], b"next", 42)
                } else {
                    match mode {
                        0 => packet_page(&[2], b"next", 42),
                        1 => packet_page(&[], b"other", 42),
                        _ => packet_page(&[2], b"", 43),
                    }
                }))
            })
            .await;
            assert!(result.is_err());
            assert_eq!(calls.get(), 2);
        }
    }

    #[tokio::test]
    async fn packet_pages_respect_page_size_total_and_requested_height() {
        let (packets, _) = collect_packet_pages(
            Paginate::PerPage {
                per_page: 2,
                total: 3,
            },
            Some(Height::new(0, 42).unwrap()),
            |page, height| {
                assert_eq!(height, Some(Height::new(0, 42).unwrap()));
                std::future::ready(Ok(if page.key.is_empty() {
                    assert_eq!(page.limit, 2);
                    packet_page(&[1, 2], b"next", 42)
                } else {
                    assert_eq!(page.limit, 1);
                    packet_page(&[3], b"more", 42)
                }))
            },
        )
        .await
        .unwrap();
        assert_eq!(packets.len(), 3);
    }

    fn gateway_uri(value: &str) -> Uri {
        value.parse().expect("valid test URI")
    }

    fn channel_page(height: u64, next_key: &[u8]) -> QueryChannelsResponse {
        QueryChannelsResponse {
            height: Some(ibc_proto::ibc::core::client::v1::Height {
                revision_number: 0,
                revision_height: height,
            }),
            pagination: Some(ibc_proto::cosmos::base::query::v1beta1::PageResponse {
                next_key: next_key.to_vec(),
                total: 0,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn channel_pages_preserve_empty_listing_snapshot_on_the_wire() {
        let mut combined = QueryChannelsResponse::default();
        assert!(
            GatewayClient::append_channel_page(&mut combined, channel_page(2614, &[]))
                .unwrap()
                .is_empty()
        );
        let decoded = QueryChannelsResponse::decode(combined.encode_to_vec().as_slice()).unwrap();
        assert!(decoded.channels.is_empty());
        assert_eq!(
            Height::try_from(decoded.height.unwrap()).unwrap(),
            Height::new(0, 2614).unwrap()
        );
    }

    #[test]
    fn channel_pages_keep_channels_and_reject_a_changed_snapshot() {
        use ibc_proto::ibc::core::channel::v1::IdentifiedChannel;
        let mut combined = QueryChannelsResponse::default();
        let mut first = channel_page(2614, b"next");
        first.channels.push(IdentifiedChannel {
            channel_id: "channel-0".into(),
            ..Default::default()
        });
        assert_eq!(
            GatewayClient::append_channel_page(&mut combined, first).unwrap(),
            b"next"
        );
        let before = combined.clone();
        assert!(
            GatewayClient::append_channel_page(&mut combined, channel_page(2615, &[])).is_err()
        );
        assert_eq!(combined, before);
        let mut second = channel_page(2614, &[]);
        second.channels.push(IdentifiedChannel {
            channel_id: "channel-1".into(),
            ..Default::default()
        });
        assert!(GatewayClient::append_channel_page(&mut combined, second)
            .unwrap()
            .is_empty());
        assert_eq!(
            combined
                .channels
                .iter()
                .map(|c| c.channel_id.as_str())
                .collect::<Vec<_>>(),
            ["channel-0", "channel-1"]
        );
        assert_eq!(combined.height, before.height);
    }

    #[test]
    fn channel_pages_reject_missing_and_zero_snapshot_heights() {
        for page in [QueryChannelsResponse::default(), channel_page(0, &[])] {
            let mut combined = QueryChannelsResponse::default();
            assert!(GatewayClient::append_channel_page(&mut combined, page).is_err());
            assert_eq!(combined, QueryChannelsResponse::default());
        }
    }

    #[test]
    fn gateway_packet_batch_preserves_transaction_bytes_and_body_hash() {
        use blake2::{digest::consts::U32, Blake2b};
        use pallas_codec::minicbor;
        use pallas_primitives::conway::MintedTx;

        // Captured from PacketLaneService.batch and the real runChain/Lucid
        // completion path, then encoded with Gateway's protobuf encoder.
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/gateway-packet-batch.json")).unwrap();
        let wire = hex::decode(fixture["response_hex"].as_str().unwrap()).unwrap();
        let batch = super::super::generated::ibc::cardano::v1::BuildPacketBatchResponse::decode(
            wire.as_slice(),
        )
        .unwrap();
        assert_eq!(batch.stage, "send");
        assert!(!batch.intent_tx_hashes.is_empty());
        let unsigned = UnsignedTx::from_packet_batch(&batch).unwrap();
        assert_eq!(unsigned.description, batch.stage);
        assert_eq!(
            unsigned.cbor_hex,
            fixture["transaction_hex"].as_str().unwrap()
        );
        // This is the single hex decode performed before resolving/signing.
        let bytes = hex::decode(&unsigned.cbor_hex).unwrap();
        assert_eq!(
            bytes,
            hex::decode(fixture["transaction_hex"].as_str().unwrap()).unwrap()
        );
        let mut decoder = minicbor::Decoder::new(&bytes);
        let tx: MintedTx<'_> = decoder.decode().unwrap();
        assert_eq!(decoder.position(), bytes.len());
        let hash = Blake2b::<U32>::digest(tx.transaction_body.raw_cbor());
        assert_eq!(hex::encode(hash), fixture["body_hash"].as_str().unwrap());
    }

    #[test]
    fn gateway_packet_batch_rejects_invalid_transaction_encoding() {
        use super::super::generated::ibc::cardano::v1::BuildPacketBatchResponse;

        for stage in ["initialize", "send"] {
            for value in [vec![0xff], vec![], b"abc".to_vec(), b"84xz".to_vec()] {
                let batch = BuildPacketBatchResponse {
                    stage: stage.to_string(),
                    unsigned_tx: Some(prost_types::Any {
                        type_url: String::new(),
                        value,
                    }),
                    ..Default::default()
                };
                let error = UnsignedTx::from_packet_batch(&batch).unwrap_err();
                assert!(matches!(error, Error::Transaction(_)));
                assert!(error.to_string().contains("Gateway"));
            }
            let missing = BuildPacketBatchResponse {
                stage: stage.to_string(),
                ..Default::default()
            };
            assert!(UnsignedTx::from_packet_batch(&missing).is_err());
        }
    }

    fn denom_hash(full_denom: &str) -> [u8; 32] {
        Sha256::digest(full_denom.as_bytes()).into()
    }

    #[test]
    fn gateway_recover_client_request_matches_canonical_wire_format() {
        let canonical = CanonicalMsgRecoverClient {
            subject_client_id: "07-tendermint-0".to_string(),
            substitute_client_id: "07-tendermint-1".to_string(),
            signer: "addr_test1_recovery_authority".to_string(),
        };

        let decoded = super::super::generated::ibc::core::client::v1::MsgRecoverClient::decode(
            canonical.encode_to_vec().as_slice(),
        )
        .unwrap();

        assert_eq!(decoded.subject_client_id, canonical.subject_client_id);
        assert_eq!(decoded.substitute_client_id, canonical.substitute_client_id);
        assert_eq!(decoded.signer, canonical.signer);
    }

    #[test]
    fn closing_messages_keep_the_counterparty_upgrade_sequence() {
        use super::super::generated::ibc::core::channel::v1::{
            MsgChannelCloseConfirm, MsgTimeoutOnClose,
        };
        use ibc_proto::ibc::core::channel::v1::{
            MsgChannelCloseConfirm as CanonicalCloseConfirm,
            MsgTimeoutOnClose as CanonicalTimeoutOnClose,
        };

        let close_confirm = CanonicalCloseConfirm {
            port_id: "transfer".to_string(),
            channel_id: "channel-0".to_string(),
            counterparty_upgrade_sequence: 3,
            ..Default::default()
        };
        let decoded =
            MsgChannelCloseConfirm::decode(close_confirm.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.counterparty_upgrade_sequence, 3);

        let timeout_on_close = CanonicalTimeoutOnClose {
            counterparty_upgrade_sequence: 4,
            ..Default::default()
        };
        let decoded =
            MsgTimeoutOnClose::decode(timeout_on_close.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.counterparty_upgrade_sequence, 4);
    }

    #[test]
    fn gateway_upgrade_client_request_and_response_match_wire_format() {
        let any = |type_url: &str, value: &[u8]| ibc_proto::google::protobuf::Any {
            type_url: type_url.to_string(),
            value: value.to_vec(),
        };
        let canonical = CanonicalMsgUpgradeClient {
            client_id: "07-tendermint-3".to_string(),
            client_state: Some(any(
                "/ibc.lightclients.tendermint.v1.ClientState",
                b"client",
            )),
            consensus_state: Some(any(
                "/ibc.lightclients.tendermint.v1.ConsensusState",
                b"consensus",
            )),
            proof_upgrade_client: b"client-proof".to_vec(),
            proof_upgrade_consensus_state: b"consensus-proof".to_vec(),
            signer: "addr_test1_relayer".to_string(),
        };

        let decoded = super::super::generated::ibc::core::client::v1::MsgUpgradeClient::decode(
            canonical.encode_to_vec().as_slice(),
        )
        .unwrap();
        assert_eq!(decoded.client_id, canonical.client_id);
        assert_eq!(
            decoded.client_state.unwrap().value,
            canonical.client_state.unwrap().value
        );
        assert_eq!(
            decoded.consensus_state.unwrap().type_url,
            canonical.consensus_state.unwrap().type_url
        );
        assert_eq!(decoded.proof_upgrade_client, canonical.proof_upgrade_client);
        assert_eq!(
            decoded.proof_upgrade_consensus_state,
            canonical.proof_upgrade_consensus_state
        );
        assert_eq!(decoded.signer, canonical.signer);

        // The Gateway extends the upstream empty response with its unsigned transaction.
        let response = super::super::generated::ibc::core::client::v1::MsgUpgradeClientResponse {
            unsigned_tx: Some(prost_types::Any {
                type_url: String::new(),
                value: b"84a4".to_vec(),
            }),
        };
        let wire = response.encode_to_vec();
        assert_eq!(&wire[..2], &[0x0a, 0x06]);
        assert_eq!(
            super::super::generated::ibc::core::client::v1::MsgUpgradeClientResponse::decode(
                wire.as_slice()
            )
            .unwrap(),
            response
        );
    }

    #[test]
    fn gateway_denom_is_bound_to_requested_sha256_hash() {
        let full_denom = "transfer/channel-7/uatom";
        let resolved = resolve_gateway_denom(
            GatewayDenom {
                base: "uatom".to_string(),
                trace: vec![GatewayDenomHop {
                    port_id: "transfer".to_string(),
                    channel_id: "channel-7".to_string(),
                }],
            },
            denom_hash(full_denom),
        )
        .unwrap();

        assert_eq!(resolved.path, "transfer/channel-7");
        assert_eq!(resolved.base_denom, "uatom");
        assert_eq!(resolved.full_denom(), full_denom);
    }

    #[test]
    fn gateway_denom_rejects_a_response_for_another_hash() {
        let error = resolve_gateway_denom(
            GatewayDenom {
                base: "uosmo".to_string(),
                trace: vec![GatewayDenomHop {
                    port_id: "transfer".to_string(),
                    channel_id: "channel-7".to_string(),
                }],
            },
            denom_hash("transfer/channel-7/uatom"),
        )
        .unwrap_err();

        assert!(error
            .to_string()
            .contains("does not match requested ICS-20 hash"));
    }

    #[test]
    fn gateway_denom_hash_accepts_raw_and_prefixed_hex_only() {
        let hash = "AB".repeat(32);
        assert_eq!(
            parse_ibc_denom_hash(&hash).unwrap(),
            parse_ibc_denom_hash(&format!("ibc/{hash}")).unwrap()
        );

        let non_hex = "gg".repeat(32);
        for malformed in ["ibc/1234", "xyz", non_hex.as_str()] {
            assert!(parse_ibc_denom_hash(malformed).is_err());
        }
    }

    #[test]
    fn plaintext_gateway_is_limited_to_loopback_hosts() {
        for endpoint in [
            "http://localhost:5001",
            "http://LOCALHOST.:5001",
            "http://127.0.0.1:5001",
            "http://127.42.0.9:5001",
            "http://[::1]:5001",
        ] {
            assert!(
                !validate_gateway_endpoint(&gateway_uri(endpoint)).unwrap(),
                "{endpoint} should be accepted as loopback plaintext"
            );
        }
    }

    #[test]
    fn plaintext_gateway_rejects_non_loopback_hosts() {
        for endpoint in [
            "http://gateway:5001",
            "http://0.0.0.0:5001",
            "http://192.168.1.2:5001",
            "http://10.0.0.2:5001",
            "http://localhost.example:5001",
        ] {
            let error = validate_gateway_endpoint(&gateway_uri(endpoint)).unwrap_err();
            assert!(
                error.to_string().contains("refusing plaintext"),
                "unexpected error for {endpoint}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn gateway_client_rejects_remote_plaintext_before_connecting() {
        let error = GatewayClient::new("http://gateway.example:5001".to_string())
            .await
            .err()
            .expect("remote plaintext must fail");

        assert!(error.to_string().contains("refusing plaintext"));
    }

    #[tokio::test]
    async fn gateway_client_rejects_tls_ca_for_plaintext() {
        let error = GatewayClient::new_with_security(
            "http://localhost:5001".to_string(),
            Some(PathBuf::from("/does/not/need/to/exist.pem")),
            None,
        )
        .await
        .err()
        .expect("TLS CA with plaintext must fail");

        assert!(error
            .to_string()
            .contains("gateway_tls_ca_file requires an https://"));
    }

    #[test]
    fn secure_gateway_requires_https_scheme() {
        assert!(validate_gateway_endpoint(&gateway_uri("https://gateway.example:5001")).unwrap());

        for endpoint in ["ftp://gateway.example:5001", "gateway.example:5001"] {
            let error = validate_gateway_endpoint(&gateway_uri(endpoint)).unwrap_err();
            assert!(
                error.to_string().contains("Gateway endpoint"),
                "unexpected error for {endpoint}: {error}"
            );
        }
    }

    #[test]
    fn gateway_auth_interceptor_adds_sensitive_bearer_metadata() {
        let authorization = authorization_metadata("  test-secret\n").unwrap();
        assert_eq!(authorization, "Bearer test-secret");
        assert!(authorization.is_sensitive());

        let mut interceptor = GatewayAuthInterceptor {
            authorization: Some(authorization),
        };
        let request = interceptor.call(Request::new(())).unwrap();
        let actual = request
            .metadata()
            .get("authorization")
            .expect("authorization metadata");
        assert_eq!(actual, "Bearer test-secret");
        assert!(actual.is_sensitive());
    }

    #[test]
    fn gateway_auth_interceptor_is_optional_and_rejects_invalid_tokens() {
        let mut interceptor = GatewayAuthInterceptor {
            authorization: None,
        };
        let request = interceptor.call(Request::new(())).unwrap();
        assert!(request.metadata().get("authorization").is_none());

        assert!(authorization_metadata(" \n\t").is_err());
        let error = authorization_metadata("token\nwith-newline").unwrap_err();
        assert!(error.to_string().contains("invalid in gRPC metadata"));
        assert!(!error.to_string().contains("token\nwith-newline"));
    }

    fn transfer_coin(amount: &str) -> ProtoCoin {
        ProtoCoin {
            denom: "lovelace".to_string(),
            amount: amount.to_string(),
        }
    }

    #[test]
    fn transfer_request_changes_only_packet_sender_not_wallet_or_other_fields() {
        let canonical = ibc_proto::ibc::applications::transfer::v1::MsgTransfer {
            source_port: "transfer".to_string(),
            source_channel: "channel-7".to_string(),
            token: Some(transfer_coin("1000")),
            sender: format!("60{}", "ab".repeat(28)),
            receiver: "cosmos1receiver".to_string(),
            timeout_height: Some(ibc_proto::ibc::core::client::v1::Height {
                revision_number: 1,
                revision_height: 42,
            }),
            timeout_timestamp: 123_456_789,
            memo: "keep this memo".to_string(),
        };
        let request = cardano_transfer_request(&canonical).unwrap();
        let wire = super::super::generated::ibc::core::channel::v1::MsgTransfer::decode(
            request.encode_to_vec().as_slice(),
        )
        .unwrap();
        assert_eq!(wire.sender, "ab".repeat(28));
        assert_eq!(wire.signer, canonical.sender);
        assert_eq!(wire.source_port, canonical.source_port);
        assert_eq!(wire.source_channel, canonical.source_channel);
        assert_eq!(
            wire.token.as_ref().unwrap().denom,
            canonical.token.as_ref().unwrap().denom
        );
        assert_eq!(
            wire.token.as_ref().unwrap().amount.to_string(),
            canonical.token.as_ref().unwrap().amount
        );
        assert_eq!(wire.receiver, canonical.receiver);
        assert_eq!(wire.timeout_height.as_ref().unwrap().revision_number, 1);
        assert_eq!(wire.timeout_height.as_ref().unwrap().revision_height, 42);
        assert_eq!(wire.timeout_timestamp, canonical.timeout_timestamp);
        assert_eq!(wire.memo, canonical.memo);
    }

    #[test]
    fn cardano_transfer_amount_accepts_u64_max() {
        let coin = transfer_coin(&u64::MAX.to_string());

        let gateway_coin = cardano_transfer_token_from_canonical(&coin).unwrap();

        assert_eq!(gateway_coin.denom, "lovelace");
        assert_eq!(gateway_coin.amount, u64::MAX);
    }

    #[test]
    fn cardano_transfer_amount_rejects_u64_overflow() {
        let coin = transfer_coin("18446744073709551616");

        let err = cardano_transfer_token_from_canonical(&coin).unwrap_err();

        match err {
            Error::Transaction(msg) => {
                assert!(msg.contains("exceeds the Cardano native asset quantity range"));
                assert!(msg.contains("u64"));
                assert!(msg.contains("18446744073709551616"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn consensus_fallback_keeps_the_block_client_and_page_only_for_unsupported_rpcs() {
        let at = super::Height::new(0, 6357).unwrap();
        let query = super::QueryConsensusStateHeightsRequest {
            client_id: "07-tendermint-3".into(),
            pagination: Some(super::PageRequest {
                key: vec![7],
                ..Default::default()
            }),
        };
        let fallback = super::GatewayClient::consensus_states_fallback;
        let request = fallback(query.clone(), at, tonic::Status::unimplemented("heights")).unwrap();
        assert_eq!(
            request.metadata().get("x-cosmos-block-height").unwrap(),
            "6357"
        );
        assert_eq!(request.get_ref().client_id, query.client_id);
        assert_eq!(request.get_ref().pagination, query.pagination);
        for code in [
            tonic::Code::DeadlineExceeded,
            tonic::Code::Unavailable,
            tonic::Code::NotFound,
        ] {
            let result = fallback(query.clone(), at, tonic::Status::new(code, "query failed"));
            assert!(
                matches!(result, Err(super::Error::GatewayStatus {code: actual, ..}) if code == actual)
            );
        }
    }

    #[test]
    fn request_with_query_height_sets_cosmos_block_height_metadata() {
        // Gateway query methods route requested heights through Cosmos-compatible
        // metadata; packet proof tests rely on this height being sent unchanged.
        let request = GatewayClient::request_with_query_height(
            (),
            Some(Height::new(0, 42).expect("valid height")),
        )
        .expect("request with query height");

        assert_eq!(
            request
                .metadata()
                .get("x-cosmos-block-height")
                .expect("height metadata"),
            "42"
        );
    }

    #[test]
    fn cardano_transfer_amount_rejects_non_integer_string() {
        let coin = transfer_coin("1.5");

        let err = cardano_transfer_token_from_canonical(&coin).unwrap_err();

        match err {
            Error::Transaction(msg) => {
                assert!(msg.contains("expected an unsigned base-10 integer string"));
                assert!(msg.contains("1.5"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    fn update_client_any(type_url: &str, value: Vec<u8>) -> prost_types::Any {
        prost_types::Any {
            type_url: type_url.to_string(),
            value,
        }
    }

    fn chain_any(
        version: u32,
        transactions: Vec<String>,
        rebuild_after_submission: bool,
    ) -> prost_types::Any {
        update_client_any(
            TENDERMINT_UPDATE_TX_CHAIN_TYPE_URL,
            TendermintUpdateTxChain {
                version,
                unsigned_tx_cbor: transactions,
                rebuild_after_submission,
            }
            .encode_to_vec(),
        )
    }

    #[test]
    fn tendermint_header_chain_decodes_in_dependency_order() {
        let built = decode_update_client_transactions(
            Some(TENDERMINT_HEADER_TYPE_URL),
            chain_any(1, vec!["a100".to_string(), "b200".to_string()], false),
            "update",
        )
        .unwrap();

        assert_eq!(built.kind, BuiltIbcTxKind::TendermintUpdateChain);
        assert_eq!(built.transactions.len(), 2);
        assert_eq!(built.transactions[0].cbor_hex, "a100");
        assert_eq!(built.transactions[1].cbor_hex, "b200");
        assert!(built.transactions[1].description.contains("2/2"));
        assert!(!built.rebuild_after_submission);
    }

    #[test]
    fn phase_boundary_chain_requests_rebuild_after_confirmed_submission() {
        let built = decode_update_client_transactions(
            Some(TENDERMINT_HEADER_TYPE_URL),
            chain_any(1, vec!["a100".to_string()], true),
            "phase boundary",
        )
        .unwrap();

        assert_eq!(built.kind, BuiltIbcTxKind::TendermintUpdateChain);
        assert!(built.rebuild_after_submission);
    }

    #[test]
    fn tendermint_header_chain_accepts_exactly_one_hundred_transactions() {
        let built = decode_update_client_transactions(
            Some(TENDERMINT_HEADER_TYPE_URL),
            chain_any(
                1,
                vec!["a100".to_string(); MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH],
                false,
            ),
            "update",
        )
        .unwrap();

        assert_eq!(built.transactions.len(), 100);
    }

    #[test]
    fn tendermint_header_chain_rejects_bad_version_or_length() {
        for any in [
            chain_any(2, vec!["a100".to_string()], false),
            chain_any(1, vec![], false),
            chain_any(
                1,
                vec!["a100".to_string(); MAX_TENDERMINT_UPDATE_TX_CHAIN_LENGTH + 1],
                false,
            ),
        ] {
            assert!(decode_update_client_transactions(
                Some(TENDERMINT_HEADER_TYPE_URL),
                any,
                "update"
            )
            .is_err());
        }
    }

    #[test]
    fn chain_is_accepted_for_tendermint_misbehaviour_only() {
        let built = decode_update_client_transactions(
            Some(TENDERMINT_MISBEHAVIOR_TYPE_URL),
            chain_any(1, vec!["a100".to_string()], false),
            "misbehaviour",
        )
        .unwrap();
        assert_eq!(built.kind, BuiltIbcTxKind::TendermintUpdateChain);
        for other_type in [PROBABILISTIC_MISBEHAVIOUR_TYPE_URL, "/unknown.Misbehaviour"] {
            assert!(decode_update_client_transactions(
                Some(other_type),
                chain_any(1, vec!["a100".to_string()], false),
                "misbehaviour"
            )
            .is_err());
        }
    }

    #[test]
    fn ordinary_update_client_response_remains_a_singleton() {
        let built = decode_update_client_transactions(
            Some(TENDERMINT_MISBEHAVIOR_TYPE_URL),
            update_client_any("", b"a100".to_vec()),
            "misbehaviour",
        )
        .unwrap();

        assert_eq!(built.kind, BuiltIbcTxKind::Singleton);
        assert_eq!(built.transactions.len(), 1);
    }

    #[test]
    fn legacy_tendermint_step_remains_supported() {
        let built = decode_update_client_transactions(
            Some(TENDERMINT_HEADER_TYPE_URL),
            update_client_any(LEGACY_TENDERMINT_UPDATE_STEP_TYPE_URL, b"a100".to_vec()),
            "update",
        )
        .unwrap();

        assert_eq!(built.kind, BuiltIbcTxKind::LegacyTendermintUpdateStep);
    }

    #[test]
    fn submit_signed_tx_height_accepts_empty_height() {
        assert_eq!(parse_submit_signed_tx_height("").unwrap(), None);
    }

    #[test]
    fn submit_signed_tx_height_accepts_valid_revision_height() {
        assert_eq!(
            parse_submit_signed_tx_height("0-123").unwrap(),
            Some(Height::new(0, 123).unwrap())
        );
    }

    #[test]
    fn submit_signed_tx_height_rejects_malformed_height() {
        for raw_height in ["123", "0-not-a-height", "0-0", "0-1-2"] {
            let err = parse_submit_signed_tx_height(raw_height).unwrap_err();

            match err {
                Error::GatewayClient(msg) => {
                    assert!(msg.contains("Gateway returned invalid height string"));
                    assert!(msg.contains(raw_height));
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod packet_profile_tests {
    use super::*;

    #[test]
    fn settlement_profiles_preserve_maintenance_and_reject_unknown_work() {
        for operation in [
            "MsgRecvPacket",
            "MsgTimeout",
            "MsgTimeoutOnClose",
            "MsgAcknowledgement",
        ] {
            assert_eq!(
                packet_transaction_description(
                    "/ibc.cardano.v1.ConsolidatePacketLiquidity",
                    operation,
                    1
                )
                .unwrap(),
                "ConsolidatePacketLiquidity"
            );
            assert!(packet_transaction_description("/unknown", operation, 1).is_err());
            assert!(packet_transaction_description("", operation, 1)
                .unwrap()
                .starts_with(operation));
        }
    }
}
