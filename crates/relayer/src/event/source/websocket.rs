pub mod extract;

use alloc::sync::Arc;
use core::cmp::Ordering;
use std::time::Duration;

use crossbeam_channel as channel;
use futures::{
    pin_mut,
    stream::{self, select_all, StreamExt},
    Stream, TryStreamExt,
};
use tokio::task::JoinHandle;
use tokio::{runtime::Runtime as TokioRuntime, sync::mpsc};
use tracing::{debug, error, info, instrument, trace};

use tendermint_rpc::{
    client::CompatMode, query::Query, Client, SubscriptionClient, WebSocketClient,
    WebSocketClientDriver, WebSocketClientUrl,
};

use ibc_relayer_types::{core::ics24_host::identifier::ChainId, events::IbcEvent};

use crate::{
    chain::tracking::TrackingId,
    event::{bus::EventBus, error::*, IbcEventWithHeight},
    telemetry,
    util::{
        retry::{retry_with_index, RetryResult},
        stream::try_group_while_timeout,
    },
};

use super::{EventBatch, EventSourceCmd, Result, SubscriptionStream, TxEventSourceCmd};

use self::extract::extract_events;

mod retry_strategy {
    use crate::util::retry::clamp_total;
    use core::time::Duration;
    use retry::delay::Fibonacci;

    // Default parameters for the retrying mechanism
    const MAX_DELAY: Duration = Duration::from_secs(60); // 1 minute
    const MAX_TOTAL_DELAY: Duration = Duration::from_secs(10 * 60); // 10 minutes
    const INITIAL_DELAY: Duration = Duration::from_secs(1); // 1 second

    pub fn default() -> impl Iterator<Item = Duration> {
        clamp_total(Fibonacci::from(INITIAL_DELAY), MAX_DELAY, MAX_TOTAL_DELAY)
    }
}

/// A batch of events received from a WebSocket endpoint from a
/// chain at a specific height.
///
/// Connect to a Tendermint node, subscribe to a set of queries,
/// receive push events over a websocket, and filter them for the
/// event handler.
///
/// The default events that are queried are:
/// - [`EventType::NewBlock`](tendermint_rpc::query::EventType::NewBlock)
/// - [`EventType::Tx`](tendermint_rpc::query::EventType::Tx)
pub struct EventSource {
    chain_id: ChainId,
    /// Delay until batch is emitted
    batch_delay: Duration,
    /// WebSocket to collect events from
    client: WebSocketClient,
    /// Async task handle for the WebSocket client's driver
    driver_handle: JoinHandle<()>,
    /// Event bus for broadcasting events
    event_bus: EventBus<Arc<Result<EventBatch>>>,
    /// Channel where to receive client driver errors
    rx_err: mpsc::UnboundedReceiver<tendermint_rpc::Error>,
    /// Channel where to send client driver errors
    tx_err: mpsc::UnboundedSender<tendermint_rpc::Error>,
    /// Channel where to receive commands
    rx_cmd: channel::Receiver<EventSourceCmd>,
    /// Node Address
    ws_url: WebSocketClientUrl,
    /// RPC compatibility mode
    rpc_compat: CompatMode,
    /// Queries
    event_queries: Vec<Query>,
    /// All subscriptions combined in a single stream
    subscriptions: Box<SubscriptionStream>,
    /// Tokio runtime
    rt: Arc<TokioRuntime>,
}

impl EventSource {
    /// Create an event source, and connect to a node
    #[instrument(
        name = "event_source.create",
        level = "error",
        skip_all,
        fields(chain = %chain_id, url = %ws_url)
    )]
    pub fn new(
        chain_id: ChainId,
        ws_url: WebSocketClientUrl,
        rpc_compat: CompatMode,
        batch_delay: Duration,
        rt: Arc<TokioRuntime>,
    ) -> Result<(Self, TxEventSourceCmd)> {
        let event_bus = EventBus::new();
        let (tx_cmd, rx_cmd) = channel::unbounded();

        let builder = WebSocketClient::builder(ws_url.clone()).compat_mode(rpc_compat);

        let (client, driver) = rt
            .block_on(builder.build())
            .map_err(|_| Error::client_creation_failed(chain_id.clone(), ws_url.clone()))?;

        let (tx_err, rx_err) = mpsc::unbounded_channel();
        let driver_handle = rt.spawn(run_driver(driver, tx_err.clone()));

        // TODO: move them to config file(?)
        let event_queries = super::queries::all();

        let source = Self {
            rt,
            chain_id,
            batch_delay,
            client,
            driver_handle,
            event_queries,
            event_bus,
            rx_err,
            tx_err,
            rx_cmd,
            ws_url,
            rpc_compat,
            subscriptions: Box::new(stream::empty()),
        };

        Ok((source, TxEventSourceCmd(tx_cmd)))
    }

    /// The list of [`Query`] that this event source is subscribing for.
    pub fn queries(&self) -> &[Query] {
        &self.event_queries
    }

    /// Clear the current subscriptions, and subscribe again to all queries.
    #[instrument(name = "event_source.init_subscriptions", skip_all, fields(chain = %self.chain_id))]
    pub fn init_subscriptions(&mut self) -> Result<()> {
        let mut subscriptions = vec![];

        for query in &self.event_queries {
            trace!("subscribing to query: {}", query);

            let subscription = self
                .rt
                .block_on(self.client.subscribe(query.clone()))
                .map_err(Error::client_subscription_failed)?;

            subscriptions.push(subscription);
        }

        self.subscriptions = Box::new(select_all(subscriptions));

        trace!("subscribed to all queries");

        Ok(())
    }

    #[instrument(
        name = "event_source.try_reconnect",
        level = "error",
        skip_all,
        fields(chain = %self.chain_id)
    )]
    fn try_reconnect(&mut self) -> Result<()> {
        trace!("trying to reconnect to WebSocket endpoint {}", self.ws_url);

        // Try to reconnect
        let builder = WebSocketClient::builder(self.ws_url.clone()).compat_mode(self.rpc_compat);

        let (mut client, driver) = self.rt.block_on(builder.build()).map_err(|_| {
            Error::client_creation_failed(self.chain_id.clone(), self.ws_url.clone())
        })?;

        let mut driver_handle = self.rt.spawn(run_driver(driver, self.tx_err.clone()));

        // Swap the new client with the previous one which failed,
        // so that we can shut the latter down gracefully.
        core::mem::swap(&mut self.client, &mut client);
        core::mem::swap(&mut self.driver_handle, &mut driver_handle);

        trace!("reconnected to WebSocket endpoint {}", self.ws_url);

        // Shut down previous client
        trace!("gracefully shutting down previous client",);

        let _ = client.close();

        self.rt
            .block_on(driver_handle)
            .map_err(Error::client_termination_failed)?;

        trace!("previous client successfully shutdown");

        Ok(())
    }

    /// Try to resubscribe to events
    #[instrument(
        name = "event_source.try_resubscribe",
        level = "error",
        skip_all,
        fields(chain = %self.chain_id)
    )]
    fn try_resubscribe(&mut self) -> Result<()> {
        trace!("trying to resubscribe to events");
        self.init_subscriptions()
    }

    /// Attempt to reconnect the WebSocket client using the given retry strategy.
    ///
    /// See the [`retry`](https://docs.rs/retry) crate and the
    /// [`crate::util::retry`] module for more information.
    #[instrument(
        name = "event_source.reconnect",
        level = "error",
        skip_all,
        fields(chain = %self.chain_id)
    )]
    fn reconnect(&mut self) {
        let result = retry_with_index(retry_strategy::default(), |_| {
            // Try to reconnect
            if let Err(e) = self.try_reconnect() {
                trace!("error when reconnecting: {}", e);
                return RetryResult::Retry(());
            }

            // Try to resubscribe
            if let Err(e) = self.try_resubscribe() {
                trace!("error when resubscribing: {}", e);
                return RetryResult::Retry(());
            }

            RetryResult::Ok(())
        });

        match result {
            Ok(()) => info!(
                "successfully reconnected to WebSocket endpoint {}",
                self.ws_url
            ),
            Err(e) => error!(
                "failed to reconnect to {} after {} retries",
                self.ws_url, e.tries
            ),
        }
    }

    /// Event source loop
    #[allow(clippy::while_let_loop)]
    #[instrument(
        name = "event_source.websocket",
        level = "error",
        skip_all,
        fields(chain = %self.chain_id)
    )]
    pub fn run(mut self) {
        debug!("collecting events");

        // work around double borrow
        let rt = self.rt.clone();

        // Continuously run the event loop, so that when it aborts
        // because of WebSocket client restart, we pick up the work again.
        loop {
            match rt.block_on(self.run_loop()) {
                Next::Continue => continue,
                Next::Abort => break,
                Next::Reconnect => {
                    telemetry!(ws_reconnect, &self.chain_id);
                    self.reconnect();

                    continue;
                }
            }
        }

        debug!("event source is shutting down");

        // Close the WebSocket connection
        let _ = self.client.close();

        // Wait for the WebSocket driver to finish
        let _ = self.rt.block_on(self.driver_handle);

        trace!("event source has successfully shut down");
    }

    async fn run_loop(&mut self) -> Next {
        // Take ownership of the subscriptions
        let subscriptions = core::mem::replace(&mut self.subscriptions, Box::new(stream::empty()));

        // Convert the stream of RPC events into a stream of event batches.
        let batches = stream_batches(
            subscriptions,
            self.chain_id.clone(),
            self.batch_delay,
            self.client.clone(),
        );

        // Needed to be able to poll the stream
        pin_mut!(batches);

        loop {
            // Process any shutdown or subscription commands before we start doing any work.
            if let Next::Abort = self.try_process_cmd() {
                return Next::Abort;
            }

            let result = tokio::select! {
                Some(batch) = batches.next() => batch,
                Some(e) = self.rx_err.recv() => Err(Error::web_socket_driver(e)),
            };

            // Before handling the batch, check if there are any pending shutdown or subscribe commands.
            //
            // This avoids having the supervisor process an event batch after the event source has been shutdown,
            // and issues during testing where the WebSocket connection might get closed before the event
            // source has been shutdown.
            //
            // It also allows subscribers to receive the latest event batch even if they
            // subscribe while the batch being fetched.
            if let Next::Abort = self.try_process_cmd() {
                return Next::Abort;
            }

            match result {
                Ok(batch) => self.broadcast_batch(batch),
                Err(e) if matches!(e.detail(), ErrorDetail::MissedTransaction(_)) => {
                    // A lookup failed, but the socket can still carry the rest of this block.
                    error!(%e, "requesting packet recovery");
                    self.propagate_error(e);
                }
                Err(e) => {
                    if let ErrorDetail::SubscriptionCancelled(reason) = e.detail() {
                        error!("subscription cancelled, reason: {}", reason);

                        self.propagate_error(e);

                        // Reconnect to the WebSocket endpoint, and subscribe again to the queries.
                        return Next::Reconnect;
                    } else {
                        error!("failed to collect events: {}", e);

                        // Reconnect to the WebSocket endpoint, and subscribe again to the queries.
                        return Next::Reconnect;
                    };
                }
            }
        }
    }

    /// Propagate error to subscribers.
    ///
    /// The main use case for propagating RPC errors is for the [`Supervisor`]
    /// to notice that the WebSocket connection or subscription has been closed,
    /// and to trigger a clearing of packets, as this typically means that we have
    /// missed a bunch of events which were emitted after the subscription was closed.
    /// In that case, this error will be handled in [`Supervisor::handle_batch`].
    fn propagate_error(&mut self, error: Error) {
        self.event_bus.broadcast(Arc::new(Err(error)));
    }

    /// Broadcast a batch of events to all subscribers.
    fn broadcast_batch(&mut self, batch: EventBatch) {
        telemetry!(ws_events, &batch.chain_id, batch.events.len() as u64);

        trace!(
            chain = %batch.chain_id,
            count = %batch.events.len(),
            height = %batch.height,
            "broadcasting batch of {} events",
            batch.events.len()
        );

        self.event_bus.broadcast(Arc::new(Ok(batch)));
    }

    /// Process a pending command, if any.
    fn try_process_cmd(&mut self) -> Next {
        if let Ok(cmd) = self.rx_cmd.try_recv() {
            match cmd {
                EventSourceCmd::Shutdown => return Next::Abort,

                EventSourceCmd::Subscribe(tx) => {
                    if let Err(e) = tx.send(self.event_bus.subscribe()) {
                        error!("failed to send back subscription: {e}");
                    }
                }
            }
        }

        Next::Continue
    }
}

fn index_pending(error: &tendermint_rpc::Error) -> bool {
    matches!(error.detail(), tendermint_rpc::error::ErrorDetail::Response(e)
        if e.source.code() == tendermint_rpc::Code::InternalError
        && e.source.data().is_some_and(|data| data.starts_with("tx (") && data.ends_with(") not found")))
}

/// CometBFT can publish the event before its hash index catches up. Keep
/// reading this subscription so later sends in the same block are preserved.
async fn committed_update(
    client: &WebSocketClient,
    tx: &tendermint_rpc::event::TxInfo,
) -> Result<tendermint::abci::types::ExecTxResult> {
    use sha2::{Digest, Sha256};
    let hash = tendermint::Hash::Sha256(Sha256::digest(&tx.tx).into());
    let missed = |reason| Error::missed_transaction(tx.height, reason);
    for delay in [0, 100, 200, 400] {
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        match client.tx(hash, false).await {
            Ok(committed) => {
                if committed.hash != hash
                    || committed.tx != tx.tx
                    || i64::from(committed.height) != tx.height
                {
                    return Err(missed("transaction does not match notification".into()));
                }
                return Ok(committed.tx_result);
            }
            Err(error) if index_pending(&error) => continue,
            Err(error) => return Err(Error::rpc(error)),
        }
    }

    // A block and its execution results do not require the transaction index.
    // Match both the height and the transaction bytes before using the result.
    let height =
        tendermint::block::Height::try_from(tx.height).map_err(|e| missed(e.to_string()))?;
    let (block, results) = tokio::try_join!(client.block(height), client.block_results(height))
        .map_err(|e| missed(e.to_string()))?;
    if block.block.header.height != height || results.height != height {
        return Err(missed("mismatched block height".into()));
    }
    let txs = &block.block.data;
    let results = results.txs_results.unwrap_or_default();
    let index = result_index(tx, txs, results.len())
        .ok_or_else(|| missed("block does not match transaction notification".into()))?;
    results
        .into_iter()
        .nth(index)
        .ok_or_else(|| missed("missing block result".into()))
}

fn result_index(
    tx: &tendermint_rpc::event::TxInfo,
    txs: &[Vec<u8>],
    results: usize,
) -> Option<usize> {
    if results != txs.len() {
        return None;
    }
    let index = match tx.index {
        Some(i) => usize::try_from(i).ok()?,
        None => {
            let mut matches = txs.iter().enumerate().filter(|(_, bytes)| **bytes == tx.tx);
            let (index, _) = matches.next()?;
            if matches.next().is_some() {
                return None;
            }
            index
        }
    };
    (txs.get(index)? == &tx.tx).then_some(index)
}

/// Collect the IBC events from an RPC event
/// Convert a stream of RPC event into a stream of event batches
fn stream_batches(
    subscriptions: Box<SubscriptionStream>,
    chain_id: ChainId,
    batch_delay: Duration,
    client: WebSocketClient,
) -> impl Stream<Item = Result<EventBatch>> {
    let id = chain_id.clone();

    // Collect IBC events from each RPC event
    let events = subscriptions
        .map_err(Error::canceled_or_generic)
        .and_then(move |mut rpc_event| {
            let id = id.clone();
            let client = client.clone();
            async move {
                trace!(chain = %id, "received an RPC event: {}", rpc_event.query);
                if let tendermint_rpc::event::EventData::Tx { tx_result } = &mut rpc_event.data {
                    let probabilistic = tx_result.result.events.iter().any(|event| {
                        event.kind == "update_client"
                            && event.attributes.iter().any(|attr| {
                                attr.key_bytes() == b"client_id"
                                    && attr
                                        .value_str()
                                        .is_ok_and(|id| id.starts_with("08-cardano-probabilistic-"))
                            })
                    });
                    if probabilistic {
                        let committed = committed_update(&client, tx_result).await?;
                        if committed.code.is_err() {
                            return Ok(stream::iter(Vec::new()));
                        }
                        tx_result.result.events = committed.events;
                        rpc_event
                            .events
                            .get_or_insert_with(Default::default)
                            .insert("tx.code".to_owned(), vec!["0".to_owned()]);
                    }
                }
                let events =
                    extract_events(&id, rpc_event).map_err(Error::collect_events_failed)?;
                Ok(stream::iter(events.into_iter().map(Ok).collect::<Vec<_>>()))
            }
        })
        .try_flatten();

    // Group events by height
    let grouped = try_group_while_timeout(events, |ev0, ev1| ev0.height == ev1.height, batch_delay);

    // Convert each group to a batch
    grouped.map_ok(move |mut events_with_heights| {
        let height = events_with_heights
            .first()
            .map(|ev_with_height| ev_with_height.height)
            .expect("internal error: found empty group"); // SAFETY: upheld by `group_while`

        sort_events(&mut events_with_heights);

        trace!(chain = %chain_id, len = %events_with_heights.len(), "assembled batch");

        EventBatch {
            height,
            events: events_with_heights,
            chain_id: chain_id.clone(),
            tracking_id: TrackingId::new_uuid(),
        }
    })
}

/// Sort the given events by putting the NewBlock event first,
/// and leaving the other events as is.
fn sort_events(events: &mut [IbcEventWithHeight]) {
    events.sort_by(|a, b| match (&a.event, &b.event) {
        (IbcEvent::NewBlock(_), _) => Ordering::Less,
        _ => Ordering::Equal,
    })
}

async fn run_driver(
    driver: WebSocketClientDriver,
    tx: mpsc::UnboundedSender<tendermint_rpc::Error>,
) {
    if let Err(e) = driver.run().await {
        if tx.send(e).is_err() {
            error!("failed to relay driver error to event source");
        }
    }
}

pub enum Next {
    Abort,
    Continue,
    Reconnect,
}

#[cfg(test)]
mod tests;
