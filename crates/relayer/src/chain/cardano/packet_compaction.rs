//! Authorize a fee for the exact lane that cannot admit the requested transfer.
//! The pinned guard also evaluates conservation of the two accounting maps.
use super::*;

const MAX_BALANCES: usize = 8;
const MAX_SEND_WINDOW_NS: u64 = 86_400 * 1_000_000_000;

fn datum(input: &ResolvedInput) -> Result<PlutusData, String> {
    minicbor::decode(
        input
            .inline_datum
            .as_deref()
            .ok_or("missing inline packet datum")?,
    )
    .map_err(|_| "invalid packet datum".into())
}

fn fields<'a>(data: &'a PlutusData, n: usize, channel: &str) -> Result<&'a [PlutusData], String> {
    constructor_fields(data, 0)
        .filter(|f| {
            f.len() == n
                && plutus_bytes(&f[0]) == Some(b"transfer")
                && plutus_bytes(&f[1]) == Some(channel.as_bytes())
        })
        .ok_or_else(|| "wrong packet channel or datum type".into())
}

fn state_token(channel: &str, lane: Option<u64>) -> Vec<u8> {
    let mut hash = Sha256::new();
    let name = if lane.is_some() {
        "packet-lane-token"
    } else {
        "send-sequencer-token"
    };
    Digest::update(&mut hash, format!("cardano-ibc/{name}/v1\0"));
    for value in ["transfer", channel] {
        Digest::update(&mut hash, (value.len() as u32).to_be_bytes());
        Digest::update(&mut hash, value.as_bytes());
    }
    if let Some(index) = lane {
        Digest::update(&mut hash, (index as u32).to_be_bytes());
    }
    hash.finalize().to_vec()
}

fn has_room(lane: &[PlutusData], key: &[u8]) -> Result<bool, String> {
    let PlutusData::Map(balances) = &lane[11] else {
        return Err("invalid lane balances".into());
    };
    Ok(balances.len() < MAX_BALANCES
        || balances
            .iter()
            .any(|(asset, _)| plutus_bytes(asset) == Some(key)))
}

impl TransactionSigningPolicy {
    fn compaction_target(
        &self,
        body: &pallas_primitives::conway::MintedTransactionBody<'_>,
        intent: &SigningIntent,
        resolved: &ResolvedTransactionInputs,
    ) -> Result<(String, u64, Vec<u8>), String> {
        let clock = resolved
            .compaction_clock
            .as_ref()
            .ok_or("missing compaction clock")?;
        let from = body
            .validity_interval_start
            .and_then(|s| clock.unix_ns(s))
            .ok_or("unknown compaction validity start")?;
        let to = body
            .ttl
            .and_then(|s| clock.unix_ns(s))
            .ok_or("unknown compaction validity end")?;
        if from >= to {
            return Err("invalid compaction validity interval".into());
        }
        if let Some(packet) = &intent.packet {
            let transfer = intent.transfer.as_ref().ok_or("missing transfer")?;
            if transfer.action != TransferAction::Receive || packet.destination_port != "transfer" {
                return Err("expected transfer receive".into());
            }
            // Compaction does not execute the receive validator. Cardano
            // requires a timestamp timeout and does not support height timeouts.
            if packet.timeout_revision_number != 0
                || packet.timeout_revision_height != 0
                || packet.timeout_timestamp <= to
            {
                return Err("receive timeout incompatible with compaction".into());
            }
            let source = format!("{}/{}/", packet.source_port, packet.source_channel);
            let denom = transfer
                .denom
                .strip_prefix(&source)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!("transfer/{}/{}", packet.destination_channel, transfer.denom)
                });
            return Ok((
                packet.destination_channel.clone(),
                packet.sequence,
                Sha256::digest(denom).to_vec(),
            ));
        }
        let channel = format!(
            "channel-{}",
            intent.state_sequence.ok_or("missing send channel")?
        );
        let hash = intent.funded_intent.ok_or("missing funded request")?;
        let references = &resolved.references;
        let sequencer_token = state_token(&channel, None);
        let sequencer = references
            .values()
            .find(|input| {
                input.address == self.packet_lanes.guard
                    && input.assets.iter().any(|a| {
                        a.policy_id.as_slice() == self.packet_lanes.state_policy
                            && a.asset_name == sequencer_token
                            && a.quantity == 1
                    })
            })
            .ok_or("missing authenticated send sequencer")?;
        let sequence = plutus_u64(&fields(&datum(sequencer)?, 4, &channel)?[3])
            .ok_or("missing send sequence")?;
        let (_, request) = references
            .iter()
            .find(|(id, input)| {
                id.transaction_id == hash && input.address == self.packet_lanes.guard
            })
            .ok_or("missing referenced funded intent")?;
        let raw = datum(request)?;
        let record = fields(&raw, 5, &channel)?;
        // The funded request is only referenced. Its spending validator
        // never runs, so independently enforce the send timeout window.
        let timeout = plutus_u64(&record[4]).ok_or("invalid funded request timeout")?;
        if timeout <= to || timeout - from > MAX_SEND_WINDOW_NS {
            return Err("funded request timeout outside the send window".into());
        }
        let payload = constructor_fields(&record[3], 0)
            .filter(|f| f.len() == 5)
            .ok_or("invalid funded payload")?;
        let text = |i: usize| {
            plutus_bytes(&payload[i])
                .and_then(|v| std::str::from_utf8(v).ok())
                .ok_or("invalid transfer field")
        };
        let denom = text(0)?;
        let amount = parse_transfer_amount(text(1)?).map_err(|e| e.to_string())?;
        let expected = if denom.starts_with(&format!("transfer/{channel}/")) {
            voucher_asset(Some(denom))
        } else {
            native_or_lovelace(denom)
        };
        let matches = |policy: &[u8], name: &[u8]| {
            matches!(request.assets.as_slice(), [a]
                if a.policy_id.as_slice() == policy && a.asset_name == name && a.quantity == amount)
        };
        let funded = match expected {
            ExpectedAsset::Lovelace => request.assets.is_empty() && request.lovelace > amount,
            ExpectedAsset::Native(policy, name) => matches(&policy, &name),
            ExpectedAsset::Voucher {
                user_name: Some(name),
                ..
            } => matches(&self.voucher_policy, &name),
            _ => false,
        };
        if !funded || amount == 0 {
            return Err("insufficiently funded compaction request".into());
        }
        Ok((channel, sequence, Sha256::digest(denom).to_vec()))
    }

    pub(super) fn validate_compaction(
        &self,
        body: &pallas_primitives::conway::MintedTransactionBody<'_>,
        redeemers: &pallas_primitives::conway::Redeemers,
        signer: &[u8],
        intent: &SigningIntent,
        resolved: &ResolvedTransactionInputs,
    ) -> Result<(), String> {
        if body.mint.is_some() {
            return Err("compaction cannot mint or burn".into());
        }
        if intent.is_funded_compaction() {
            let references = body
                .reference_inputs
                .as_ref()
                .ok_or("missing compaction references")?;
            if references.len() != 3
                || resolved.references.len() != 3
                || !references.iter().all(|r| {
                    resolved
                        .references
                        .contains_key(&TransactionOutRef::from_transaction_input(r))
                })
            {
                return Err("incomplete compaction reference resolution".into());
            }
        } else if body
            .reference_inputs
            .as_ref()
            .is_none_or(|refs| refs.len() != 1)
        {
            return Err("receive compaction requires only the guard reference".into());
        }
        let (channel, sequence, key) = self.compaction_target(body, intent, resolved)?;
        let count = self
            .packet_lanes
            .lane_count
            .ok_or("missing pinned lane count")?;
        let target = sequence % count;
        let lanes: Vec<_> = resolved
            .regular
            .iter()
            .filter(|(_, input)| input.address != signer)
            .collect();
        if lanes.len() != 2 {
            return Err("compaction requires exactly two lanes".into());
        }
        let mut outputs = BTreeMap::new();
        let mut locked = 0u64;
        for output in &body.outputs {
            let value = unpack_output(output);
            if value.has_script_ref {
                return Err("cannot install scripts".into());
            }
            if value.address == signer {
                continue;
            }
            if value.address != self.packet_lanes.guard {
                return Err("unexpected compaction payout".into());
            }
            let [(policy, token, 1)] = value.assets.as_slice() else {
                return Err("invalid lane value".into());
            };
            let data = inline_datum(output).ok_or("missing lane continuation")?;
            if *policy != self.packet_lanes.state_policy
                || outputs
                    .insert(token.clone(), (value.coin, fields(data, 12, &channel)?))
                    .is_some()
            {
                return Err("invalid lane continuation".into());
            }
            locked = locked
                .checked_add(value.coin)
                .ok_or("lane reserve overflow")?;
        }
        if locked > self.limits.max_total_protocol_output_lovelace || outputs.len() != 2 {
            return Err("invalid compaction outputs or reserve".into());
        }
        let mut useful = false;
        for (i, (reference, input)) in lanes.iter().enumerate() {
            let action = spend_redeemer_for_input(body, redeemers, reference)?;
            let peer = constructor_fields(action, 5)
                .filter(|f| f.len() == 1)
                .and_then(|f| plutus_output_reference(&f[0]));
            if peer.as_ref() != Some(lanes[1 - i].0) || input.address != self.packet_lanes.guard {
                return Err("invalid compaction peer".into());
            }
            let d = datum(input)?;
            let old = fields(&d, 12, &channel)?;
            let lane = plutus_u64(&old[2])
                .filter(|index| *index < count)
                .ok_or("invalid lane")?;
            let token = state_token(&channel, Some(lane));
            let authenticated = matches!(input.assets.as_slice(), [a]
                if a.policy_id.as_slice() == self.packet_lanes.state_policy
                    && a.asset_name == token && a.quantity == 1);
            if !authenticated
                || plutus_u64(&old[3]) != Some(count)
                || !matches!(&old[6], PlutusData::Map(m) if m.is_empty())
            {
                return Err("unauthenticated or busy lane".into());
            }
            let (reserve, new) = outputs
                .remove(&token)
                .ok_or("missing matching lane output")?;
            let version = plutus_u64(&old[4])
                .and_then(|n| n.checked_add(1))
                .ok_or("bad lane version")?;
            if reserve < input.lovelace
                || new[..4] != old[..4]
                || plutus_u64(&new[4]) != Some(version)
                || new[5..11] != old[5..11]
            {
                return Err("compaction changed packet state or reduced a reserve".into());
            }
            if lane == target {
                useful = !has_room(old, &key)? && has_room(new, &key)?;
            }
        }
        if !useful {
            return Err("compaction does not unblock the requested asset".into());
        }
        Ok(())
    }
}
