//! Validate the extra zero withdrawals required by the five spending guards.
//! The operator pins the active release. Only its registry out-ref is mutable.
use super::*;
use pallas_primitives::conway::{MintedTransactionBody, RedeemerTag, Redeemers};

pub(super) const PROFILE: &str = "cardano-ibc-forwarding-v1";

#[derive(Clone, Debug)]
pub(super) struct Role {
    address: Vec<u8>,
    account: Vec<u8>,
    reference: OutRef,
    transfer: bool,
}

pub(super) fn load(
    migration: &JsonValue,
    network: u8,
    addresses: [&[u8]; 5],
    scripts: &HashMap<String, ScriptRoot>,
) -> Result<Vec<Role>, String> {
    if migration["profile"] != PROFILE {
        return Ok(Vec::new());
    }
    let roots = migration["implementations"]
        .as_array()
        .filter(|roles| roles.len() == addresses.len())
        .ok_or("forwarding requires five pinned implementations")?;
    let mut accounts = HashSet::new();
    let mut references = HashSet::new();
    let mut guards = HashSet::new();
    let mut roles = Vec::new();
    for (i, (root, address)) in roots.iter().zip(addresses).enumerate() {
        let hash = decode_fixed_hex(
            required_string(root, &["scriptHash"], "implementation hash")?,
            28,
            "implementation hash",
        )?;
        let reference = parse_out_ref(&root["refUtxo"])?;
        if !guards.insert(address)
            || !accounts.insert(hash.clone())
            || !references.insert(reference.clone())
            || scripts
                .values()
                .any(|script| script.hash == hash || script.reference == reference)
        {
            return Err("overlapping forwarding roles or pinned scripts".into());
        }
        roles.push(Role {
            address: address.to_vec(),
            account: [vec![0xf0 | network], hash].concat(),
            reference,
            transfer: i == 4,
        });
    }
    Ok(roles)
}

// The Reward index follows ledger reward-account order, not the order in
// which the builder attached withdrawals or encoded its CBOR map.
fn accounts<'a>(body: &'a MintedTransactionBody<'_>) -> Vec<(&'a [u8], u64)> {
    let mut accounts: Vec<_> = body
        .withdrawals
        .iter()
        .flat_map(|map| map.iter())
        .map(|(account, value)| (account.as_slice(), *value))
        .collect();
    accounts.sort_unstable_by_key(|(account, _)| *account);
    accounts
}

fn reward_data<'a, 'b>(
    body: &'a MintedTransactionBody<'_>,
    redeemers: Option<&'b Redeemers>,
) -> Result<HashMap<&'a [u8], &'b PlutusData>, String> {
    let accounts = accounts(body);
    let mut rewards = HashMap::new();
    for (key, value) in redeemers
        .iter()
        .flat_map(|map| map.iter())
        .filter(|(key, _)| key.tag == RedeemerTag::Reward)
    {
        let (account, amount) = accounts
            .get(key.index as usize)
            .ok_or("invalid withdrawal redeemer index")?;
        if *amount != 0 {
            return Err("script withdrawals must be zero".into());
        }
        if rewards.insert(*account, &value.data).is_some() {
            return Err("duplicate withdrawal redeemer".into());
        }
    }
    if rewards.len() != accounts.len() {
        return Err("missing or duplicate withdrawal redeemer".into());
    }
    Ok(rewards)
}

impl TransactionSigningPolicy {
    fn is_forwarder(&self, account: &[u8]) -> bool {
        self.forwarding.iter().any(|role| role.account == account)
    }

    pub(super) fn application_withdrawals<'a>(
        &self,
        body: &'a MintedTransactionBody<'_>,
    ) -> Vec<(&'a [u8], u64)> {
        accounts(body)
            .into_iter()
            .filter(|(account, _)| !self.is_forwarder(account))
            .collect()
    }

    pub(super) fn application_rewards<'a>(
        &self,
        body: &MintedTransactionBody<'_>,
        redeemers: &'a Redeemers,
    ) -> Result<Vec<&'a PlutusData>, String> {
        Ok(reward_data(body, Some(redeemers))?
            .into_iter()
            .filter_map(|(account, data)| (!self.is_forwarder(account)).then_some(data))
            .collect())
    }

    pub(super) fn validate_forwarding(
        &self,
        body: &MintedTransactionBody<'_>,
        redeemers: Option<&Redeemers>,
        resolved: &ResolvedTransactionInputs,
        references: &HashSet<OutRef>,
    ) -> Result<(), String> {
        if self.forwarding.is_empty() {
            return Ok(());
        }
        let rewards = reward_data(body, redeemers)?;
        for role in &self.forwarding {
            let mut inputs = BTreeSet::new();
            for input in body.inputs.iter() {
                if resolved
                    .regular_input(input)
                    .is_some_and(|utxo| utxo.address == role.address)
                {
                    inputs.insert(TransactionOutRef::from_transaction_input(input));
                }
            }
            let witness = rewards.get(role.account.as_slice());
            if inputs.is_empty() && witness.is_none() {
                continue;
            }
            if inputs.is_empty()
                || inputs.len() > if role.transfer { 2 } else { 1 }
                || !references.contains(&role.reference)
            {
                return Err("invalid forwarding inputs or missing implementation reference".into());
            }
            let data = *witness.ok_or("missing forwarding withdrawal for spent role")?;
            let refs = if role.transfer {
                let PlutusData::Array(items) = data else {
                    return Err("transfer forwarding requires an input list".into());
                };
                items.as_slice()
            } else {
                std::slice::from_ref(data)
            };
            if refs.len() != inputs.len()
                || !refs.iter().all(|item| {
                    plutus_output_reference(item).is_some_and(|reference| inputs.remove(&reference))
                })
            {
                return Err("forwarding redeemer does not match the exact spent inputs".into());
            }
        }
        Ok(())
    }
}
