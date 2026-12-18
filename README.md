# Hermes IBC relayer

![hermes-banner](https://github.com/informalsystems/hermes/assets/1757002/0878ab2a-1c6f-4137-a089-66352f948407)

[![Cosmos ecosystem][cosmos-shield]][cosmos-link]

[![Build Status][build-image]][build-link]
[![Integration tests][test-image]][test-link]
[![Apache 2.0 Licensed][license-image]][license-link]
![Rust Stable][rustc-image]
![Rust 1.85+][rustc-version]

Rust implementation of an Inter-Blockchain Communication (IBC) relayer.

This project comprises primarily of 6 crates:

- [`ibc-relayer`][relayer-crate-link] provides an implementation of an IBC relayer, as a _library_.
- [`ibc-relayer-cli`][relayer-cli-crate-link] is a CLI (a wrapper over the `ibc-relayer` library),
  comprising the [`hermes`](https://hermes.informal.systems) binary.
- [`ibc-chain-registry`][ibc-chain-registry-crate-link] provides functions to fetch data from
  the [chain registry](https://github.com/cosmos/chain-registry) and automatically generate chain
  configuration for Hermes.
- [`ibc-telemetry`][ibc-telemetry-crate-link] is a library for use in the Hermes CLI,
  for gathering telemetry data and exposing that in a Prometheus endpoint.
- [`ibc-relayer-rest`][ibc-telemetry-crate-link] is a library for use in the Hermes CLI,
  for exposing a REST API to inspect the state of the relayer.
- [`ibc-test-framework`][ibc-test-framework-crate-link] provides the infrastructure and framework
  for writing end-to-end (E2E) tests that include the spawning of the relayer together with Cosmos full nodes.


See the table below for more details.

> ⚠️  The [`ibc`][ibc-rs-repo] and [`ibc-proto`][ibc-proto-rs-repo] crates have been moved to their own repositories.

The repository also includes [TLA+ specifications](docs/spec).

## Status

| Crate name                                   |   Type                     |     Version                                                                                  | Docs   |
|:-------------:|:------:|:-------------:|:-----:|
| [ibc-relayer-cli](crates/relayer-cli)             | bin: [hermes](crates/relayer-cli/) | [![IBC Relayer CLI Crate][relayer-cli-crate-image]][relayer-cli-crate-link]                  | [![IBC Relayer CLI Docs][relayer-cli-docs-image]][relayer-cli-docs-link]                  |
| [ibc-relayer](crates/relayer)                     | lib                         | [![IBC Relayer Crate][relayer-crate-image]][relayer-crate-link]                              | [![IBC Relayer Docs][relayer-docs-image]][relayer-docs-link]                              |
| [ibc-chain-registry](crates/chain-registry)                             | lib                         | [![Chain Registry Crate][ibc-chain-registry-crate-image]][ibc-chain-registry-crate-link]                                              | [![Chain Registry Docs][ibc-chain-registry-docs-image]][ibc-chain-registry-docs-link]                                              |
| [ibc-relayer-rest](crates/relayer-rest)           | lib                         | [![IBC Relayer REST Crate][relayer-rest-crate-image]][relayer-rest-crate-link]               | [![IBC Relayer REST Docs][relayer-rest-docs-image]][relayer-rest-docs-link]               |
| [ibc-telemetry](crates/telemetry)                 | lib                         | [![IBC Telemetry Crate][ibc-telemetry-crate-image]][ibc-telemetry-crate-link]                | [![IBC Telemetry Docs][ibc-telemetry-docs-image]][ibc-telemetry-docs-link]                |
| [ibc-test-framework](./tools/test-framework) | lib                         | [![IBC Test Framework Crate][ibc-test-framework-crate-image]][ibc-test-framework-crate-link] | [![IBC Test Framework Docs][ibc-test-framework-docs-image]][ibc-test-framework-docs-link] |


## Requirements

The crates in this project require Rust `1.85.0`.

## Hermes Guide

We have a comprehensive guide at [hermes.informal.systems](http://hermes.informal.systems).

## Support

If you encounter any issues or have questions related to Hermes, we encourage you to open a GitHub issue. This ensures a streamlined process for tracking and resolving problems.

Please use the following link to report your issue: https://github.com/informalsystems/hermes/issues/new?assignees=&labels=&projects=&template=bug-report.md

Providing clear and detailed information in your issue will help us address it more efficiently.

## Contributing

IBC is specified in English in the [cosmos/ibc repo](https://github.com/cosmos/ibc). Any
protocol changes or clarifications should be contributed there.

This repo contains the TLA+ specification and Rust implementation for the IBC
modules and relayer. If you're interested in contributing, please comment on an issue or open a new one!

See also [CONTRIBUTING.md](./CONTRIBUTING.md).

## Versioning

We follow [Semantic Versioning](https://semver.org/), though APIs are still
under active development.

## Resources

- [IBC Website](https://cosmos.network/ibc)
- [IBC Specification](https://github.com/cosmos/ibc)
- [IBC Modules in Go](https://github.com/cosmos/ibc-go)
- [IBC Relayer in Typescript](https://github.com/confio/ts-relayer)
- [IBC Relayer in Go](https://github.com/cosmos/relayer)

## License

Copyright © 2023 Informal Systems Inc. and Hermes authors.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use the files in this repository except in compliance with the License. You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

[relayer-crate-image]: https://img.shields.io/crates/v/ibc-relayer.svg
[relayer-crate-link]: https://crates.io/crates/ibc-relayer
[relayer-docs-image]: https://docs.rs/ibc-relayer/badge.svg
[relayer-docs-link]: https://docs.rs/ibc-relayer/
[relayer-cli-crate-image]: https://img.shields.io/crates/v/ibc-relayer-cli.svg
[relayer-cli-crate-link]: https://crates.io/crates/ibc-relayer-cli
[relayer-cli-docs-image]: https://docs.rs/ibc-relayer-cli/badge.svg
[relayer-cli-docs-link]: https://docs.rs/ibc-relayer-cli/
[relayer-rest-crate-image]: https://img.shields.io/crates/v/ibc-relayer-rest.svg
[relayer-rest-crate-link]: https://crates.io/crates/ibc-relayer-rest
[relayer-rest-docs-image]: https://docs.rs/ibc-relayer-rest/badge.svg
[relayer-rest-docs-link]: https://docs.rs/ibc-relayer-rest/
[ibc-telemetry-crate-image]: https://img.shields.io/crates/v/ibc-telemetry.svg
[ibc-telemetry-crate-link]: https://crates.io/crates/ibc-telemetry
[ibc-telemetry-docs-image]: https://docs.rs/ibc-telemetry/badge.svg
[ibc-telemetry-docs-link]: https://docs.rs/ibc-telemetry/
[ibc-test-framework-crate-image]: https://img.shields.io/crates/v/ibc-test-framework.svg
[ibc-test-framework-crate-link]: https://crates.io/crates/ibc-test-framework
[ibc-test-framework-docs-image]: https://docs.rs/ibc-test-framework/badge.svg
[ibc-test-framework-docs-link]: https://docs.rs/ibc-test-framework/
[ibc-chain-registry-crate-image]: https://img.shields.io/crates/v/ibc-chain-registry.svg
[ibc-chain-registry-crate-link]: https://crates.io/crates/ibc-chain-registry
[ibc-chain-registry-docs-image]: https://docs.rs/ibc-chain-registry/badge.svg
<!-- markdown-link-check-disable -->
[ibc-chain-registry-docs-link]: https://docs.rs/ibc-chain-registry/
<!-- markdown-link-check-enabled -->
[ibc-rs-repo]: https://github.com/cosmos/ibc-rs
[ibc-proto-rs-repo]: https://github.com/cosmos/ibc-proto-rs

[build-image]: https://github.com/informalsystems/hermes/workflows/Rust/badge.svg
[build-link]: https://github.com/informalsystems/hermes/actions?query=workflow%3ARust
[test-image]: https://github.com/informalsystems/hermes/actions/workflows/integration.yaml/badge.svg?branch=master
[test-link]: https://github.com/informalsystems/hermes/actions?query=workflow%3A%22Integration%22
[license-image]: https://img.shields.io/badge/license-Apache_2.0-blue.svg
[license-link]: https://github.com/informalsystems/hermes/blob/master/LICENSE
[rustc-image]: https://img.shields.io/badge/rustc-stable-blue.svg
[rustc-version]: https://img.shields.io/badge/rustc-1.76+-blue.svg
[cosmos-shield]: https://img.shields.io/static/v1?label=&labelColor=1B1E36&color=1B1E36&message=cosmos%20ecosystem&style=for-the-badge&logo=data:image/svg+xml;base64,PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0idXRmLTgiPz4KPCEtLSBHZW5lcmF0b3I6IEFkb2JlIElsbHVzdHJhdG9yIDI0LjMuMCwgU1ZHIEV4cG9ydCBQbHVnLUluIC4gU1ZHIFZlcnNpb246IDYuMDAgQnVpbGQgMCkgIC0tPgo8c3ZnIHZlcnNpb249IjEuMSIgaWQ9IkxheWVyXzEiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyIgeG1sbnM6eGxpbms9Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiIHg9IjBweCIgeT0iMHB4IgoJIHZpZXdCb3g9IjAgMCAyNTAwIDI1MDAiIHN0eWxlPSJlbmFibGUtYmFja2dyb3VuZDpuZXcgMCAwIDI1MDAgMjUwMDsiIHhtbDpzcGFjZT0icHJlc2VydmUiPgo8c3R5bGUgdHlwZT0idGV4dC9jc3MiPgoJLnN0MHtmaWxsOiM2RjczOTA7fQoJLnN0MXtmaWxsOiNCN0I5Qzg7fQo8L3N0eWxlPgo8cGF0aCBjbGFzcz0ic3QwIiBkPSJNMTI1Mi42LDE1OS41Yy0xMzQuOSwwLTI0NC4zLDQ4OS40LTI0NC4zLDEwOTMuMXMxMDkuNCwxMDkzLjEsMjQ0LjMsMTA5My4xczI0NC4zLTQ4OS40LDI0NC4zLTEwOTMuMQoJUzEzODcuNSwxNTkuNSwxMjUyLjYsMTU5LjV6IE0xMjY5LjQsMjI4NGMtMTUuNCwyMC42LTMwLjksNS4xLTMwLjksNS4xYy02Mi4xLTcyLTkzLjItMjA1LjgtOTMuMi0yMDUuOAoJYy0xMDguNy0zNDkuOC04Mi44LTExMDAuOC04Mi44LTExMDAuOGM1MS4xLTU5Ni4yLDE0NC03MzcuMSwxNzUuNi03NjguNGM2LjctNi42LDE3LjEtNy40LDI0LjctMmM0NS45LDMyLjUsODQuNCwxNjguNSw4NC40LDE2OC41CgljMTEzLjYsNDIxLjgsMTAzLjMsODE3LjksMTAzLjMsODE3LjljMTAuMywzNDQuNy01Ni45LDczMC41LTU2LjksNzMwLjVDMTM0MS45LDIyMjIuMiwxMjY5LjQsMjI4NCwxMjY5LjQsMjI4NHoiLz4KPHBhdGggY2xhc3M9InN0MCIgZD0iTTIyMDAuNyw3MDguNmMtNjcuMi0xMTcuMS01NDYuMSwzMS42LTEwNzAsMzMycy04OTMuNSw2MzguOS04MjYuMyw3NTUuOXM1NDYuMS0zMS42LDEwNzAtMzMyCglTMjI2Ny44LDgyNS42LDIyMDAuNyw3MDguNkwyMjAwLjcsNzA4LjZ6IE0zNjYuNCwxNzgwLjRjLTI1LjctMy4yLTE5LjktMjQuNC0xOS45LTI0LjRjMzEuNi04OS43LDEzMi0xODMuMiwxMzItMTgzLjIKCWMyNDkuNC0yNjguNCw5MTMuOC02MTkuNyw5MTMuOC02MTkuN2M1NDIuNS0yNTIuNCw3MTEuMS0yNDEuOCw3NTMuOC0yMzBjOS4xLDIuNSwxNSwxMS4yLDE0LDIwLjZjLTUuMSw1Ni0xMDQuMiwxNTctMTA0LjIsMTU3CgljLTMwOS4xLDMwOC42LTY1Ny44LDQ5Ni44LTY1Ny44LDQ5Ni44Yy0yOTMuOCwxODAuNS02NjEuOSwzMTQuMS02NjEuOSwzMTQuMUM0NTYsMTgxMi42LDM2Ni40LDE3ODAuNCwzNjYuNCwxNzgwLjRMMzY2LjQsMTc4MC40CglMMzY2LjQsMTc4MC40eiIvPgo8cGF0aCBjbGFzcz0ic3QwIiBkPSJNMjE5OC40LDE4MDAuNGM2Ny43LTExNi44LTMwMC45LTQ1Ni44LTgyMy03NTkuNVMzNzQuNCw1ODcuOCwzMDYuOCw3MDQuN3MzMDAuOSw0NTYuOCw4MjMuMyw3NTkuNQoJUzIxMzAuNywxOTE3LjQsMjE5OC40LDE4MDAuNHogTTM1MS42LDc0OS44Yy0xMC0yMy43LDExLjEtMjkuNCwxMS4xLTI5LjRjOTMuNS0xNy42LDIyNC43LDIyLjYsMjI0LjcsMjIuNgoJYzM1Ny4yLDgxLjMsOTk0LDQ4MC4yLDk5NCw0ODAuMmM0OTAuMywzNDMuMSw1NjUuNSw0OTQuMiw1NzYuOCw1MzcuMWMyLjQsOS4xLTIuMiwxOC42LTEwLjcsMjIuNGMtNTEuMSwyMy40LTE4OC4xLTExLjUtMTg4LjEtMTEuNQoJYy00MjIuMS0xMTMuMi03NTkuNi0zMjAuNS03NTkuNi0zMjAuNWMtMzAzLjMtMTYzLjYtNjAzLjItNDE1LjMtNjAzLjItNDE1LjNjLTIyNy45LTE5MS45LTI0NS0yODUuNC0yNDUtMjg1LjRMMzUxLjYsNzQ5Ljh6Ii8+CjxjaXJjbGUgY2xhc3M9InN0MSIgY3g9IjEyNTAiIGN5PSIxMjUwIiByPSIxMjguNiIvPgo8ZWxsaXBzZSBjbGFzcz0ic3QxIiBjeD0iMTc3Ny4zIiBjeT0iNzU2LjIiIHJ4PSI3NC42IiByeT0iNzcuMiIvPgo8ZWxsaXBzZSBjbGFzcz0ic3QxIiBjeD0iNTUzIiBjeT0iMTAxOC41IiByeD0iNzQuNiIgcnk9Ijc3LjIiLz4KPGVsbGlwc2UgY2xhc3M9InN0MSIgY3g9IjEwOTguMiIgY3k9IjE5NjUiIHJ4PSI3NC42IiByeT0iNzcuMiIvPgo8L3N2Zz4K
[cosmos-link]: https://cosmos.network


## Note on Cardano Integration

The Cosmos SDK chains follow a standard pattern:

```rust
// How Cosmos chains work:
impl SigningKeyPair for Secp256k1KeyPair {
    // Creates key from mnemonic
    fn from_mnemonic(
        mnemonic: &str,
        hd_path: &StandardHDPath,
        address_type: &AddressType,
        account_prefix: &str,
    ) -> Result<Self, Error> {
        let private_key = private_key_from_mnemonic(mnemonic, hd_path)?;
        let public_key = Xpub::from_priv(&Secp256k1::signing_only(), &private_key);
        let address = get_address(&public_key.public_key, address_type);
        let account = encode_address(account_prefix, &address)?;

        Ok(Self {
            private_key,
            public_key,
            address_type,
            account,
        })
    }

    // Must be Serialize + Deserialize for storage
    fn account(&self) -> String { self.account.clone() }
    fn sign(&self, message: &[u8]) -> Vec<u8> { /* ... */ }
}
```
Where keys are stored in `~/.hermes/keys/{chain-id}/keyring-test/{key-name}.json` serialized as JSON including the mnemonic, then get loaded on demand. The usage would be:

`hermes keys add --chain cosmos-hub --mnemonic-file ~/mnemonic.txt`
`hermes keys list --chain cosmos-hub`
`hermes keys delete --chain cosmos-hub --key-name my-key`

### Cardano Hardware Requirements

Hermes, the Cardano IBC Gateway and its PostgreSQL database can run together on a single modest virtual machine. Based on our benchmarking, we recommend the following starting configuration:

| Resource | Recommended |
|---|---|
| CPU | 1 vCPU |
| Memory | 2 GiB |
| Storage | 50 GiB SSD |
| Estimated hosting cost | $14/month ($168/year) |

This configuration was tested on a DigitalOcean Premium Intel Droplet. It assumes external access to Cardano and counterparty chain infrastructure, including retained Yaci history.

Storage requirements grow with bridge activity.

### Cardano Light Client Model

On the Cosmos side, Cardano is tracked by the probabilistic client type `08-cardano-probabilistic`, with headers encoded as `/ibc.lightclients.probabilistic.v1.ProbabilisticHeader`. Headers authenticate a Cardano HostState update transaction so the verifier can extract the committed 32-byte `ibc_state_root` and store it in consensus state. Membership and non-membership then use standard ICS-23 proofs (protobuf `ibc.core.commitment.v1.MerkleProof` bytes) against that `ibc_state_root`.

`Height.revision_height` is a Cardano block number, not a Cardano slot. The Gateway accepts a height only once the HostState root at that height is settled, so after a Cardano transaction is included Hermes waits until the Gateway's accepted height reaches the inclusion block before it builds or uses proofs at that height. The `accepted_height_timeout`, `accepted_height_poll_interval` and `accepted_height_wait_log_interval` chain settings control this wait; their former names `mithril_certification_timeout`, `mithril_poll_interval` and `mithril_wait_log_interval` are still accepted.

Probabilistic client creation uses the ordinary Hermes command. Gateway selects a current Cardano point containing the bridge instance's HostState UTxO and reads the initial context from the configured node and history providers. Hermes submits `MsgCreateClient` and automatically imports the supporting shared snapshot pages. No operator bootstrap file is needed. An interrupted import resumes from the destination's saved cursor at the same initial checkpoint. Keep the Gateway initialization cache volume across restarts. Creation completes after the imports finish. The existing response window still gates proof use.

This design intentionally keeps header progression and state proof verification under a single IBC client identifier, matching the core IBC connection and channel machinery.

On startup, the Cardano event source replays recent Gateway events from `event_replay_window` blocks before the latest Gateway height. The default is 100 blocks; setting it to 0 starts at the latest height. Replayed events can duplicate events observed before restart, so Cardano packet workers require packet clearing through `clear_on_start = true` or an effective `clear_interval > 0` for restart recovery.

Cardano keys restored from mnemonics use Hermes' current Cardano-shaped SLIP-0010 Ed25519 derivation, not normal Cardano wallet Ed25519-BIP32 derivation. Operators importing a mnemonic from a Cardano wallet should verify the derived signer address before funding or relaying. Cardano key import and restore use the chain configuration's `network_id`; generic Cardano mnemonic construction without an explicit network id is rejected.

### Cardano Packet-History Pruning

After the source commitment for a received unordered packet has been removed, an operator can prune the corresponding receipt and acknowledgement from Cardano with `hermes tx packet-prune --dst-chain cardano-preview --src-chain injective-888 --src-port transfer --src-channel channel-7 --sequence 12`. The command defaults to the Cardano client’s latest verified source height; for a connection with a nonzero delay, pass an older, delay-matured height such as `--proof-height 888-12345`, which must still be at or above the channel’s receive high-water mark and pruning floor.

Funded intent execution runs only when `mode.packets.enabled = true` and obeys the Cardano chain's `packet_filter` channel policy before building or signing a batch. Event subscriptions remain available when packet processing is disabled. Chain runtimes created without a global packet-mode decision do not start this background executor.

Funded intent execution uses `packet_executor_concurrency = 4` by default. Each channel has at most one unresolved batch. Successful channels immediately return to the ready queue while idle or failed attempts back off for five seconds. Set the value to `1` for serial execution. Separate wallet inputs are needed for simultaneous fees and collateral. The send builder still includes at most two intents and pruning remains operator managed.

Gateway connections time out after ten seconds. Observation calls have a 210 second deadline. A whole background attempt is bounded to 240 seconds. After an ambiguous submission or observation failure the executor retains the exact signed bytes and reconciles that transaction before building another batch. An expired transaction can be discarded only when trusted Ogmios shows all spending and collateral inputs still unspent at an unchanged ledger tip. Pending signed batches are held in memory for the executor lifetime.

### Cardano ICS-20 Amount Range

Canonical ICS-20 transfer amounts are decimal strings and Hermes models them as `U256`. Cardano ICS-20 vouchers are represented as Cardano native asset quantities through the Gateway transfer protobuf, so amounts must fit in `u64` (`0..=18446744073709551615`). Hermes validates this before asking the Gateway to build a Cardano transfer transaction. Transfers with amounts outside this range are rejected with an explicit error instead of failing later during packet creation or transaction construction.
