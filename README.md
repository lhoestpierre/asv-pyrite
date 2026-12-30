# `asv-pyrite`

> **100% pure-Rust (`std`-only, zero external dependencies) passive multi-protocol honeypot, SSH tarpit, HTTP contradiction maze, and EVM/BTC/SOL/TRX JSON-RPC/WebSocket decoy sensor.**
> *Free, open-source, auditable (`MIT OR Apache-2.0`).*

---

## Why "Pyrite"?

Pyrite is *fool's gold*. `asv-pyrite` traps automated SSH brute-forcers, web scanners, AI scraping agents, and crypto RPC wallet-drainers inside a strictly passive, isolated, mathematically consistent decoy environment — wasting attacker time while recording cryptographically verifiable evidence.

---

## Key Capabilities (Zero External Crates)

- **SSH Tarpit (`:22`)** — infinite slow-drip banner loop keeping brute-force bots pinned without consuming CPU.
- **HTTP Contradiction Labyrinth (`:80`, `:8080`)** — decoy `/.env`, `wallet.json`, `keystore.json`, `.git/config`, anti-AI canary instructions, and per-IP canarytokens / SVG beacons.
- **Multi-Chain Decoy RPC (`:8545` EVM HTTP, `:8546` EVM WebSocket RFC 6455, `:8332` BTC, `:8899` Solana, Tron routes)** — complete with built-in pure-Rust `SHA-256`, `HMAC`, `PBKDF2`, `AES-128-CTR`, `KeystoreV3`, `BIP39`, `Keccak-256`, `secp256k1` ECDSA, and canonical **RLP decoder** (Legacy Type 0, EIP-2930 Type 1, EIP-1559 Type 2) + ERC-20 ABI parsing.
- **Pyrite Vault Sliding Decoy Window** — dynamically serves deterministic `secp256k1`-valid decoy wallets derived from a **per-node local seed** (Kerckhoffs' principle: knowing the source code does not allow fingerprinting a live node).
- **Verifiable Raw Transaction Capture (`raw_tx_full`)** — records up to **4 KiB** of full raw signed hex payloads alongside the short `raw_preview` so independent investigators can re-verify RLP decoding and `(r, s, v)` signatures offline.
- **Adaptive Soft Tarpit & Botnet Clustering** — progressive response slowing for repetitive probes and Union-Find cross-IP operator correlation.
- **Local-Only Private Dashboard (`127.0.0.1:9099`)** — never binds to `0.0.0.0`; inspect via SSH port-forward.

---

## Strictly Passive, Legal & Isolated Design

`asv-pyrite` is engineered for **defensive research and threat intelligence only**:

- **Zero counter-attack, zero active scanning, zero malware delivery.**
- **Zero outbound traffic required** — designed to run as an unprivileged user (`asvtrap`) inside an isolated VCN/subnet with **`ufw default deny outgoing`**.
- **Zero false-positive reporting philosophy:** never report legitimate scanners (Shodan, Censys, Palo Alto Expanse), your own test IPs, Tor exit nodes (to IP blocklists), or unsigned `eth_estimateGas` / `eth_getBalance` probes. Only cryptographically verified signed payloads or caught-red-handed decoy drain attempts qualify for threat-intel sharing.

---

## Quick Start (Zero Dependencies)

```bash
cargo build --release
./target/release/asv-pyrite --self-test
```

Direct `rustc` compilation works too (no Cargo crates required):

```bash
rustc --edition 2021 -O src/main.rs -o asv-pyrite
./asv-pyrite --self-test
```

Run under an unprivileged account with egress blocked and dashboard bound to `127.0.0.1:9099`:

```bash
sudo mkdir -p /var/log/asv-pyrite
sudo chown asvtrap:asvtrap /var/log/asv-pyrite
# Pass your own per-node seed / public host / persona via CLI or env vars (never commit secrets).
```

---

## Anonymized Field Telemetry (22 Days, 3 Isolated Nodes, Dec 2026)

From our internal 3-node deployment (`all`, `eth-node`, `web-devops` personas, `ufw default deny outgoing`):
- **117,799** total logged events and **10,986** evidence records across 22 days of continuous uptime (`load avg ~0.03–0.13`, disk `7–8%`).
- Multiple coordinated multi-node Ethereum RPC drainers and `eth_signTransaction` / `eth_sendRawTransaction` sweepers observed (all public-facing IP/wallet telemetry triaged strictly with zero-false-positive exclusions).
- Field lesson baked directly into **v1.0.0**: earlier internal builds truncated `raw_preview` at ~180 characters; **v1.0.0 adds `raw_tx_full` (bounded 4 KiB)** so future captures carry complete, independently re-verifiable RLP signatures.

---

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

*Built by Pierre Lhoest — L'Atelier sous la Verrière SRL (`https://ateliersouslaverriere.be/`, `https://asvlabs.be/`).*
