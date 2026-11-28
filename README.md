# Decomm

**Post-quantum, zero-knowledge-gated P2P terminal chat anchored on Solana.**

Peers discover one another over a signed `libp2p` GossipSub mesh, establish per-peer keys via **Kyber1024 + HKDF-SHA256**, encrypt traffic with **ChaCha20-Poly1305**, and prove allowlist membership with real **RISC Zero STARKs** (`disable-dev-mode`) against a Merkle root stored on **Solana Devnet**.

---

## Core Stack & Verified Metrics (At a Glance)

| Layer | Technology | Role / Security Binding |
| --- | --- | --- |
| **P2P Transport & Mesh** | `libp2p 0.56` | TCP + Noise + Yamux; signed GossipSub (`ValidationMode::Strict`) on `alterblock-global` |
| **Post-Quantum KEM** | `pqcrypto-kyber 0.8.1` + `hkdf 0.12` | Kyber1024 encapsulation + HKDF-SHA256 binding both PeerIds and ciphertext transcript |
| **Symmetric AEAD** | `chacha20poly1305 0.10.1` | 96-bit OS-RNG nonce; AAD = `sender_peer_id \|\| seq (u64 BE)` with monotonic replay check |
| **ZK Membership** | `risc0-zkvm 3.0.5` (`disable-dev-mode`) | RISC-V guest proves domain-separated SHA-256 Merkle inclusion; commits `(topic, root, peer_id)` |
| **On-Chain Anchor** | Solana Anchor (`0.32`) | 72-byte `NetworkState` account (`8B` discriminator + `32B` root + `32B` admin), owner-verified |

### Latency, Payload & System Constraints

Measured on CPU-only WSL2 (`--release`, `disable-dev-mode` enforced; release screenshots below show `3.13 ms` and `3.78 ms` guest execution):

| Metric / Constraint | Observed Value | Notes |
| --- | ---: | --- |
| **zkVM Guest Execution** | `3.13 – 3.82 ms` | RISC-V emulator trace capture for 4-leaf (`0x00`/`0x01` domain-separated) Merkle proof |
| **STARK Proving (CPU)** | `~20.03 s` | Unmocked local CPU composite STARK generation (`--release`); unoptimized debug builds take minutes |
| **ZK Visa Payload** | `244,554 bytes` | Uncompressed composite STARK receipt broadcast over GossipSub |
| **Proof Verification** | `< 100 ms` | Receiver verifies receipt against embedded `METHOD_ID`, root, topic, and `message.source` |
| **On-Chain State Size** | `72 bytes` | Live Devnet account `F2vD6mCsHB18wbFqNYnwcRZTzV1K2i9eziTet4Tk6kg9` |
| **Toolchain & RAM** | `rustc ≥ 1.89`, `≥ 8 GB` VM | Host uses Rust edition 2024; ≥ 8 GB RAM + swap recommended to compile/prove `risc0` |

---

## Architecture

```text
                        Solana Devnet (Anchor Program: 8P5tdC...UxyMhG)
                        NetworkState Account: F2vD6mC...Tk6kg9 (72 B)
                                            │
                        owner-checked fetch │ (fails closed if unreachable)
                                            ▼
┌───────────────────────────────────────────────────────────────────────────────────────┐
│                                   Decomm Node (`p2p-chat`)                            │
│                                                                                       │
│  1. Mesh Connect     ──► libp2p (TCP + Noise + Yamux + Signed GossipSub)              │
│  2. PQC Key Exchange ──► Kyber1024 PK/CT ──► HKDF-SHA256 ──► per-peer 32B key         │
│  3. ZK Prover (bg)   ──► RISC Zero zkVM (`METHOD_ELF`)                                │
│                          ├─ Private: DECOMM_MEMBER_SECRET + Merkle path/indices       │
│                          └─ Journal: (topic, anchored_root, sender_peer_id)           │
│  4. ZK Visa Verify   ──► Verify STARK vs METHOD_ID + root + topic + message.source    │
│  5. Encrypted Chat   ──► ChaCha20-Poly1305 AEAD (AAD = sender_peer_id || seq_be)      │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Live Two-Node Demo

Two nodes establishing TCP + Noise links, completing Kyber1024 KEM, verifying real RISC Zero STARK ZK Visas (`3.78 ms` / `3.13 ms` guest execution), and exchanging authenticated E2EE messages:

**KEM Initiator (Listener)**
![Decomm KEM Initiator Demo](assets/demo-initiator.jpg)

**KEM Responder (Dialer)**
![Decomm KEM Responder Demo](assets/demo-responder.jpg)

---

## Quick Start

### Prerequisites

- **Rust `1.89+`** (`rustup update stable` — required by host edition 2024 and Solana SDK deps)
- **RISC Zero** toolchain (`rzup`) for compiling/proving `methods/guest`
- **Virtual Memory**: `≥ 8 GB` (RAM + swap) recommended for compiling `risc0-circuit-*` and local CPU STARK proving
- **Solana CLI & Anchor `0.32+`** *(optional, only for smart-contract builds/tests)*

### Build & Run Two Local Nodes

```bash
git clone https://github.com/jbhavya876/decomm.git
cd decomm
cargo build --release -p p2p-chat
```

`DECOMM_MEMBER_SECRET` **must** be set in the environment (the node fails closed at startup if unset or empty).

**Terminal 1 — Responder / Listener:**
```bash
export DECOMM_MEMBER_SECRET="alterblock-zk-secret"   # replace with your secret matching the anchored root
cargo run --release -p p2p-chat -- --port 50001
```

**Terminal 2 — Initiator / Dialer:**
```bash
export DECOMM_MEMBER_SECRET="alterblock-zk-secret"
cargo run --release -p p2p-chat -- --port 50002 --dial /ip4/127.0.0.1/tcp/50001/p2p/<NODE_1_PEER_ID>
```

Once both nodes log `ZK Visa accepted! Peer ... is fully authorized.`, type any line and press **Enter** to chat.

---

## Configuration & CLI

### CLI Flags (`p2p-chat`)

| Flag | Description |
| --- | --- |
| `--port <PORT>` | TCP listen port (defaults to `0` for OS-assigned ephemeral port) |
| `--dial <MULTIADDR>` | Multiaddr of peer to dial (e.g., `/ip4/127.0.0.1/tcp/50001/p2p/...`) |

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DECOMM_MEMBER_SECRET` | *(required, no default in `p2p-chat`)* | Member leaf secret pre-image; node refuses to start if unset |
| `SOLANA_RPC_URL` | `https://api.devnet.solana.com` | Solana JSON-RPC endpoint (Devnet or local `solana-test-validator`) |
| `DECOMM_STATE_PUBKEY` | `F2vD6mCsHB18wbFqNYnwcRZTzV1K2i9eziTet4Tk6kg9` | Base58 `NetworkState` account holding the active Merkle root |
| `DECOMM_PROGRAM_ID` | `8P5tdCSpXPev51dhXRX7w7U7GvFSTc7Jfbt3c6UxyMhG` | Expected owning Anchor program ID (verified before reading account bytes) |
| `SOLANA_KEYPAIR_PATH` | `~/.config/solana/id.json` | Admin wallet keypair path (used only by `update_root`) |

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`host/`](host) | `p2p-chat` CLI node: `libp2p` swarm, Kyber1024 + HKDF handshake, STARK prover/verifier, AEAD |
| [`host/src/bin/update_root.rs`](host/src/bin/update_root.rs) | Admin utility to compute domain-separated root and send `update_root` tx |
| [`methods/`](methods) | Build script embedding the RISC-V guest ELF and `METHOD_ID` |
| [`methods/guest/`](methods/guest) | RISC Zero guest verifying Merkle inclusion and committing `(topic, root, sender_peer_id)` |
| [`alterblock_contracts/`](alterblock_contracts) | Solana Anchor program (`NetworkState`: `initialize`, admin-gated `update_root`) and TS tests |
| [`AUDIT.md`](AUDIT.md) | Independent security review, historical bug notes (`F-01`, `F-02`), and remediation log |

---

## Testing & On-Chain Operations

```bash
# 1. Host unit tests (Merkle domain separation, AEAD seq replay, tampering, AAD peer binding)
cargo test -p p2p-chat

# 2. Live Solana account fetch + owner check (requires RPC connectivity)
SOLANA_RPC_URL=https://api.devnet.solana.com cargo test -p p2p-chat -- --ignored

# 3. Anchor smart-contract tests (initialize, admin update_root, non-admin rejection)
cd alterblock_contracts && yarn install && anchor test

# 4. Rotate on-chain Merkle root for a new secret
DECOMM_MEMBER_SECRET="my-private-secret" cargo run -p p2p-chat --bin update_root
```

---

## Security & Known Prototype Limits

An independent line-by-line review is recorded in [`AUDIT.md`](AUDIT.md). Remediated items include sender PeerId binding in the ZK journal (**D-01**), removing hardcoded secrets from the node binary (**D-02**), per-peer authenticated Kyber session maps (**D-03**), HKDF-SHA256 key derivation (**D-04** partial), `seq` + AAD replay protection (**D-06**), `0x00`/`0x01` Merkle domain separation + Solana `account.owner` check (**D-07**), and panic-free prover error handling (**D-08**).

**Remaining prototype caveats (documented in `AUDIT.md`):**
- **Pre-standard KEM (`D-04`)**: Uses `pqcrypto-kyber` (Kyber1024 round-3) rather than standardized FIPS 203 `ml-kem` + X25519 hybrid.
- **No runtime revocation refresh (`D-05`)**: Authorized peers remain trusted for the process lifetime until restart.
- **No per-peer STARK verification rate-limit (`D-08`)** and **4-leaf demo tree fixture** in `host/src/merkle.rs`.

---

## License

Released under the [MIT License](LICENSE).
