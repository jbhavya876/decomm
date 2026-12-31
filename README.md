# Decomm

**Hybrid-authenticated post-quantum, zero-knowledge-gated P2P terminal chat anchored on Solana.**

Peers discover one another over `libp2p` GossipSub, establish per-session directional keys with **ML-KEM-1024 (FIPS 203)** authenticated by **Ed25519 + ML-DSA-65 (FIPS 204)** hybrid signatures, encrypt traffic with **ChaCha20-Poly1305** (deterministic counter nonces), and prove allowlist membership via **RISC Zero STARKs** (`disable-dev-mode`) against an M-of-N governed Merkle root on **Solana**.

---

## Core Stack & Verified Metrics (At a Glance)

| Layer | Technology | Security & Cryptographic Binding |
| --- | --- | --- |
| **Transport Framing** | `libp2p 0.56` | TCP + Noise (`X25519`, classical transport) + Yamux + signed GossipSub (`Strict`, `512 KiB` cap) |
| **Post-Quantum KEM** | `fips203 0.5` (`ML-KEM-1024`) + `hkdf 0.12` | Ephemeral per-handshake ML-KEM-1024 + HKDF-SHA256 deriving `(session_id, i2r_key, r2i_key)` |
| **Hybrid PQC Auth** | `Ed25519` + `fips204 0.5` (`ML-DSA-65`) | Dual signatures over `(peer_id, share, transcript_hash)`; `SHA-256(mldsa65_pk)` bound in ZK journal |
| **Symmetric AEAD** | `chacha20poly1305 0.10.1` | Deterministic 96-bit counter nonce (`[dir,0,0,0] \|\| seq_be`); AAD = `sender \|\| session_id \|\| seq` |
| **ZK Membership** | `risc0-zkvm 3.0.5` (`disable-dev-mode`) | Proves domain-separated (`0x00`/`0x01`) Merkle inclusion; commits `(topic, root, peer_id, mldsa_pk_hash)` |
| **On-Chain Governance** | Solana Anchor (`0.32`) | M-of-N multi-admin `NetworkState` (`propose_root` + `approve_root`), owner-checked & polled every `30 s` |

> **Honest Threat-Model Framing:**
> - **Confidentiality**: Post-quantum (`ML-KEM-1024` + `ChaCha20-Poly1305` 256-bit directional keys). Recorded traffic resists harvest-now-decrypt-later attacks.
> - **Authentication**: Hybrid classical + post-quantum (`Ed25519 + ML-DSA-65` over full KEM transcripts, anchored to `SHA-256(mldsa65_pk)` inside the hash-based STARK proof). Underlying `libp2p` Noise TCP framing remains classical X25519.

### Latency, Payload & System Constraints

| Metric / Constraint | Observed Value | Notes |
| --- | ---: | --- |
| **zkVM Guest Execution** | `10.54 – 13.81 ms` | v2 `--release`, WSL2 CPU-only (2 concurrent nodes); v1 demo screenshots: `3.13 – 3.82 ms` |
| **STARK Proving (CPU)** | `~109 s` mutual (2 nodes) | Unmocked v2 `disable-dev-mode` with 2 concurrent provers on 3.7 GiB RAM + swap *(v1 single: `~20 s`)* |
| **ZK Visa Payload** | `~244.5 KB` | Uncompressed composite STARK receipt; wire limit tightly capped at `512 KiB` |
| **Proof Verification** | `< 100 ms` | Semaphore-bounded (`max 2` concurrent) off-loop `spawn_blocking` verification + `10 s` cooldown |
| **Revocation Polling** | `30 s` default | Configurable via `DECOMM_ROOT_REFRESH_SECS`; rotation evicts stale peers & purges un-renewed keys |
| **Toolchain & RAM** | `rustc ≥ 1.89`, `≥ 8 GB` VM | Host uses Rust edition 2024; `≥ 8 GB` RAM + swap recommended for `risc0` compilation/proving |

---

## Architecture

```text
                Solana (Anchor Program: 8P5tdCSpXPev51dhXRX7w7U7GvFSTc7Jfbt3c6UxyMhG | M-of-N)
                    NetworkState (`current_merkle_root` @ bytes 8..40)
                                          │
                  owner-checked startup + │ periodic refresh (`30 s`)
                  evicts stale sessions   ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 Decomm Node (`p2p-chat`)                               │
│                                                                                        │
│  1. Transport      ──► libp2p (TCP + Noise + Yamux + Signed GossipSub, 512 KiB cap)    │
│  2. Hybrid AuthKEM ──► Ephemeral ML-KEM-1024 signed with Ed25519 + ML-DSA-65           │
│                        └─ HKDF-SHA256(ss, transcript_1) ─► (session_id, i2r, r2i)      │
│  3. ZK Prover (bg) ──► RISC Zero zkVM (`METHOD_ELF`)                                   │
│                        ├─ Private: DECOMM_MEMBER_SECRET + witness/allowlist JSON       │
│                        └─ Journal: (topic, root, peer_id, SHA256(mldsa65_pk))          │
│  4. Bounded Verify ──► Per-peer cooldown + Semaphore(2) STARK verify + key-hash match  │
│  5. Encrypted Chat ──► ChaCha20-Poly1305 (counter nonce + session_id/seq AAD)          │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Live Two-Node Demo

Two nodes establishing TCP + Noise links, completing the PQC KEM handshake, verifying real RISC Zero STARK ZK Visas (`3.78 ms` / `3.13 ms` guest execution), and exchanging authenticated E2EE messages *(captured from the v1 demo run before the FIPS 203/204 rename; v2 uses `ML-KEM-1024` + `Ed25519 + ML-DSA-65` and logs `Hybrid-PQC & ZK E2EE`)*:

**KEM Initiator (Listener)**
![Decomm KEM Initiator Demo](assets/demo-initiator.jpg)

**KEM Responder (Dialer)**
![Decomm KEM Responder Demo](assets/demo-responder.jpg)

---

## Quick Start

### Prerequisites

- **Rust `1.89+`** (`rustup update stable`) and **RISC Zero** toolchain (`rzup`) for compiling `methods/guest`
- **Virtual Memory**: `≥ 8 GB` (RAM + swap) recommended for compiling `risc0-circuit-*` and local CPU STARK proving
- **Solana CLI & Anchor `0.32+`** *(optional, for smart-contract builds/tests)*

### 1. Build Binaries & Generate a Real Merkle Allowlist

```bash
git clone https://github.com/jbhavya876/decomm.git
cd decomm
cargo build --release -p p2p-chat

# Generate allowlist.json (public leaf hashes) and per-member witness_0.json, witness_1.json...
cargo run --release -p p2p-chat --bin merkle_tool -- \
  build --secrets "alice-secret,bob-secret" --out-dir ./allowlist
```

Rotate the on-chain root to match `./allowlist/allowlist.json`:

```bash
cargo run --release -p p2p-chat --bin update_root -- \
  --mode propose --allowlist ./allowlist/allowlist.json
```

### 2. Run Two Local Nodes

`DECOMM_MEMBER_SECRET` and `--witness` / `--allowlist` are **required** (nodes fail closed if unset or mismatched).

**Terminal 1 — Node 1 (Alice):**
```bash
export DECOMM_MEMBER_SECRET="alice-secret"
cargo run --release -p p2p-chat -- --port 50001 --witness ./allowlist/witness_0.json
```

**Terminal 2 — Node 2 (Bob dialing Alice):**
```bash
export DECOMM_MEMBER_SECRET="bob-secret"
cargo run --release -p p2p-chat -- --port 50002 --witness ./allowlist/witness_1.json \
  --dial /ip4/127.0.0.1/tcp/50001/p2p/<NODE_1_PEER_ID>
```

Once both nodes log `ZK Visa accepted! Peer ... is hybrid-PQC & ZK authorized.`, type any message and press **Enter** to chat.

---

## Configuration & CLI

### CLI Flags (`p2p-chat`)

| Flag | Description |
| --- | --- |
| `--port <PORT>` | TCP listen port (defaults to `0` for OS-assigned ephemeral port) |
| `--dial <MULTIADDR>` | Multiaddr of peer to dial (e.g., `/ip4/127.0.0.1/tcp/50001/p2p/...`) |
| `--identity-file <PATH>` | Optional persistent hybrid `Ed25519 + ML-DSA-65` identity JSON (defaults to ephemeral) |
| `--witness <PATH>` | Member Merkle witness JSON (`witness_<idx>.json`, or `DECOMM_WITNESS_PATH`) |
| `--allowlist <PATH>` | Public leaf-hash allowlist JSON (`allowlist.json`, or `DECOMM_ALLOWLIST_PATH`) |

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DECOMM_MEMBER_SECRET` | *(required, fails closed)* | Member leaf secret pre-image |
| `DECOMM_WITNESS_PATH` | *(or `DECOMM_ALLOWLIST_PATH`)* | Path to member Merkle witness JSON |
| `DECOMM_ALLOWLIST_PATH` | *(or `DECOMM_WITNESS_PATH`)* | Path to public leaf-hash allowlist JSON |
| `DECOMM_IDENTITY_PATH` | *(optional)* | Persistent hybrid identity file path |
| `DECOMM_ROOT_REFRESH_SECS` | `30` | Interval in seconds to poll Solana for root rotation & evict stale peers |
| `SOLANA_RPC_URL` | `https://api.devnet.solana.com` | Solana JSON-RPC endpoint (Devnet or local `solana-test-validator`) |
| `DECOMM_STATE_PUBKEY` | `F2vD6mCsHB18wbFqNYnwcRZTzV1K2i9eziTet4Tk6kg9` | Base58 `NetworkState` account holding the active Merkle root |
| `DECOMM_PROGRAM_ID` | `8P5tdCSpXPev51dhXRX7w7U7GvFSTc7Jfbt3c6UxyMhG` | Expected owning Anchor program ID (owner-verified before reading) |
| `SOLANA_KEYPAIR_PATH` | `~/.config/solana/id.json` | Admin wallet keypair path (used only by `update_root`) |

> **Devnet State Note:** Program `8P5tdCSpXPev51dhXRX7w7U7GvFSTc7Jfbt3c6UxyMhG` is live on Devnet owning `F2vD6mCsHB18wbFqNYnwcRZTzV1K2i9eziTet4Tk6kg9` (72-byte v1 single-admin layout, read-compatible at bytes `8..40`). The v2 240-byte M-of-N program is verified on localnet and requires upgrading on Devnet plus initializing a fresh v2 `NetworkState` account (see [`AUDIT.md`](AUDIT.md)).

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`host/`](host) | `p2p-chat` node: `libp2p`, `ML-KEM-1024`, `Ed25519 + ML-DSA-65`, bounded STARK verification, AEAD |
| [`host/src/bin/merkle_tool.rs`](host/src/bin/merkle_tool.rs) | CLI to generate N-leaf allowlists (`allowlist.json`) and per-member witnesses |
| [`host/src/bin/update_root.rs`](host/src/bin/update_root.rs) | Governance CLI supporting `propose`, `approve`, and `update` on Solana |
| [`methods/`](methods) & [`methods/guest/`](methods/guest) | RISC Zero zkVM guest verifying Merkle inclusion and committing `(topic, root, peer_id, mldsa_pk_hash)` |
| [`alterblock_contracts/`](alterblock_contracts) | Solana Anchor program (`initialize`, `propose_root`, `approve_root`, `update_root`) & Mocha suite |
| [`AUDIT.md`](AUDIT.md) | Security audit report, remediations, and explicit known boundaries |

---

## Testing & Verification

```bash
# Host unit tests (hybrid Ed25519+ML-DSA-65 auth, ML-KEM-1024, deterministic AEAD, N-leaf Merkle, wire caps)
cargo test -p p2p-chat

# Verifier-only build/tests (skips risc0 prover crates; useful on platforms without local STARK proving)
cargo test -p p2p-chat --no-default-features --tests

# Live Solana account fetch + owner verification test
SOLANA_RPC_URL=https://api.devnet.solana.com cargo test -p p2p-chat -- --ignored

# Anchor M-of-N smart-contract unit tests & local validator suite
cargo test --manifest-path alterblock_contracts/Cargo.toml
cd alterblock_contracts && yarn install && anchor build
# Using the program's deploy keypair (or preload target/deploy/alterblock_contracts.so via --bpf-program 8P5td...):
anchor test --skip-build --skip-local-validator --skip-deploy
```

---

## License

Released under the [MIT License](LICENSE).
