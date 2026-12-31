# Decomm Security Audit & Hardening Log

**Repository:** `github.com/jbhavya876/decomm` · branch `main`  
**Audit Passes:**
1. Initial independent review at commit `13012a8` (`D-01` through `D-08`, historical `F-01`/`F-02`).
2. v2 PQC-authentication & protocol hardening pass closing the remaining architectural gaps identified after the first remediation pass.

---

## Threat-Model Verdict (v2)

- **Confidentiality:** Post-quantum (`ML-KEM-1024` FIPS 203 + HKDF-SHA256 directional 256-bit keys + `ChaCha20-Poly1305` with deterministic counter nonces). Passive traffic recording resists harvest-now-decrypt-later attacks.
- **Authentication:** Hybrid classical + post-quantum (`Ed25519 + ML-DSA-65` FIPS 204 over full KEM transcripts, with `SHA-256(mldsa65_pk)` bound inside the RISC Zero STARK journal). An active quantum adversary breaking Ed25519/X25519 cannot substitute a rogue ML-DSA-65 key unless they also possess a valid Merkle allowlist secret.
- **Transport Framing:** Underlying `libp2p` TCP transport still uses Noise (`X25519`, classical) + signed GossipSub (`Ed25519`).

---

## Fixed Historical Bugs (`b741e9c` -> `c529113`)

- **F-01 — Local root fallback allowed self-proving:** Removed local tree fallback when Solana RPC failed; prover uses only freshly fetched or previously verified on-chain roots.
- **F-02 — Verifier discarded the journal root:** Receiver decodes and asserts exact equality against the locally anchored on-chain root.

---

## Audit Findings & v2 Remediations

### D-01 — Membership receipts replayable / unbound to sender *(Critical · FIXED)*
- **Pass 1:** Guest committed `(topic, root, sender_peer_id)` and receiver verified `journal_peer_id == message.source`.
- **v2 Upgrade:** Guest now commits `(topic, root, sender_peer_id, mldsa_pk_hash)` so the STARK also binds the sender's ML-DSA-65 KEM authentication key.

### D-02 — Hardcoded secret & 4-leaf demo fixture *(Critical · FIXED)*
- **Pass 1:** Moved `DECOMM_MEMBER_SECRET` out of source into environment with fail-closed startup.
- **v2 Upgrade:** Removed the hardcoded `["dummy-peer-0", member_secret, "dummy-peer-2", "dummy-peer-3"]` fixture from `host/src/merkle.rs`. Nodes now require a real witness (`--witness` / `DECOMM_WITNESS_PATH`) or public allowlist (`--allowlist` / `DECOMM_ALLOWLIST_PATH`) generated via `merkle_tool` for arbitrary $N \ge 1$ leaf counts.

### D-03 / D1 (New) — Unauthenticated KEM & classical-only peer binding *(Critical · FIXED in v2)*
- **Was:** `PqcPublicKeyShare` / `PqcCiphertextShare` relied solely on `libp2p` Noise (`X25519`) + GossipSub (`Ed25519`). A quantum adversary breaking X25519/Ed25519 could substitute KEM shares and MITM the session.
- **v2 Fix (`host/src/identity.rs`, `host/src/protocol.rs`, `host/src/main.rs`, `methods/guest/src/main.rs`):**
  - Ephemeral per-handshake `ML-KEM-1024` (FIPS 203) keys for per-session forward secrecy.
  - Both KEM shares carry hybrid `(Ed25519, ML-DSA-65)` signatures over `(peer_id, share_bytes, transcript_hash)`.
  - Transcript hashes bind both peer IDs, both ML-DSA-65 public keys, `kem_ek`, and `ciphertext`.
  - `SHA-256(mldsa65_pk)` is committed inside the STARK journal and verified to match the active KEM session before authorization.
  - Optional persistent hybrid identity supported via `--identity-file` / `DECOMM_IDENTITY_PATH`.

### D-04 — Pre-standard, unmaintained `pqcrypto-kyber` & raw KDF *(Medium · FIXED in v2)*
- Replaced unmaintained `pqcrypto-kyber 0.8.1` with pure-Rust NIST-standardized `fips203 0.5.0` (`ML-KEM-1024`) and `fips204 0.5.0` (`ML-DSA-65`).
- HKDF-SHA256 keyed with `transcript_1` derives distinct `(session_id, i2r_key, r2i_key)`.

### D-05 — No revocation path (`authorized_peers` insert-only) *(Medium · FIXED in v2)*
- Replaced `HashSet<String>` with `HashMap<String, AuthorizedPeer>` tracking `(admitted_root, mldsa_pk_hash)`.
- Added periodic Solana root refresh (`DECOMM_ROOT_REFRESH_SECS`, default `30s`) inside `main()`'s event loop, plus immediate sync when a rate-limited peer presents a valid STARK proof under a newer root. On root rotation, peers admitted under prior roots are immediately evicted from `authorized_peers` (blocking all chat), remaining valid peers re-prove against the new root over their active session, and un-renewed `PeerSession` keys are purged and zeroized once the `2 * DECOMM_ROOT_REFRESH_SECS` grace window expires.

### D-06 — Replay protection, random nonces, and global `send_seq` reset *(Medium · FIXED in v2)*
- **Pass 1:** Added `seq: u64` and `sender_id || seq_be` AAD.
- **v2 Upgrade:**
  - Replaced global `NodeIdentity.send_seq` with per-peer, per-session `PeerSession { session_id, tx_key, rx_key, send_seq, last_recv_seq }`. Restarts/re-handshakes establish a fresh `session_id` and directional keys so `seq = 1` is accepted without false replay drops, while cross-session replays fail both `session_id` and key verification.
  - Replaced per-packet `OsRng` 96-bit nonces with deterministic counter nonces `[dir_tag, 0, 0, 0] || seq_be` under strictly separate directional keys (`i2r_key != r2i_key`).
  - Moved `last_recv_seq` advancement strictly *after* AEAD decryption succeeds.
  - Removed the `break;` in the outgoing `stdin` loop so all authorized peers receive individually encrypted packets.

### D-07 — Merkle domain separation, Solana owner check & single-admin key *(Low/Medium · FIXED in v2)*
- Retained `0x00`/`0x01` domain separation and Solana `account.owner == PROGRAM_ID` verification.
- Upgraded `alterblock_contracts` `NetworkState` from a single `admin: Pubkey` to **M-of-N multi-admin governance** (`MAX_ADMINS = 5`, configurable `threshold`, `propose_root` + `approve_root`), keeping `current_merkle_root` at bytes `8..40` for binary read compatibility.

### D-08 — Unbounded 244 KB receipt path & blocking verification DoS *(Medium · FIXED in v2)*
- Tightened GossipSub `max_transmit_size` from `10 MB` to `512 KiB` and enforced matching bounded `bincode` deserialization (`with_limit(512 KiB)` + `reject_trailing_bytes()`) + explicit per-variant field bounds.
- Offloaded `zkp_receipt.verify(METHOD_ID)` off the main swarm loop into `spawn_blocking` gated by a `Semaphore` (`MAX_CONCURRENT_STARK_VERIFICATIONS = 2`).
- Added per-peer `AuthPayload` cooldown (`10s`) and exponential backoff on invalid proofs (`30s * 2^failures`).

---

## Known Boundaries & Remaining Open Items

These boundaries are intentional or not yet closed in v2 and should not be overstated:

1. **Classical `libp2p` transport framing:** TCP sessions still run Noise (`X25519`, classical) and signed GossipSub (`Ed25519`). Post-quantum confidentiality (`ML-KEM-1024`) and hybrid authentication (`Ed25519 + ML-DSA-65` bound to the STARK journal) operate at the application layer, not inside `libp2p` Noise itself.
2. **Devnet state is still v1 (72 bytes):** Program `8P5tdCSpXPev51dhXRX7w7U7GvFSTc7Jfbt3c6UxyMhG` is live on Devnet and owns `F2vD6mCsHB18wbFqNYnwcRZTzV1K2i9eziTet4Tk6kg9`, whose account length is `72` bytes (v1 single-admin layout: `8` discriminator + `32` root + `32` admin). The host remains read-compatible (`&data[8..40]`), but the v2 **240-byte M-of-N** program has only been verified on localnet and has not yet been upgraded and re-initialized on Devnet (a fresh v2 `NetworkState` account must be initialized rather than overwriting the 72-byte account).
3. **Immutable admin set & single-slot proposals (`lib.rs`):** `initialize` fixes `admins` and `threshold` with no on-chain admin-rotation or threshold-update instruction. Only one `pending_root` exists at a time: any admin calling `propose_root` overwrites an uncommitted proposal and resets `approvals`, with no expiry or cancellation instruction.
4. **Trusted RPC & polling-window revocation:** `fetch_onchain_root` relies on the configured `SOLANA_RPC_URL` (default `finalized` commitment) without light-client verification of Solana consensus proofs. Revocation takes effect on the next `DECOMM_ROOT_REFRESH_SECS` poll (default `30s`) plus finality latency (or sooner when a peer presents a valid proof for the rotated root).
5. **Sybil & metadata limits:** Per-peer cooldowns and `Semaphore(2)` bound verification per `PeerId`, but there is no global verification rate limit across many distinct Sybil `PeerId`s, and composite STARK receipts are ~244 KB uncompressed (with observable peer IPs, `PeerId`s, timing, and packet sizes).
6. **Key storage & secret lifecycle:** Opt-in `--identity-file` stores `Ed25519` and `ML-DSA-65` private keys as plaintext hex JSON (protected only by OS file permissions); ephemeral mode is the default. Compromised member secrets require an M-of-N root rotation and out-of-band witness redistribution.
7. **No external formal audit:** All findings above reflect internal review, design critique, unit/localnet Anchor tests, and live two-node E2E verification — not a third-party audit.
