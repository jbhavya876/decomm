use fips203::ml_kem_1024;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use libp2p::identity::{Keypair as Libp2pKeypair, PublicKey as Libp2pPublicKey};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tracing::info;
use zeroize::Zeroize;

pub const MLKEM_EK_LEN: usize = ml_kem_1024::EK_LEN;
pub const MLKEM_CT_LEN: usize = ml_kem_1024::CT_LEN;
pub const MLDSA_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

const HYBRID_SIG_CTX: &[u8] = b"decomm-v2-kem";
const MULTIHASH_IDENTITY_CODE: u64 = 0;

/// Persistent JSON layout when `--identity-file` / `DECOMM_IDENTITY_PATH` is used.
#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    ed25519_protobuf_hex: String,
    mldsa65_pk_hex: String,
    mldsa65_sk_hex: String,
}

/// Pending initiator handshake awaiting the responder's ciphertext.
///
/// Using an ephemeral ML-KEM-1024 keypair per handshake attempt provides
/// per-session forward secrecy even within the same node lifetime.
pub struct PendingInitiation {
    pub transcript_0: [u8; 32],
    pub kem_dk: ml_kem_1024::DecapsKey,
}

/// Per-peer, per-session cryptographic state established by hybrid KEM auth.
#[derive(Clone)]
pub struct PeerSession {
    pub session_id: [u8; 32],
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub is_initiator: bool,
    pub send_seq: u64,
    pub last_recv_seq: u64,
    pub peer_mldsa_pk_hash: [u8; 32],
    pub transcript_hash: [u8; 32],
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

/// All cryptographic state for a single Decomm node.
///
/// Hybrid authentication combines:
/// - Classical Ed25519 (`p2p_keypair` -> `PeerId`) for libp2p transport & GossipSub
/// - Post-quantum ML-DSA-65 (`pqc_sig_pk` / `pqc_sig_sk`) for KEM share authentication
/// - Post-quantum ML-KEM-1024 (FIPS 203) per-handshake key encapsulation
pub struct NodeIdentity {
    pub p2p_keypair: Libp2pKeypair,
    pub peer_id: PeerId,
    pub pqc_sig_pk_bytes: Vec<u8>,
    pub pqc_sig_pk_hash: [u8; 32],
    pub pqc_sig_sk: ml_dsa_65::PrivateKey,
    pub sessions: Arc<Mutex<HashMap<String, PeerSession>>>,
    pub pending_initiations: HashMap<String, PendingInitiation>,
    pub anchored_root: Arc<Mutex<Option<[u8; 32]>>>,
}

impl NodeIdentity {
    /// Load a hybrid identity from `identity_path` if present, create and save one
    /// if the file does not exist yet, or generate an ephemeral identity when `None`.
    pub fn load_or_generate(identity_path: Option<&Path>) -> Result<Self, String> {
        let (p2p_keypair, pqc_sig_pk, pqc_sig_sk, mode_label) = match identity_path {
            Some(path) if path.exists() => {
                let raw = fs::read_to_string(path)
                    .map_err(|e| format!("Failed to read identity file {}: {e}", path.display()))?;
                let stored: StoredIdentity = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid identity JSON in {}: {e}", path.display()))?;

                let mut ed_bytes = hex::decode(stored.ed25519_protobuf_hex.trim())
                    .map_err(|e| format!("Invalid ed25519 hex in identity file: {e}"))?;
                let p2p_kp = Libp2pKeypair::from_protobuf_encoding(&ed_bytes)
                    .map_err(|e| format!("Invalid libp2p protobuf key in identity file: {e}"))?;
                ed_bytes.zeroize();

                let pk_vec = hex::decode(stored.mldsa65_pk_hex.trim())
                    .map_err(|e| format!("Invalid mldsa65_pk hex: {e}"))?;
                let mut sk_vec = hex::decode(stored.mldsa65_sk_hex.trim())
                    .map_err(|e| format!("Invalid mldsa65_sk hex: {e}"))?;

                let pk_arr: [u8; MLDSA_PK_LEN] = pk_vec
                    .try_into()
                    .map_err(|_| format!("Invalid ML-DSA-65 public key length (expected {MLDSA_PK_LEN})"))?;
                let sk_arr: [u8; MLDSA_SK_LEN] = sk_vec
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("Invalid ML-DSA-65 secret key length (expected {MLDSA_SK_LEN})"))?;
                sk_vec.zeroize();

                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| format!("Corrupt ML-DSA-65 public key: {e}"))?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|e| format!("Corrupt ML-DSA-65 secret key: {e}"))?;

                let derived_pk = sk.get_public_key().into_bytes();
                if derived_pk != pk.clone().into_bytes() {
                    return Err("ML-DSA-65 secret key does not match public key in identity file".to_string());
                }

                (p2p_kp, pk, sk, format!("persistent ({})", path.display()))
            }
            Some(path) => {
                let (p2p_kp, pk, sk) = generate_raw_keys()?;
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
                    }
                }
                let mut ed_bytes = p2p_kp
                    .to_protobuf_encoding()
                    .map_err(|e| format!("Failed to encode Ed25519 keypair: {e}"))?;
                let mut sk_bytes = sk.clone().into_bytes();
                let pk_bytes = pk.clone().into_bytes();

                let stored = StoredIdentity {
                    ed25519_protobuf_hex: hex::encode(&ed_bytes),
                    mldsa65_pk_hex: hex::encode(pk_bytes),
                    mldsa65_sk_hex: hex::encode(sk_bytes),
                };
                ed_bytes.zeroize();
                sk_bytes.zeroize();

                let json = serde_json::to_string_pretty(&stored)
                    .map_err(|e| format!("Failed to serialize identity JSON: {e}"))?;
                write_secret_file(path, json.as_bytes())?;

                (p2p_kp, pk, sk, format!("created persistent ({})", path.display()))
            }
            None => {
                let (p2p_kp, pk, sk) = generate_raw_keys()?;
                (p2p_kp, pk, sk, "ephemeral".to_string())
            }
        };

        let peer_id = PeerId::from(p2p_keypair.public());
        let pqc_sig_pk_bytes = pqc_sig_pk.into_bytes().to_vec();
        let pqc_sig_pk_hash: [u8; 32] = Sha256::digest(&pqc_sig_pk_bytes).into();

        info!("🔐 Initialized Hybrid Cryptographic Identity ({mode_label})");
        info!("   -> Routing PeerId   : {peer_id}");
        info!("   -> KEM Algorithm    : ML-KEM-1024 (FIPS 203)");
        info!("   -> Hybrid Auth      : Ed25519 + ML-DSA-65 (FIPS 204)");
        info!("   -> ML-DSA-65 Hash   : {}", hex::encode(&pqc_sig_pk_hash[..8]));

        Ok(Self {
            p2p_keypair,
            peer_id,
            pqc_sig_pk_bytes,
            pqc_sig_pk_hash,
            pqc_sig_sk,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_initiations: HashMap::new(),
            anchored_root: Arc::new(Mutex::new(None)),
        })
    }

    /// Generate fresh ephemeral hybrid keys (convenience helper for tests/callers).
    #[cfg(test)]
    pub fn generate() -> Self {
        Self::load_or_generate(None).expect("OS CSPRNG key generation failed")
    }

    /// Produce hybrid `(Ed25519, ML-DSA-65)` signatures over
    /// `(peer_id, share_bytes, transcript_hash)`.
    pub fn sign_hybrid(
        &self,
        share_bytes: &[u8],
        transcript_hash: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let peer_id_str = self.peer_id.to_string();
        let digest = build_hybrid_sign_digest(&peer_id_str, share_bytes, transcript_hash);

        let ed_sig = self
            .p2p_keypair
            .sign(&digest)
            .map_err(|e| format!("Ed25519 signing failed: {e}"))?;
        let mldsa_sig = self
            .pqc_sig_sk
            .try_sign(&digest, HYBRID_SIG_CTX)
            .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;

        Ok((ed_sig, mldsa_sig.to_vec()))
    }
}

fn generate_raw_keys() -> Result<(Libp2pKeypair, ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey), String> {
    let p2p_kp = Libp2pKeypair::generate_ed25519();
    let (pqc_pk, pqc_sk) = ml_dsa_65::KG::try_keygen()
        .map_err(|e| format!("ML-DSA-65 keygen failed: {e}"))?;
    Ok((p2p_kp, pqc_pk, pqc_sk))
}

#[cfg(unix)]
fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("Failed to create {}: {e}", path.display()))?;
    f.write_all(contents)
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("Failed to create {}: {e}", path.display()))?;
    f.write_all(contents)
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

/// Hash-length-prefixed signature domain digest over `(peer_id, share, transcript_hash)`.
pub fn build_hybrid_sign_digest(
    peer_id: &str,
    share_bytes: &[u8],
    transcript_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"decomm-v2-hybrid-sig");
    h.update((peer_id.len() as u64).to_be_bytes());
    h.update(peer_id.as_bytes());
    h.update((share_bytes.len() as u64).to_be_bytes());
    h.update(share_bytes);
    h.update(transcript_hash);
    h.finalize().into()
}

/// Verify BOTH the classical Ed25519 signature (bound to `peer_id_str`'s inline
/// multihash key) AND the post-quantum ML-DSA-65 signature over
/// `(peer_id_str, share_bytes, transcript_hash)`.
///
/// Returns `SHA-256(mldsa_pk_bytes)` on success so the caller can bind it to the
/// peer's ZK Visa journal commitment.
pub fn verify_hybrid(
    peer_id_str: &str,
    mldsa_pk_bytes: &[u8],
    share_bytes: &[u8],
    transcript_hash: &[u8; 32],
    ed25519_sig: &[u8],
    mldsa_sig: &[u8],
) -> Result<[u8; 32], String> {
    let peer_id = PeerId::from_str(peer_id_str)
        .map_err(|e| format!("Invalid PeerId '{peer_id_str}': {e}"))?;

    let mh = peer_id.as_ref();
    if mh.code() != MULTIHASH_IDENTITY_CODE {
        return Err(format!(
            "PeerId '{peer_id_str}' does not embed an inline Ed25519 public key"
        ));
    }

    let ed_pk = Libp2pPublicKey::try_decode_protobuf(mh.digest())
        .map_err(|e| format!("Failed to decode Ed25519 public key from PeerId: {e}"))?;
    if PeerId::from_public_key(&ed_pk) != peer_id {
        return Err("Decoded Ed25519 public key does not match PeerId".to_string());
    }
    // Enforce Ed25519 specifically rather than arbitrary key variants.
    if ed_pk.clone().try_into_ed25519().is_err() {
        return Err("PeerId public key is not Ed25519".to_string());
    }

    let digest = build_hybrid_sign_digest(peer_id_str, share_bytes, transcript_hash);

    if !ed_pk.verify(&digest, ed25519_sig) {
        return Err("Ed25519 signature verification failed".to_string());
    }

    let pk_arr: [u8; MLDSA_PK_LEN] = mldsa_pk_bytes
        .try_into()
        .map_err(|_| format!("Invalid ML-DSA-65 public key length: {}", mldsa_pk_bytes.len()))?;
    let sig_arr: [u8; MLDSA_SIG_LEN] = mldsa_sig
        .try_into()
        .map_err(|_| format!("Invalid ML-DSA-65 signature length: {}", mldsa_sig.len()))?;

    let mldsa_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| format!("Malformed ML-DSA-65 public key: {e}"))?;
    if !mldsa_pk.verify(&digest, &sig_arr, HYBRID_SIG_CTX) {
        return Err("ML-DSA-65 signature verification failed".to_string());
    }

    Ok(Sha256::digest(mldsa_pk_bytes).into())
}

/// Transcript hash for KEM step 1 (`PublicKeyShare`).
pub fn compute_init_transcript(
    initiator_id: &str,
    responder_id: &str,
    mldsa_pk_init: &[u8],
    kem_ek_bytes: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"decomm-v2-kem-init");
    h.update((initiator_id.len() as u64).to_be_bytes());
    h.update(initiator_id.as_bytes());
    h.update((responder_id.len() as u64).to_be_bytes());
    h.update(responder_id.as_bytes());
    h.update((mldsa_pk_init.len() as u64).to_be_bytes());
    h.update(mldsa_pk_init);
    h.update((kem_ek_bytes.len() as u64).to_be_bytes());
    h.update(kem_ek_bytes);
    h.finalize().into()
}

/// Transcript hash for KEM step 2 (`CiphertextShare`).
pub fn compute_resp_transcript(
    transcript_0: &[u8; 32],
    responder_id: &str,
    initiator_id: &str,
    mldsa_pk_resp: &[u8],
    kem_ct_bytes: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"decomm-v2-kem-resp");
    h.update(transcript_0);
    h.update((responder_id.len() as u64).to_be_bytes());
    h.update(responder_id.as_bytes());
    h.update((initiator_id.len() as u64).to_be_bytes());
    h.update(initiator_id.as_bytes());
    h.update((mldsa_pk_resp.len() as u64).to_be_bytes());
    h.update(mldsa_pk_resp);
    h.update((kem_ct_bytes.len() as u64).to_be_bytes());
    h.update(kem_ct_bytes);
    h.finalize().into()
}

/// Derive distinct `(session_id, i2r_key, r2i_key)` via HKDF-SHA256 bound to
/// the full handshake transcript `transcript_1`.
pub fn derive_session_keys(
    kem_shared_secret: &[u8],
    transcript_1: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(transcript_1), kem_shared_secret);
    let mut session_id = [0u8; 32];
    let mut i2r_key = [0u8; 32];
    let mut r2i_key = [0u8; 32];

    hk.expand(b"decomm-v2-session-id", &mut session_id)
        .expect("HKDF expand failed — fixed 32-byte output");
    hk.expand(b"decomm-v2-key-i2r", &mut i2r_key)
        .expect("HKDF expand failed — fixed 32-byte output");
    hk.expand(b"decomm-v2-key-r2i", &mut r2i_key)
        .expect("HKDF expand failed — fixed 32-byte output");

    (session_id, i2r_key, r2i_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};

    #[test]
    fn hybrid_sign_and_verify_round_trip() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();

        let (ek, dk) = ml_kem_1024::KG::try_keygen().unwrap();
        let ek_bytes = ek.into_bytes();
        let t0 = compute_init_transcript(
            &alice.peer_id.to_string(),
            &bob.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            &ek_bytes,
        );
        let (ed_sig, mldsa_sig) = alice.sign_hybrid(&ek_bytes, &t0).unwrap();

        let pk_hash = verify_hybrid(
            &alice.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            &ek_bytes,
            &t0,
            &ed_sig,
            &mldsa_sig,
        )
        .expect("valid hybrid signature must verify");
        assert_eq!(pk_hash, alice.pqc_sig_pk_hash);

        let ek_remote = ml_kem_1024::EncapsKey::try_from_bytes(ek_bytes).unwrap();
        let (ss_bob, ct) = ek_remote.try_encaps().unwrap();
        let ss_alice = dk.try_decaps(&ct).unwrap();
        assert_eq!(ss_bob, ss_alice);
    }

    #[test]
    fn hybrid_verify_rejects_tampered_share_or_wrong_peer_or_transcript() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let share = b"fake-kem-ek-bytes";
        let t0 = compute_init_transcript(
            &alice.peer_id.to_string(),
            &bob.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            share,
        );
        let (ed_sig, mldsa_sig) = alice.sign_hybrid(share, &t0).unwrap();

        // Tampered share
        assert!(verify_hybrid(
            &alice.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            b"tampered-kem-bytes",
            &t0,
            &ed_sig,
            &mldsa_sig,
        )
        .is_err());

        // Wrong peer_id
        assert!(verify_hybrid(
            &bob.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            share,
            &t0,
            &ed_sig,
            &mldsa_sig,
        )
        .is_err());

        // Tampered transcript
        let mut bad_t0 = t0;
        bad_t0[0] ^= 0x01;
        assert!(verify_hybrid(
            &alice.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            share,
            &bad_t0,
            &ed_sig,
            &mldsa_sig,
        )
        .is_err());

        // Tampered ML-DSA signature (even with valid Ed25519)
        let mut bad_mldsa = mldsa_sig.clone();
        bad_mldsa[0] ^= 0xff;
        assert!(verify_hybrid(
            &alice.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            share,
            &t0,
            &ed_sig,
            &bad_mldsa,
        )
        .is_err());

        // Tampered Ed25519 signature (even with valid ML-DSA)
        let mut bad_ed = ed_sig.clone();
        bad_ed[0] ^= 0xff;
        assert!(verify_hybrid(
            &alice.peer_id.to_string(),
            &alice.pqc_sig_pk_bytes,
            share,
            &t0,
            &bad_ed,
            &mldsa_sig,
        )
        .is_err());
    }

    #[test]
    fn directional_hkdf_produces_distinct_keys() {
        let ss = [0x11u8; 32];
        let t1 = [0x22u8; 32];
        let (sid, i2r, r2i) = derive_session_keys(&ss, &t1);
        assert_ne!(i2r, r2i);
        assert_ne!(sid, i2r);
        assert_ne!(sid, r2i);
    }
}
