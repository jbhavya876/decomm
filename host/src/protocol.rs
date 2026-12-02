use bincode::Options;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use risc0_zkvm::Receipt;
use serde::{Deserialize, Serialize};

/// Tight GossipSub & bincode payload cap (512 KiB).
/// A genuine composite RISC Zero STARK receipt is ~245 KB; 512 KB provides
/// headroom while preventing multi-MB allocation DoS attacks.
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 512 * 1024;
pub const MAX_CHAT_CIPHERTEXT_BYTES: usize = 64 * 1024;
pub const MAX_ED25519_SIG_BYTES: usize = 128;

// ---------------------------------------------------------------------------
// Bounded wire codec (consistent across sender & receiver)
// ---------------------------------------------------------------------------

fn wire_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_WIRE_PAYLOAD_BYTES as u64)
        .reject_trailing_bytes()
}

pub fn wire_encode(payload: &NetworkPayload) -> Result<Vec<u8>, String> {
    wire_options()
        .serialize(payload)
        .map_err(|e| format!("Wire serialization failed: {e}"))
}

pub fn wire_decode(bytes: &[u8]) -> Result<NetworkPayload, String> {
    if bytes.len() > MAX_WIRE_PAYLOAD_BYTES {
        return Err(format!(
            "Payload size {} exceeds cap of {} bytes",
            bytes.len(),
            MAX_WIRE_PAYLOAD_BYTES
        ));
    }
    wire_options()
        .deserialize::<NetworkPayload>(bytes)
        .map_err(|e| format!("Bounded deserialization failed: {e}"))
}

// ---------------------------------------------------------------------------
// Wire message types (v2: hybrid-authenticated PQC + deterministic nonces)
// ---------------------------------------------------------------------------

/// Broadcast by the KEM initiator: their ML-KEM-1024 encapsulation key
/// hybrid-signed with Ed25519 + ML-DSA-65 over `(peer_id, kem_ek_bytes, transcript_hash)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcPublicKeyShare {
    pub peer_id: String,
    pub target_peer_id: String,
    pub mldsa_pk_bytes: Vec<u8>,
    pub kem_ek_bytes: Vec<u8>,
    pub transcript_hash: [u8; 32],
    pub ed25519_sig: Vec<u8>,
    pub mldsa_sig: Vec<u8>,
}

/// Sent by the KEM responder back to the initiator: the ML-KEM-1024 ciphertext
/// hybrid-signed with Ed25519 + ML-DSA-65 over `(sender_peer_id, ciphertext_bytes, transcript_hash)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcCiphertextShare {
    pub sender_peer_id: String,
    pub target_peer_id: String,
    pub mldsa_pk_bytes: Vec<u8>,
    pub ciphertext_bytes: Vec<u8>,
    pub transcript_hash: [u8; 32],
    pub ed25519_sig: Vec<u8>,
    pub mldsa_sig: Vec<u8>,
}

/// Zero-knowledge membership receipt, broadcast after the KEM handshake.
///
/// `display_peer_id` is informational only — authorization uses the PeerId and
/// ML-DSA-65 key hash committed inside the verified STARK journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthPayload {
    pub display_peer_id: String,
    pub zkp_receipt: Receipt,
}

/// An encrypted chat message using directional keys, a deterministic counter
/// nonce derived from `(sender_is_initiator, seq)`, and session-bound AAD.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureMessage {
    pub session_id: [u8; 32],
    pub ciphertext: Vec<u8>,
    pub seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkPayload {
    PublicKeyShare(PqcPublicKeyShare),
    CiphertextShare(PqcCiphertextShare),
    Auth(AuthPayload),
    EncryptedChat(SecureMessage),
}

// ---------------------------------------------------------------------------
// SecureMessage implementation (directional keys + deterministic counter nonce)
// ---------------------------------------------------------------------------

impl SecureMessage {
    /// Encrypt `plaintext` under directional `tx_key` using a deterministic 96-bit
    /// counter nonce `[dir_tag, 0, 0, 0] || seq.to_be_bytes()`.
    ///
    /// Associated data (AEAD AD) = `sender_id_bytes || session_id || seq_be`.
    pub fn encrypt(
        plaintext: &str,
        tx_key: &[u8; 32],
        sender_id: &str,
        session_id: &[u8; 32],
        sender_is_initiator: bool,
        seq: u64,
    ) -> Result<Self, &'static str> {
        if seq == 0 {
            return Err("Sequence number must be >= 1.");
        }
        if plaintext.len() + 16 > MAX_CHAT_CIPHERTEXT_BYTES {
            return Err("Message exceeds maximum chat payload size.");
        }

        let key = Key::from_slice(tx_key);
        let cipher = ChaCha20Poly1305::new(key);
        let nonce_bytes = build_counter_nonce(sender_is_initiator, seq);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let aad = build_aad(sender_id, session_id, seq);
        let payload = Payload {
            msg: plaintext.as_bytes(),
            aad: &aad,
        };

        let ciphertext = cipher.encrypt(nonce, payload).map_err(|_| "Encryption failed.")?;

        Ok(Self {
            session_id: *session_id,
            ciphertext,
            seq,
        })
    }

    /// Decrypt this message under directional `rx_key`, verifying `session_id`,
    /// deterministic nonce, and AEAD tag.
    pub fn decrypt(
        &self,
        rx_key: &[u8; 32],
        sender_id: &str,
        expected_session_id: &[u8; 32],
        sender_is_initiator: bool,
    ) -> Result<String, &'static str> {
        if self.seq == 0 {
            return Err("Invalid zero sequence number.");
        }
        if self.session_id != *expected_session_id {
            return Err("Session ID mismatch — stale or cross-session message.");
        }
        if self.ciphertext.len() > MAX_CHAT_CIPHERTEXT_BYTES {
            return Err("Ciphertext exceeds maximum allowed length.");
        }

        let key = Key::from_slice(rx_key);
        let cipher = ChaCha20Poly1305::new(key);
        let nonce_bytes = build_counter_nonce(sender_is_initiator, self.seq);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let aad = build_aad(sender_id, &self.session_id, self.seq);
        let payload = Payload {
            msg: self.ciphertext.as_ref(),
            aad: &aad,
        };

        match cipher.decrypt(nonce, payload) {
            Ok(plaintext_bytes) => Ok(String::from_utf8_lossy(&plaintext_bytes).into_owned()),
            Err(_) => Err("Decryption failed: invalid key, tampered ciphertext, \
                           wrong sender_id, wrong session, or replayed message."),
        }
    }
}

/// Deterministic 96-bit ChaCha20-Poly1305 nonce: `[dir_tag, 0, 0, 0] || seq_be`.
fn build_counter_nonce(sender_is_initiator: bool, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = if sender_is_initiator { 0x01 } else { 0x02 };
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// AEAD associated data: `sender_id_bytes || session_id || seq_be`.
fn build_aad(sender_id: &str, session_id: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(sender_id.len() + 32 + 8);
    aad.extend_from_slice(sender_id.as_bytes());
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key_a() -> [u8; 32] {
        [0x42u8; 32]
    }

    fn test_sid() -> [u8; 32] {
        [0x99u8; 32]
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = test_key_a();
        let sid = test_sid();
        let msg = SecureMessage::encrypt("hello, world", &key, "peer-alice", &sid, true, 1).unwrap();
        let plaintext = msg.decrypt(&key, "peer-alice", &sid, true).expect("should decrypt");
        assert_eq!(plaintext, "hello, world");
    }

    #[test]
    fn wrong_sender_id_fails_decryption() {
        let key = test_key_a();
        let sid = test_sid();
        let msg = SecureMessage::encrypt("secret", &key, "peer-alice", &sid, true, 1).unwrap();
        assert!(msg.decrypt(&key, "peer-mallory", &sid, true).is_err());
    }

    #[test]
    fn wrong_seq_or_zero_seq_fails_decryption() {
        let key = test_key_a();
        let sid = test_sid();
        assert!(SecureMessage::encrypt("secret", &key, "peer-alice", &sid, true, 0).is_err());

        let mut msg = SecureMessage::encrypt("secret", &key, "peer-alice", &sid, true, 5).unwrap();
        msg.seq = 6;
        assert!(msg.decrypt(&key, "peer-alice", &sid, true).is_err());
    }

    #[test]
    fn wrong_session_id_or_direction_fails_decryption() {
        let key = test_key_a();
        let sid_1 = test_sid();
        let sid_2 = [0xAAu8; 32];
        let msg = SecureMessage::encrypt("secret", &key, "peer-alice", &sid_1, true, 1).unwrap();
        assert!(msg.decrypt(&key, "peer-alice", &sid_2, true).is_err());
        assert!(msg.decrypt(&key, "peer-alice", &sid_1, false).is_err());
    }

    #[test]
    fn wrong_key_and_tampered_ciphertext_fail_decryption() {
        let key_a = [0x01u8; 32];
        let key_b = [0x02u8; 32];
        let sid = test_sid();
        let mut msg = SecureMessage::encrypt("secret", &key_a, "peer-alice", &sid, false, 1).unwrap();
        assert!(msg.decrypt(&key_b, "peer-alice", &sid, false).is_err());

        if let Some(b) = msg.ciphertext.get_mut(0) {
            *b ^= 0xff;
        }
        assert!(msg.decrypt(&key_a, "peer-alice", &sid, false).is_err());
    }

    #[test]
    fn wire_decode_enforces_size_limit() {
        let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
        assert!(wire_decode(&oversized).is_err());
    }
}
