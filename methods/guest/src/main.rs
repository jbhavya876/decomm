use risc0_zkvm::guest::env;
use sha2::{Digest, Sha256};

// D-07: Domain-separation prefixes prevent second-preimage attacks where a
// crafted internal node could be confused with a leaf.
const LEAF_DOMAIN: u8 = 0x00;
const NODE_DOMAIN: u8 = 0x01;

/// Hash two child nodes into a parent node (internal node hash).
fn hash_node(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_DOMAIN]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Hash a leaf value into a leaf node.
fn hash_leaf(leaf: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_DOMAIN]);
    hasher.update(leaf.as_bytes());
    hasher.finalize().into()
}

fn main() {
    // -----------------------------------------------------------------------
    // 1. PUBLIC INPUTS
    //    These values are committed to the public journal and verified by the
    //    receiving peer.
    // -----------------------------------------------------------------------
    let topic: String = env::read();
    let expected_merkle_root: [u8; 32] = env::read();

    // D-01: The sender's libp2p PeerId is a public input committed to the
    //       journal and matched against GossipSub message.source.
    let sender_peer_id: String = env::read();

    // D1: SHA-256 digest of the sender's ML-DSA-65 (FIPS 204) public key.
    //     Binding this hash inside the STARK journal prevents an active quantum
    //     adversary who breaks Ed25519/X25519 from substituting a rogue
    //     ML-DSA-65 key during the KEM handshake unless they also hold a valid
    //     secret in the Merkle allowlist.
    let mldsa_pk_hash: [u8; 32] = env::read();

    // -----------------------------------------------------------------------
    // 2. PRIVATE INPUTS
    //    These remain securely locked inside the VM and are never exposed
    //    in the journal or in any public output.
    // -----------------------------------------------------------------------
    let my_secret_password: String = env::read();
    let merkle_path: Vec<[u8; 32]> = env::read();
    // true  -> the sibling sits to the RIGHT of current_hash
    // false -> the sibling sits to the LEFT  of current_hash
    let path_indices: Vec<bool> = env::read();

    if merkle_path.len() != path_indices.len() {
        panic!(
            "SEC-FAULT: Merkle path length ({}) != indices length ({}).",
            merkle_path.len(),
            path_indices.len()
        );
    }

    // -----------------------------------------------------------------------
    // 3. GATEKEEPER: Merkle inclusion proof
    // -----------------------------------------------------------------------
    let mut current_hash: [u8; 32] = hash_leaf(&my_secret_password);

    for (sibling, is_right_sibling) in merkle_path.iter().zip(path_indices.iter()) {
        current_hash = if *is_right_sibling {
            hash_node(&current_hash, sibling)
        } else {
            hash_node(sibling, &current_hash)
        };
    }

    if current_hash != expected_merkle_root {
        panic!(
            "Unauthorized: Merkle inclusion proof failed. \
             Secret is not a member of the current allowlist."
        );
    }

    // -----------------------------------------------------------------------
    // 4. PUBLIC COMMITMENT
    //    Commit all four values so the verifier can enforce every binding:
    //    - topic:          prevents cross-topic receipt replay
    //    - root:           prevents stale/forged credential acceptance
    //    - sender_peer_id: binds proof to authenticated GossipSub source
    //    - mldsa_pk_hash:  binds proof to the peer's ML-DSA-65 KEM auth key
    // -----------------------------------------------------------------------
    env::commit(&(topic, expected_merkle_root, sender_peer_id, mldsa_pk_hash));
}
