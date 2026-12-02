use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_client::rpc_client::RpcClient;
use solana_sdk::pubkey::Pubkey;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tracing::info;

const ANCHOR_STATE_PUBKEY: &str = "F2vD6mCsHB18wbFqNYnwcRZTzV1K2i9eziTet4Tk6kg9";
/// The on-chain program that owns the NetworkState account.
/// D-07: We verify account.owner == this before trusting the root bytes.
const PROGRAM_ID: &str = "8P5tdCSpXPev51dhXRX7w7U7GvFSTc7Jfbt3c6UxyMhG";

// D-07: Domain-separation prefixes. Must match methods/guest/src/main.rs.
const LEAF_DOMAIN: u8 = 0x00;
const NODE_DOMAIN: u8 = 0x01;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessFile {
    pub root: String,
    pub path: Vec<String>,
    pub indices: Vec<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistFile {
    pub root: String,
    pub leaf_hashes: Vec<String>,
}

/// Internal-node hash: SHA-256(0x01 || left || right).
pub fn hash_node(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_DOMAIN]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Leaf hash: SHA-256(0x00 || value).
pub fn hash_leaf(leaf: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_DOMAIN]);
    hasher.update(leaf.as_bytes());
    hasher.finalize().into()
}

fn padding_leaf() -> [u8; 32] {
    hash_leaf("decomm-merkle-padding-leaf-v2")
}

/// Build a balanced binary Merkle tree over `raw_leaves` (padded to power of 2,
/// minimum 2 leaves) and return `(root, levels)` where `levels[0]` is the padded
/// leaf layer and `levels.last()[0]` is the root.
pub fn build_merkle_tree(raw_leaves: &[[u8; 32]]) -> Result<([u8; 32], Vec<Vec<[u8; 32]>>), String> {
    if raw_leaves.is_empty() {
        return Err("Allowlist cannot be empty".to_string());
    }

    let padded_len = raw_leaves.len().max(2).next_power_of_two();
    let mut current_level = Vec::with_capacity(padded_len);
    current_level.extend_from_slice(raw_leaves);
    while current_level.len() < padded_len {
        current_level.push(padding_leaf());
    }

    let mut levels = vec![current_level.clone()];
    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len() / 2);
        for pair in current_level.chunks_exact(2) {
            next_level.push(hash_node(&pair[0], &pair[1]));
        }
        levels.push(next_level.clone());
        current_level = next_level;
    }

    Ok((current_level[0], levels))
}

/// Extract `(root, path, indices)` for `target_leaf` from an allowlist of leaf hashes.
pub fn witness_from_leaves(
    raw_leaves: &[[u8; 32]],
    target_leaf: &[u8; 32],
) -> Result<([u8; 32], Vec<[u8; 32]>, Vec<bool>), String> {
    let idx = raw_leaves
        .iter()
        .position(|l| l == target_leaf)
        .ok_or_else(|| "Member secret leaf hash is not present in the allowlist".to_string())?;

    let (root, levels) = build_merkle_tree(raw_leaves)?;
    let mut path = Vec::with_capacity(levels.len() - 1);
    let mut indices = Vec::with_capacity(levels.len() - 1);

    let mut cur_idx = idx;
    for level in &levels[..levels.len() - 1] {
        let is_right_sibling = cur_idx % 2 == 0;
        let sibling_idx = if is_right_sibling { cur_idx + 1 } else { cur_idx - 1 };
        path.push(level[sibling_idx]);
        indices.push(is_right_sibling);
        cur_idx /= 2;
    }

    Ok((root, path, indices))
}

/// Verify a domain-separated Merkle inclusion proof locally.
pub fn verify_merkle_witness(
    leaf: &[u8; 32],
    path: &[[u8; 32]],
    indices: &[bool],
    expected_root: &[u8; 32],
) -> bool {
    if path.len() != indices.len() || path.is_empty() {
        return false;
    }
    let mut current = *leaf;
    for (sibling, is_right_sibling) in path.iter().zip(indices.iter()) {
        current = if *is_right_sibling {
            hash_node(&current, sibling)
        } else {
            hash_node(sibling, &current)
        };
    }
    current == *expected_root
}

pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| format!("Invalid hex string '{hex_str}': {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("Expected 32-byte hex string, got wrong length for '{hex_str}'"))
}

/// Fetch the current Merkle root from the live Solana devnet (or configured RPC) account.
///
/// D-07 hardening applied:
///   - Verifies account.owner == PROGRAM_ID before reading any bytes.
///   - Checks the Anchor 8-byte discriminator is non-zero.
///   - Minimum length guard prevents out-of-bounds slice.
pub fn fetch_onchain_root() -> Result<[u8; 32], &'static str> {
    info!("🌐 Querying Solana for active Network State...");

    let rpc_url = std::env::var("SOLANA_RPC_URL")
        .unwrap_or_else(|_| "https://api.devnet.solana.com".to_string());
    let client = RpcClient::new(rpc_url);

    let state_str = std::env::var("DECOMM_STATE_PUBKEY")
        .unwrap_or_else(|_| ANCHOR_STATE_PUBKEY.to_string());
    let prog_str = std::env::var("DECOMM_PROGRAM_ID")
        .unwrap_or_else(|_| PROGRAM_ID.to_string());

    let state_pubkey =
        Pubkey::from_str(&state_str).map_err(|_| "Invalid NetworkState pubkey.")?;
    let program_pubkey =
        Pubkey::from_str(&prog_str).map_err(|_| "Invalid Program ID format.")?;

    match client.get_account(&state_pubkey) {
        Ok(account) => {
            if account.owner != program_pubkey {
                return Err("SEC-FAULT: NetworkState account is not owned by the AlterBlock \
                            program.  Possible account substitution attack.");
            }

            let data = &account.data;

            if data.len() < 40 {
                return Err("Account data too small: expected ≥ 40 bytes \
                            (8-byte discriminator + 32-byte Merkle root).");
            }

            if data[0..8] == [0u8; 8] {
                return Err("SEC-FAULT: Anchor discriminator is all-zero.  \
                            Account may be uninitialised.");
            }

            let mut root = [0u8; 32];
            root.copy_from_slice(&data[8..40]);

            info!("✅ On-chain Merkle root fetched and owner-verified.");
            Ok(root)
        }
        Err(_) => Err("Failed to fetch account data from Solana RPC.  \
                       Contract may not be deployed yet, or network is unreachable."),
    }
}

/// Read the member secret from the `DECOMM_MEMBER_SECRET` environment variable.
pub fn get_member_secret() -> Result<String, String> {
    match std::env::var("DECOMM_MEMBER_SECRET") {
        Ok(secret) if !secret.trim().is_empty() => Ok(secret),
        Ok(_) => Err(
            "DECOMM_MEMBER_SECRET is set but empty.  \
             Provide your private member secret."
                .to_string(),
        ),
        Err(_) => Err(
            "DECOMM_MEMBER_SECRET environment variable is not set.\n\
             Set it to your private member secret before starting decomm:\n\
               export DECOMM_MEMBER_SECRET='<your-secret>'\n\
             ⚠️  Never commit this value to the repository."
                .to_string(),
        ),
    }
}

/// Load and verify the member's Merkle witness from `--witness` / `DECOMM_WITNESS_PATH`
/// or `--allowlist` / `DECOMM_ALLOWLIST_PATH`.
///
/// Fails closed if no witness/allowlist source is configured or if the proof does
/// not reconstruct `expected_root`. No hardcoded demo tree is used at runtime.
pub fn load_merkle_witness(
    member_secret: &str,
    expected_root: &[u8; 32],
    witness_override: Option<&Path>,
    allowlist_override: Option<&Path>,
) -> Result<(Vec<[u8; 32]>, Vec<bool>), String> {
    let witness_path: Option<PathBuf> = witness_override
        .map(PathBuf::from)
        .or_else(|| std::env::var("DECOMM_WITNESS_PATH").ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from));

    if let Some(w_path) = witness_path {
        let raw = fs::read_to_string(&w_path)
            .map_err(|e| format!("Failed to read witness file {}: {e}", w_path.display()))?;
        let wf: WitnessFile = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid witness JSON in {}: {e}", w_path.display()))?;

        let file_root = decode_hex_32(&wf.root)?;
        if file_root != *expected_root {
            return Err(format!(
                "Witness root ({}) does not match anchored on-chain root ({}). \
                 Your witness may be stale or revoked.",
                wf.root,
                hex::encode(expected_root)
            ));
        }

        let path: Vec<[u8; 32]> = wf
            .path
            .iter()
            .map(|h| decode_hex_32(h))
            .collect::<Result<Vec<_>, _>>()?;

        let leaf = hash_leaf(member_secret);
        if !verify_merkle_witness(&leaf, &path, &wf.indices, expected_root) {
            return Err("DECOMM_MEMBER_SECRET + witness file failed Merkle verification against anchored root".to_string());
        }

        return Ok((path, wf.indices));
    }

    let allowlist_path: Option<PathBuf> = allowlist_override
        .map(PathBuf::from)
        .or_else(|| std::env::var("DECOMM_ALLOWLIST_PATH").ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from));

    if let Some(a_path) = allowlist_path {
        let raw = fs::read_to_string(&a_path)
            .map_err(|e| format!("Failed to read allowlist file {}: {e}", a_path.display()))?;
        let af: AllowlistFile = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid allowlist JSON in {}: {e}", a_path.display()))?;

        let leaves: Vec<[u8; 32]> = af
            .leaf_hashes
            .iter()
            .map(|h| decode_hex_32(h))
            .collect::<Result<Vec<_>, _>>()?;

        let leaf = hash_leaf(member_secret);
        let (computed_root, path, indices) = witness_from_leaves(&leaves, &leaf)?;

        let declared_root = decode_hex_32(&af.root)?;
        if declared_root != computed_root {
            return Err("Allowlist JSON root field does not match computed Merkle root".to_string());
        }
        if computed_root != *expected_root {
            return Err(format!(
                "Allowlist root ({}) does not match anchored on-chain root ({}).",
                hex::encode(computed_root),
                hex::encode(expected_root)
            ));
        }

        return Ok((path, indices));
    }

    Err(
        "No Merkle witness or allowlist configured.\n\
         Provide either --witness / DECOMM_WITNESS_PATH or --allowlist / DECOMM_ALLOWLIST_PATH.\n\
         Generate them with: cargo run -p p2p-chat --bin merkle_tool -- build --secrets <s1,s2,...> --out-dir ./allowlist"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_domain_separation() {
        let leaf = hash_leaf("same-bytes");
        let node = hash_node(&[0u8; 16], &[0u8; 16]);
        assert_ne!(leaf, node, "leaf and node hashes must be distinct");
    }

    #[test]
    fn test_hash_node_order_matters() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(hash_node(&a, &b), hash_node(&b, &a));
    }

    #[test]
    fn test_arbitrary_size_merkle_trees_round_trip() {
        for count in [1usize, 2, 3, 4, 5, 7, 8, 13] {
            let secrets: Vec<String> = (0..count).map(|i| format!("member-{count}-{i}")).collect();
            let leaves: Vec<[u8; 32]> = secrets.iter().map(|s| hash_leaf(s)).collect();
            let (expected_root, _) = build_merkle_tree(&leaves).unwrap();

            for (i, secret) in secrets.iter().enumerate() {
                let leaf = hash_leaf(secret);
                let (root, path, indices) = witness_from_leaves(&leaves, &leaf).unwrap();
                assert_eq!(root, expected_root, "root mismatch for count={count}, idx={i}");
                assert!(verify_merkle_witness(&leaf, &path, &indices, &root));
                assert!(!verify_merkle_witness(&hash_leaf("outsider"), &path, &indices, &root));
            }
        }
    }

    #[test]
    fn test_load_merkle_witness_from_files_and_fail_closed() {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!("decomm_merkle_test_{ts}"));
        fs::create_dir_all(&tmp_dir).unwrap();

        let s0 = "alice-secret";
        let s1 = "bob-secret";
        let s2 = "carol-secret";
        let leaves = vec![hash_leaf(s0), hash_leaf(s1), hash_leaf(s2)];
        let (root, path, indices) = witness_from_leaves(&leaves, &hash_leaf(s1)).unwrap();

        let wf = WitnessFile {
            root: hex::encode(root),
            path: path.iter().map(hex::encode).collect(),
            indices: indices.clone(),
        };
        let witness_file = tmp_dir.join("witness_1.json");
        fs::write(&witness_file, serde_json::to_string_pretty(&wf).unwrap()).unwrap();

        let af = AllowlistFile {
            root: hex::encode(root),
            leaf_hashes: leaves.iter().map(hex::encode).collect(),
        };
        let allowlist_file = tmp_dir.join("allowlist.json");
        fs::write(&allowlist_file, serde_json::to_string_pretty(&af).unwrap()).unwrap();

        // Witness file succeeds for s1 and fails for wrong secret or wrong root.
        let loaded_w = load_merkle_witness(s1, &root, Some(&witness_file), None).unwrap();
        assert_eq!(loaded_w.0, path);
        assert!(load_merkle_witness("intruder", &root, Some(&witness_file), None).is_err());
        let mut wrong_root = root;
        wrong_root[0] ^= 0xff;
        assert!(load_merkle_witness(s1, &wrong_root, Some(&witness_file), None).is_err());

        // Allowlist file succeeds for s0, s1, s2 and fails for outsider.
        assert!(load_merkle_witness(s0, &root, None, Some(&allowlist_file)).is_ok());
        assert!(load_merkle_witness(s2, &root, None, Some(&allowlist_file)).is_ok());
        assert!(load_merkle_witness("intruder", &root, None, Some(&allowlist_file)).is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    #[ignore = "requires live Solana devnet RPC connectivity"]
    fn test_fetch_onchain_root_live() {
        let live_root = fetch_onchain_root().expect("Live Solana RPC fetch must succeed");
        assert_ne!(live_root, [0u8; 32]);
    }
}
