#[allow(dead_code)]
#[path = "../merkle.rs"]
mod merkle;

use clap::{Parser, Subcommand};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "merkle_tool", about = "Build domain-separated Decomm allowlists and per-member Merkle witnesses")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate allowlist.json (public leaf hashes) and witness_<idx>.json per member.
    Build {
        /// Comma-separated list of member secrets (alternative to --secrets-file).
        #[arg(long)]
        secrets: Option<String>,
        /// Newline-separated file of member secrets (comments starting with # ignored).
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        /// Output directory for allowlist.json and witness_<idx>.json files.
        #[arg(long, default_value = "./allowlist")]
        out_dir: PathBuf,
    },
    /// Inspect an allowlist.json file and verify its computed Merkle root.
    Inspect {
        #[arg(long)]
        allowlist: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Build {
            secrets,
            secrets_file,
            out_dir,
        } => {
            let mut secret_list: Vec<String> = Vec::new();
            if let Some(inline) = secrets {
                for s in inline.split(',') {
                    let t = s.trim();
                    if !t.is_empty() {
                        secret_list.push(t.to_string());
                    }
                }
            }
            if let Some(path) = secrets_file {
                let contents = fs::read_to_string(&path)?;
                for line in contents.lines() {
                    let t = line.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        secret_list.push(t.to_string());
                    }
                }
            }

            if secret_list.is_empty() {
                return Err("Provide --secrets or --secrets-file with at least one secret".into());
            }

            let mut seen = HashSet::new();
            for s in &secret_list {
                if !seen.insert(s.clone()) {
                    return Err("Duplicate secret found in input".into());
                }
            }

            let leaves: Vec<[u8; 32]> = secret_list.iter().map(|s| merkle::hash_leaf(s)).collect();
            let (root, _) = merkle::build_merkle_tree(&leaves)?;

            fs::create_dir_all(&out_dir)?;

            let allowlist = merkle::AllowlistFile {
                root: hex::encode(root),
                leaf_hashes: leaves.iter().map(hex::encode).collect(),
            };
            let allowlist_path = out_dir.join("allowlist.json");
            fs::write(&allowlist_path, serde_json::to_string_pretty(&allowlist)?)?;

            for (idx, leaf) in leaves.iter().enumerate() {
                let (w_root, path, indices) = merkle::witness_from_leaves(&leaves, leaf)?;
                assert_eq!(w_root, root);
                let wf = merkle::WitnessFile {
                    root: hex::encode(root),
                    path: path.iter().map(hex::encode).collect(),
                    indices,
                };
                let w_path = out_dir.join(format!("witness_{idx}.json"));
                fs::write(&w_path, serde_json::to_string_pretty(&wf)?)?;
            }

            println!("✅ Built Merkle tree for {} member(s)", leaves.len());
            println!("🌲 Root (hex): {}", hex::encode(root));
            println!("🌲 Root ([u8; 32]): {:?}", root);
            println!("📄 Allowlist: {}", allowlist_path.display());
            println!("🔑 Generated witness_0.json .. witness_{}.json", leaves.len() - 1);
        }
        Commands::Inspect { allowlist } => {
            let raw = fs::read_to_string(&allowlist)?;
            let af: merkle::AllowlistFile = serde_json::from_str(&raw)?;
            let leaves: Vec<[u8; 32]> = af
                .leaf_hashes
                .iter()
                .map(|h| merkle::decode_hex_32(h))
                .collect::<Result<Vec<_>, _>>()?;
            let (computed_root, _) = merkle::build_merkle_tree(&leaves)?;
            let declared_root = merkle::decode_hex_32(&af.root)?;
            if computed_root != declared_root {
                return Err("Declared root does not match computed tree root!".into());
            }
            println!("✅ Valid allowlist ({} leaves)", leaves.len());
            println!("🌲 Root (hex): {}", hex::encode(computed_root));
            println!("🌲 Root ([u8; 32]): {:?}", computed_root);
        }
    }

    Ok(())
}
