mod identity;
mod merkle;
mod protocol;

use clap::Parser;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use futures::StreamExt;
use libp2p::{
    gossipsub, noise,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, SwarmBuilder,
};
use methods::{METHOD_ELF, METHOD_ID};
#[cfg(feature = "prove")]
use risc0_zkvm::{default_prover, ExecutorEnv};
use std::collections::{hash_map::DefaultHasher, HashMap};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{self, AsyncBufReadExt, BufReader};
use tokio::sync::{mpsc, Semaphore};
use tracing::{error, info, warn};

use crate::identity::{
    compute_init_transcript, compute_resp_transcript, derive_session_keys, verify_hybrid,
    NodeIdentity, PeerSession, PendingInitiation, MLDSA_PK_LEN, MLDSA_SIG_LEN, MLKEM_CT_LEN,
    MLKEM_EK_LEN,
};
use crate::protocol::{
    wire_decode, wire_encode, AuthPayload, NetworkPayload, PqcCiphertextShare, PqcPublicKeyShare,
    SecureMessage, MAX_CHAT_CIPHERTEXT_BYTES, MAX_ED25519_SIG_BYTES, MAX_WIRE_PAYLOAD_BYTES,
};

const DEFAULT_ROOT_REFRESH_SECS: u64 = 30;
const AUTH_COOLDOWN_SECS: u64 = 10;
const INVALID_AUTH_PENALTY_SECS: u64 = 30;
const MAX_CONCURRENT_STARK_VERIFICATIONS: usize = 2;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long, help = "Multiaddr of a peer to dial, e.g. /ip4/127.0.0.1/tcp/50001")]
    dial: Option<String>,
    #[arg(short, long, help = "Port to listen on (defaults to 0 for OS-assigned port)")]
    port: Option<u16>,
    #[arg(long, help = "Path to persistent hybrid identity JSON (optional; defaults to ephemeral)")]
    identity_file: Option<PathBuf>,
    #[arg(long, help = "Path to member Merkle witness JSON (or set DECOMM_WITNESS_PATH)")]
    witness: Option<PathBuf>,
    #[arg(long, help = "Path to allowlist JSON (or set DECOMM_ALLOWLIST_PATH)")]
    allowlist: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// libp2p network behaviour
// ---------------------------------------------------------------------------

#[derive(NetworkBehaviour)]
struct ChatBehaviour {
    gossipsub: gossipsub::Behaviour,
}

// ---------------------------------------------------------------------------
// Peer admission, rate limiting, and async verification types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct AuthorizedPeer {
    admitted_root: [u8; 32],
    mldsa_pk_hash: [u8; 32],
}

#[derive(Clone, Debug)]
struct AuthRateState {
    last_attempt: Instant,
    cooldown: Duration,
    failures: u32,
}

struct VerifiedAuthOutput {
    auth_source: String,
    result: Result<(String, [u8; 32], String, [u8; 32]), String>,
}

/// Apply exponential cooldown backoff after a failed or stale ZK authentication attempt.
fn record_auth_failure(peer_auth_rate: &mut HashMap<String, AuthRateState>, peer_id: String) {
    let entry = peer_auth_rate.entry(peer_id).or_insert(AuthRateState {
        last_attempt: Instant::now(),
        cooldown: Duration::from_secs(AUTH_COOLDOWN_SECS),
        failures: 0,
    });
    entry.failures = entry.failures.saturating_add(1);
    entry.last_attempt = Instant::now();
    let backoff_secs = INVALID_AUTH_PENALTY_SECS.saturating_mul(1u64 << entry.failures.min(4));
    entry.cooldown = Duration::from_secs(backoff_secs);
}

// ---------------------------------------------------------------------------
// Background ZK prover task
// ---------------------------------------------------------------------------

fn spawn_zk_auth_task(
    tx: mpsc::UnboundedSender<AuthPayload>,
    topic_name: String,
    my_peer_id: String,
    my_mldsa_pk_hash: [u8; 32],
    member_secret: String,
    witness_override: Option<PathBuf>,
    allowlist_override: Option<PathBuf>,
    anchored_root_cache: Arc<std::sync::Mutex<Option<[u8; 32]>>>,
) {
    tokio::spawn(async move {
        println!("⏳ Background Prover: Fetching fresh Solana state & generating ZK Visa...");

        let root = {
            let fetch_result =
                tokio::task::spawn_blocking(crate::merkle::fetch_onchain_root).await;
            match fetch_result {
                Ok(Ok(fresh_root)) => {
                    *anchored_root_cache.lock().unwrap() = Some(fresh_root);
                    fresh_root
                }
                Ok(Err(e)) => {
                    warn!("⚠️  Solana fetch failed in prover: {e}");
                    match *anchored_root_cache.lock().unwrap() {
                        Some(cached) => {
                            warn!("⚠️  Using cached anchored root for ZK proof.");
                            cached
                        }
                        None => {
                            error!("❌ No cached root available. Cannot generate ZK proof.");
                            return;
                        }
                    }
                }
                Err(e) => {
                    error!("❌ spawn_blocking panicked during Solana fetch: {e}");
                    return;
                }
            }
        };

        let display_id = my_peer_id.clone();
        let receipt_result = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let (path, indices) = crate::merkle::load_merkle_witness(
                &member_secret,
                &root,
                witness_override.as_deref(),
                allowlist_override.as_deref(),
            )?;

            // Input order must match methods/guest/src/main.rs env::read() sequence:
            //   1. topic            (public  — committed to journal)
            //   2. root             (public  — committed to journal)
            //   3. sender_peer_id   (public  — committed to journal)
            //   4. mldsa_pk_hash    (public  — committed to journal, binds ML-DSA-65 auth key)
            //   5. member_secret    (private — never leaves the VM)
            //   6. merkle_path      (private)
            //   7. path_indices     (private)
            #[cfg(feature = "prove")]
            {
                let env = ExecutorEnv::builder()
                    .write(&topic_name)
                    .map_err(|e| format!("Failed to write topic: {e}"))?
                    .write(&root)
                    .map_err(|e| format!("Failed to write root: {e}"))?
                    .write(&my_peer_id)
                    .map_err(|e| format!("Failed to write peer_id: {e}"))?
                    .write(&my_mldsa_pk_hash)
                    .map_err(|e| format!("Failed to write mldsa_pk_hash: {e}"))?
                    .write(&member_secret)
                    .map_err(|e| format!("Failed to write secret: {e}"))?
                    .write(&path)
                    .map_err(|e| format!("Failed to write path: {e}"))?
                    .write(&indices)
                    .map_err(|e| format!("Failed to write indices: {e}"))?
                    .build()
                    .map_err(|e| format!("ExecutorEnv build failed: {e}"))?;

                let prover = default_prover();
                let receipt = prover
                    .prove(env, METHOD_ELF)
                    .map_err(|e| format!("STARK proving failed: {e}"))?
                    .receipt;
                Ok(receipt)
            }
            #[cfg(not(feature = "prove"))]
            {
                let _ = (topic_name, my_peer_id, my_mldsa_pk_hash, path, indices, METHOD_ELF);
                Err("Built in verifier-only mode (--no-default-features): STARK proving is disabled.".to_string())
            }
        })
        .await;

        match receipt_result {
            Ok(Ok(receipt)) => {
                println!("✅ Background Prover: ZK Visa generated successfully.");
                let auth = AuthPayload {
                    display_peer_id: display_id,
                    zkp_receipt: receipt,
                };
                if tx.send(auth).is_err() {
                    error!("❌ Failed to deliver ZK receipt to main loop (channel closed).");
                }
            }
            Ok(Err(e)) => {
                error!("❌ ZK proof generation failed: {e}");
                println!(
                    "❌ ZK Visa generation failed — this node cannot authorize. \
                     Check DECOMM_MEMBER_SECRET, witness/allowlist, and Solana connectivity."
                );
            }
            Err(e) => {
                error!("❌ spawn_blocking task panicked: {e}");
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Background bounded STARK verifier task (non-blocking for main swarm loop)
// ---------------------------------------------------------------------------

fn spawn_stark_verify_task(
    auth_source: String,
    auth: AuthPayload,
    verify_tx: mpsc::UnboundedSender<VerifiedAuthOutput>,
    semaphore: Arc<Semaphore>,
) {
    tokio::spawn(async move {
        let permit = match semaphore.try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!("⚠️  STARK verification concurrency limit reached; dropping proof from {auth_source}");
                return;
            }
        };

        let source_clone = auth_source.clone();
        let verify_res = tokio::task::spawn_blocking(move || -> Result<(String, [u8; 32], String, [u8; 32]), String> {
            let _permit = permit;
            auth.zkp_receipt
                .verify(METHOD_ID)
                .map_err(|e| format!("Invalid STARK proof: {e}"))?;

            let decoded: (String, [u8; 32], String, [u8; 32]) = auth
                .zkp_receipt
                .journal
                .decode()
                .map_err(|e| format!("Failed to decode ZK journal: {e}"))?;
            Ok(decoded)
        })
        .await;

        let result = match verify_res {
            Ok(inner) => inner,
            Err(e) => Err(format!("Verification task panicked: {e}")),
        };

        let _ = verify_tx.send(VerifiedAuthOutput {
            auth_source: source_clone,
            result,
        });
    });
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    // 1. Load required member secret (fails closed if unset/empty).
    let member_secret = match crate::merkle::get_member_secret() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("❌ {e}");
            std::process::exit(1);
        }
    };

    // 2. Initialize hybrid Ed25519 + ML-DSA-65 identity.
    let identity_path = args.identity_file.or_else(|| {
        std::env::var("DECOMM_IDENTITY_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });
    let mut node_identity = match NodeIdentity::load_or_generate(identity_path.as_deref()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("❌ Identity initialization failed: {e}");
            std::process::exit(1);
        }
    };

    // 3. Fetch & owner-verify on-chain Merkle root from Solana.
    println!("📡 Fetching Genesis State from Solana Devnet...");
    let initial_root = match crate::merkle::fetch_onchain_root() {
        Ok(root) => {
            *node_identity.anchored_root.lock().unwrap() = Some(root);
            println!("✅ Anchored Merkle root from Solana Devnet (owner-verified).");
            root
        }
        Err(e) => {
            error!("❌ Critical: Failed to sync genesis state: {e}");
            return Err(e.into());
        }
    };

    // 4. Verify local Merkle witness/allowlist matches the anchored root at startup.
    if let Err(e) = crate::merkle::load_merkle_witness(
        &member_secret,
        &initial_root,
        args.witness.as_deref(),
        args.allowlist.as_deref(),
    ) {
        eprintln!("❌ Startup Merkle witness check failed:\n{e}");
        std::process::exit(1);
    }
    println!("✅ Verified local Merkle witness against anchored root.");

    // 5. Configure libp2p GossipSub with tight 512 KiB max transmit size.
    let message_id_fn = |message: &gossipsub::Message| {
        let mut s = DefaultHasher::new();
        message.source.hash(&mut s);
        message.sequence_number.hash(&mut s);
        message.data.hash(&mut s);
        gossipsub::MessageId::from(s.finish().to_string())
    };

    let gossipsub_config = gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(10))
        .validation_mode(gossipsub::ValidationMode::Strict)
        .message_id_fn(message_id_fn)
        .max_transmit_size(MAX_WIRE_PAYLOAD_BYTES)
        .build()
        .expect("Valid gossipsub config");

    let gossipsub = gossipsub::Behaviour::new(
        gossipsub::MessageAuthenticity::Signed(node_identity.p2p_keypair.clone()),
        gossipsub_config,
    )
    .expect("Correct gossipsub config");

    let behaviour = ChatBehaviour { gossipsub };
    let mut swarm = SwarmBuilder::with_existing_identity(node_identity.p2p_keypair.clone())
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)?
        .with_behaviour(|_| behaviour)?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();

    let topic_name = "alterblock-global";
    let topic = gossipsub::IdentTopic::new(topic_name);
    swarm.behaviour_mut().gossipsub.subscribe(&topic)?;
    let listen_port = args.port.unwrap_or(0);
    swarm.listen_on(format!("/ip4/0.0.0.0/tcp/{listen_port}").parse()?)?;

    if let Some(to_dial) = args.dial {
        let addr: Multiaddr = to_dial.parse()?;
        info!("Dialing peer at {addr}");
        swarm.dial(addr)?;
    }

    let (auth_tx, mut auth_rx) = mpsc::unbounded_channel::<AuthPayload>();
    let (verify_tx, mut verify_rx) = mpsc::unbounded_channel::<VerifiedAuthOutput>();
    let verify_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STARK_VERIFICATIONS));

    // Per-peer authorization map storing `(admitted_root, mldsa_pk_hash)`.
    let mut authorized_peers: HashMap<String, AuthorizedPeer> = HashMap::new();
    let mut peer_auth_rate: HashMap<String, AuthRateState> = HashMap::new();
    // Sessions awaiting re-authorization after a root rotation are purged once their grace deadline passes.
    let mut pending_reauth_deadlines: HashMap<String, Instant> = HashMap::new();

    // Periodic root refresh ticker for revocation enforcement.
    let refresh_secs = std::env::var("DECOMM_ROOT_REFRESH_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_ROOT_REFRESH_SECS);
    let session_reauth_grace = Duration::from_secs(refresh_secs.saturating_mul(2));
    let mut root_refresh_interval = tokio::time::interval(Duration::from_secs(refresh_secs));
    root_refresh_interval.tick().await; // skip immediate initial tick

    let apply_root_rotation = |fresh_root: [u8; 32],
                               authorized_peers: &mut HashMap<String, AuthorizedPeer>,
                               pending_reauth_deadlines: &mut HashMap<String, Instant>| {
        warn!(
            "🔄 On-chain Merkle root rotated to {}! Evicting peers admitted under prior root.",
            hex::encode(&fresh_root[..8])
        );
        *node_identity.anchored_root.lock().unwrap() = Some(fresh_root);

        let now = Instant::now();
        let sessions = node_identity.sessions.lock().unwrap();
        authorized_peers.retain(|peer_id, auth| {
            if auth.admitted_root != fresh_root {
                if sessions.contains_key(peer_id) {
                    pending_reauth_deadlines
                        .entry(peer_id.clone())
                        .or_insert_with(|| now + session_reauth_grace);
                }
                warn!("🚫 Revoked authorization for peer {peer_id} after root rotation (awaiting fresh ZK Visa).");
                false
            } else {
                true
            }
        });
        drop(sessions);

        spawn_zk_auth_task(
            auth_tx.clone(),
            topic_name.to_string(),
            node_identity.peer_id.to_string(),
            node_identity.pqc_sig_pk_hash,
            member_secret.clone(),
            args.witness.clone(),
            args.allowlist.clone(),
            node_identity.anchored_root.clone(),
        );
    };

    let mut stdin = BufReader::new(io::stdin()).lines();
    println!("💬 Secure Network Booting... Waiting for Hybrid PQC & ZK Handshake before allowing chat.");

    loop {
        tokio::select! {
            // ------------------------------------------------------------------
            // Periodic Solana root refresh -> revoke stale peers on rotation
            // ------------------------------------------------------------------
            _ = root_refresh_interval.tick() => {
                let now = Instant::now();
                let mut expired = Vec::new();
                pending_reauth_deadlines.retain(|peer_id, deadline| {
                    if authorized_peers.contains_key(peer_id) {
                        false
                    } else if now >= *deadline {
                        expired.push(peer_id.clone());
                        false
                    } else {
                        true
                    }
                });
                if !expired.is_empty() {
                    let mut sessions = node_identity.sessions.lock().unwrap();
                    for pid in &expired {
                        if sessions.remove(pid).is_some() {
                            warn!("🧹 Purged un-renewed hybrid session keys for revoked peer {pid}.");
                        }
                    }
                }

                let fetch_res = tokio::task::spawn_blocking(crate::merkle::fetch_onchain_root).await;
                if let Ok(Ok(fresh_root)) = fetch_res {
                    let prev_root = *node_identity.anchored_root.lock().unwrap();
                    if prev_root != Some(fresh_root) {
                        apply_root_rotation(
                            fresh_root,
                            &mut authorized_peers,
                            &mut pending_reauth_deadlines,
                        );
                    }
                }
            }

            // ------------------------------------------------------------------
            // Stdin: outgoing encrypted chat (per-peer directional key & seq)
            // ------------------------------------------------------------------
            Ok(Some(line)) = stdin.next_line() => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let current_root = match *node_identity.anchored_root.lock().unwrap() {
                    Some(r) => r,
                    None => {
                        println!("⚠️  No anchored root available.");
                        continue;
                    }
                };

                let my_id = node_identity.peer_id.to_string();
                let mut outgoing_packets: Vec<Vec<u8>> = Vec::new();

                {
                    let mut sessions = node_identity.sessions.lock().unwrap();
                    for (peer_id, session) in sessions.iter_mut() {
                        let is_valid_auth = authorized_peers
                            .get(peer_id)
                            .map(|a| a.admitted_root == current_root && a.mldsa_pk_hash == session.peer_mldsa_pk_hash)
                            .unwrap_or(false);
                        if !is_valid_auth {
                            continue;
                        }

                        session.send_seq = session.send_seq.saturating_add(1);
                        match SecureMessage::encrypt(
                            trimmed,
                            &session.tx_key,
                            &my_id,
                            &session.session_id,
                            session.is_initiator,
                            session.send_seq,
                        ) {
                            Ok(secure_msg) => {
                                match wire_encode(&NetworkPayload::EncryptedChat(secure_msg)) {
                                    Ok(bytes) => outgoing_packets.push(bytes),
                                    Err(e) => error!("❌ Wire serialization failed: {e}"),
                                }
                            }
                            Err(e) => error!("❌ Encryption failed for {peer_id}: {e}"),
                        }
                    }
                }

                if outgoing_packets.is_empty() {
                    println!("⚠️  Cannot send: no authorized peer with an established hybrid PQC session yet.");
                } else {
                    for bytes in outgoing_packets {
                        if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic.clone(), bytes) {
                            error!("❌ Failed to publish message: {e:?}");
                        }
                    }
                }
            }

            // ------------------------------------------------------------------
            // Internal: ZK receipt generated -> broadcast it
            // ------------------------------------------------------------------
            Some(auth_payload) = auth_rx.recv() => {
                match wire_encode(&NetworkPayload::Auth(auth_payload)) {
                    Ok(bytes) => {
                        if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic.clone(), bytes) {
                            error!("❌ Failed to broadcast ZK Visa: {e:?}");
                        } else {
                            println!("📤 Broadcasted ZK Visa to the mesh network.");
                        }
                    }
                    Err(e) => error!("❌ Failed to serialize ZK Visa: {e}"),
                }
            }

            // ------------------------------------------------------------------
            // Internal: Async STARK verification result
            // ------------------------------------------------------------------
            Some(verified) = verify_rx.recv() => {
                let auth_source = verified.auth_source;
                match verified.result {
                    Err(e) => {
                        error!("🚨 SEC-FAULT: STARK verification failed for {auth_source}: {e}");
                        record_auth_failure(&mut peer_auth_rate, auth_source);
                    }
                    Ok((journal_topic, journal_root, journal_peer_id, journal_mldsa_hash)) => {
                        if journal_topic != topic_name {
                            error!("🚨 SEC-FAULT: Proof valid but for wrong topic '{journal_topic}'.");
                            continue;
                        }

                        let current_root = match *node_identity.anchored_root.lock().unwrap() {
                            Some(r) => r,
                            None => {
                                error!("🚨 SEC-FAULT: No anchored root available.");
                                continue;
                            }
                        };

                        if journal_root != current_root {
                            // A peer may have observed an on-chain root rotation before our periodic ticker fired.
                            let synced_root = match tokio::task::spawn_blocking(crate::merkle::fetch_onchain_root).await {
                                Ok(Ok(fresh_root)) if fresh_root != current_root => {
                                    apply_root_rotation(
                                        fresh_root,
                                        &mut authorized_peers,
                                        &mut pending_reauth_deadlines,
                                    );
                                    fresh_root
                                }
                                _ => current_root,
                            };
                            if journal_root != synced_root {
                                error!("🚨 SEC-FAULT: Stale/forged credential — root mismatch for {auth_source}.");
                                record_auth_failure(&mut peer_auth_rate, auth_source);
                                continue;
                            }
                        }

                        if journal_peer_id != auth_source {
                            error!(
                                "🚨 SEC-FAULT: Journal peer_id '{journal_peer_id}' != authenticated \
                                 GossipSub source '{auth_source}'. Dropping replay attempt."
                            );
                            continue;
                        }

                        // Bind STARK journal ML-DSA-65 key hash to the peer's verified KEM session.
                        let session_info = node_identity
                            .sessions
                            .lock()
                            .unwrap()
                            .get(&auth_source)
                            .map(|s| (s.peer_mldsa_pk_hash, s.transcript_hash));

                        let active_root = *node_identity.anchored_root.lock().unwrap();
                        match (session_info, active_root) {
                            (Some((session_pk_hash, transcript_hash)), Some(admitted_root))
                                if session_pk_hash == journal_mldsa_hash =>
                            {
                                println!(
                                    "✅ ZK Visa accepted! Peer {auth_source} is hybrid-PQC & ZK authorized (transcript {}).",
                                    hex::encode(&transcript_hash[..4])
                                );
                                authorized_peers.insert(
                                    auth_source.clone(),
                                    AuthorizedPeer {
                                        admitted_root,
                                        mldsa_pk_hash: journal_mldsa_hash,
                                    },
                                );
                                pending_reauth_deadlines.remove(&auth_source);
                                peer_auth_rate.remove(&auth_source);
                            }
                            (Some(_), _) => {
                                error!(
                                    "🚨 SEC-FAULT: ZK Visa ML-DSA-65 key hash does not match KEM handshake \
                                     key for {auth_source}! Possible key-substitution MITM — purging session."
                                );
                                node_identity.sessions.lock().unwrap().remove(&auth_source);
                                authorized_peers.remove(&auth_source);
                                pending_reauth_deadlines.remove(&auth_source);
                            }
                            (None, _) => {
                                warn!(
                                    "⚠️  ZK Visa from {auth_source} arrived without an active hybrid KEM session; ignoring."
                                );
                            }
                        }
                    }
                }
            }

            // ------------------------------------------------------------------
            // libp2p swarm events
            // ------------------------------------------------------------------
            event = swarm.select_next_some() => match event {

                SwarmEvent::NewListenAddr { address, .. } => {
                    println!("📡 Node listening on: {address}");
                    info!("Node listening on: {address}");
                }

                SwarmEvent::ConnectionEstablished { peer_id, .. } =>
                    info!("✅ TCP Connection established with: {peer_id}"),

                SwarmEvent::Behaviour(ChatBehaviourEvent::Gossipsub(
                    gossipsub::Event::Subscribed { peer_id, topic: subscribed_topic },
                )) => {
                    if subscribed_topic.as_str() == topic_name {
                        let my_id = node_identity.peer_id.to_string();
                        let their_id = peer_id.to_string();

                        if my_id > their_id {
                            println!("🔗 Mesh linked with {their_id}! I am KEM Initiator (ML-KEM-1024 + Ed25519/ML-DSA-65)...");
                            let (ek, dk) = match ml_kem_1024::KG::try_keygen() {
                                Ok(pair) => pair,
                                Err(e) => {
                                    error!("❌ ML-KEM-1024 keygen failed: {e}");
                                    continue;
                                }
                            };
                            let ek_bytes = ek.into_bytes().to_vec();
                            let transcript_0 = compute_init_transcript(
                                &my_id,
                                &their_id,
                                &node_identity.pqc_sig_pk_bytes,
                                &ek_bytes,
                            );

                            let (ed_sig, mldsa_sig) = match node_identity.sign_hybrid(&ek_bytes, &transcript_0) {
                                Ok(sigs) => sigs,
                                Err(e) => {
                                    error!("❌ Hybrid signature failed: {e}");
                                    continue;
                                }
                            };

                            node_identity.pending_initiations.insert(
                                their_id.clone(),
                                PendingInitiation {
                                    transcript_0,
                                    kem_dk: dk,
                                },
                            );

                            let pub_share = PqcPublicKeyShare {
                                peer_id: my_id,
                                target_peer_id: their_id,
                                mldsa_pk_bytes: node_identity.pqc_sig_pk_bytes.clone(),
                                kem_ek_bytes: ek_bytes,
                                transcript_hash: transcript_0,
                                ed25519_sig: ed_sig,
                                mldsa_sig,
                            };
                            match wire_encode(&NetworkPayload::PublicKeyShare(pub_share)) {
                                Ok(bytes) => {
                                    if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic.clone(), bytes) {
                                        error!("❌ Failed to publish PublicKeyShare: {e:?}");
                                    }
                                }
                                Err(e) => error!("❌ Failed to serialize PublicKeyShare: {e}"),
                            }
                        } else {
                            println!("🔗 Mesh linked with {their_id}! I am KEM Responder. Waiting for signed ML-KEM-1024 share...");
                        }
                    }
                }

                SwarmEvent::Behaviour(ChatBehaviourEvent::Gossipsub(
                    gossipsub::Event::Message { propagation_source, message, .. },
                )) => {
                    let auth_source: String = match message.source {
                        Some(src) => src.to_string(),
                        None => {
                            warn!("⚠️  Dropped unsigned message from {propagation_source}");
                            continue;
                        }
                    };

                    if auth_source == node_identity.peer_id.to_string() {
                        continue;
                    }

                    match wire_decode(&message.data) {
                        // ----------------------------------------------------------
                        // KEM step 1: Initiator's hybrid-signed ML-KEM-1024 key
                        // ----------------------------------------------------------
                        Ok(NetworkPayload::PublicKeyShare(share)) => {
                            if share.target_peer_id != node_identity.peer_id.to_string() {
                                continue;
                            }
                            if share.peer_id != auth_source {
                                error!(
                                    "🚨 SEC-FAULT: PublicKeyShare peer_id '{}' != authenticated source '{auth_source}'.",
                                    share.peer_id
                                );
                                continue;
                            }
                            if share.kem_ek_bytes.len() != MLKEM_EK_LEN
                                || share.mldsa_pk_bytes.len() != MLDSA_PK_LEN
                                || share.mldsa_sig.len() != MLDSA_SIG_LEN
                                || share.ed25519_sig.len() > MAX_ED25519_SIG_BYTES
                            {
                                error!("🚨 SEC-FAULT: Invalid KEM/signature field lengths from {auth_source}.");
                                continue;
                            }

                            let initiator_id = share.peer_id.clone();
                            let my_id = node_identity.peer_id.to_string();

                            let expected_t0 = compute_init_transcript(
                                &initiator_id,
                                &my_id,
                                &share.mldsa_pk_bytes,
                                &share.kem_ek_bytes,
                            );
                            if share.transcript_hash != expected_t0 {
                                error!("🚨 SEC-FAULT: Transcript mismatch in PublicKeyShare from {initiator_id}.");
                                continue;
                            }

                            let peer_mldsa_pk_hash = match verify_hybrid(
                                &initiator_id,
                                &share.mldsa_pk_bytes,
                                &share.kem_ek_bytes,
                                &share.transcript_hash,
                                &share.ed25519_sig,
                                &share.mldsa_sig,
                            ) {
                                Ok(h) => h,
                                Err(e) => {
                                    error!("🚨 SEC-FAULT: Hybrid auth failed on PublicKeyShare from {initiator_id}: {e}");
                                    continue;
                                }
                            };

                            println!("🔄 Verified hybrid-signed ML-KEM-1024 PK from {initiator_id}. Encapsulating...");
                            let ek_arr: [u8; MLKEM_EK_LEN] = share.kem_ek_bytes.try_into().unwrap();
                            let ek = match ml_kem_1024::EncapsKey::try_from_bytes(ek_arr) {
                                Ok(ek) => ek,
                                Err(e) => {
                                    error!("❌ Invalid ML-KEM-1024 EncapsKey from {initiator_id}: {e}");
                                    continue;
                                }
                            };
                            let (ssk, ct) = match ek.try_encaps() {
                                Ok(res) => res,
                                Err(e) => {
                                    error!("❌ ML-KEM-1024 encapsulation failed: {e}");
                                    continue;
                                }
                            };
                            let ct_bytes = ct.into_bytes().to_vec();
                            let transcript_1 = compute_resp_transcript(
                                &share.transcript_hash,
                                &my_id,
                                &initiator_id,
                                &node_identity.pqc_sig_pk_bytes,
                                &ct_bytes,
                            );

                            let ss_bytes = ssk.into_bytes();
                            let (session_id, i2r_key, r2i_key) = derive_session_keys(&ss_bytes, &transcript_1);

                            // Clear any prior authorization until fresh ZK Visa completes for this session.
                            authorized_peers.remove(&initiator_id);
                            node_identity.sessions.lock().unwrap().insert(
                                initiator_id.clone(),
                                PeerSession {
                                    session_id,
                                    tx_key: r2i_key,
                                    rx_key: i2r_key,
                                    is_initiator: false,
                                    send_seq: 0,
                                    last_recv_seq: 0,
                                    peer_mldsa_pk_hash,
                                    transcript_hash: transcript_1,
                                },
                            );

                            let (ed_sig, mldsa_sig) = match node_identity.sign_hybrid(&ct_bytes, &transcript_1) {
                                Ok(sigs) => sigs,
                                Err(e) => {
                                    error!("❌ Hybrid signature failed on CiphertextShare: {e}");
                                    continue;
                                }
                            };

                            let ct_share = PqcCiphertextShare {
                                sender_peer_id: my_id.clone(),
                                target_peer_id: initiator_id,
                                mldsa_pk_bytes: node_identity.pqc_sig_pk_bytes.clone(),
                                ciphertext_bytes: ct_bytes,
                                transcript_hash: transcript_1,
                                ed25519_sig: ed_sig,
                                mldsa_sig,
                            };
                            match wire_encode(&NetworkPayload::CiphertextShare(ct_share)) {
                                Ok(bytes) => {
                                    if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic.clone(), bytes) {
                                        error!("❌ Failed to publish CiphertextShare: {e:?}");
                                    }
                                }
                                Err(e) => error!("❌ Failed to serialize CiphertextShare: {e}"),
                            }

                            spawn_zk_auth_task(
                                auth_tx.clone(),
                                topic_name.to_string(),
                                my_id,
                                node_identity.pqc_sig_pk_hash,
                                member_secret.clone(),
                                args.witness.clone(),
                                args.allowlist.clone(),
                                node_identity.anchored_root.clone(),
                            );
                        }

                        // ----------------------------------------------------------
                        // KEM step 2: Responder's hybrid-signed ML-KEM-1024 ciphertext
                        // ----------------------------------------------------------
                        Ok(NetworkPayload::CiphertextShare(share)) => {
                            let my_id = node_identity.peer_id.to_string();
                            if share.target_peer_id != my_id {
                                continue;
                            }
                            if share.sender_peer_id != auth_source {
                                error!(
                                    "🚨 SEC-FAULT: CiphertextShare sender '{}' != authenticated source '{auth_source}'.",
                                    share.sender_peer_id
                                );
                                continue;
                            }
                            if share.ciphertext_bytes.len() != MLKEM_CT_LEN
                                || share.mldsa_pk_bytes.len() != MLDSA_PK_LEN
                                || share.mldsa_sig.len() != MLDSA_SIG_LEN
                                || share.ed25519_sig.len() > MAX_ED25519_SIG_BYTES
                            {
                                error!("🚨 SEC-FAULT: Invalid ciphertext/signature lengths from {auth_source}.");
                                continue;
                            }

                            let responder_id = share.sender_peer_id.clone();
                            let expected_t0 = match node_identity.pending_initiations.get(&responder_id) {
                                Some(p) => p.transcript_0,
                                None => {
                                    warn!("⚠️  Unexpected CiphertextShare from {responder_id} with no pending initiation.");
                                    continue;
                                }
                            };

                            let expected_t1 = compute_resp_transcript(
                                &expected_t0,
                                &responder_id,
                                &my_id,
                                &share.mldsa_pk_bytes,
                                &share.ciphertext_bytes,
                            );
                            if share.transcript_hash != expected_t1 {
                                error!("🚨 SEC-FAULT: Transcript mismatch in CiphertextShare from {responder_id}.");
                                continue;
                            }

                            let peer_mldsa_pk_hash = match verify_hybrid(
                                &responder_id,
                                &share.mldsa_pk_bytes,
                                &share.ciphertext_bytes,
                                &share.transcript_hash,
                                &share.ed25519_sig,
                                &share.mldsa_sig,
                            ) {
                                Ok(h) => h,
                                Err(e) => {
                                    error!("🚨 SEC-FAULT: Hybrid auth failed on CiphertextShare from {responder_id}: {e}");
                                    continue;
                                }
                            };

                            // Remove pending KEM secret key only after transcript & hybrid auth succeed.
                            let pending = node_identity
                                .pending_initiations
                                .remove(&responder_id)
                                .expect("pending initiation checked above");

                            println!("🔄 Verified hybrid-signed ML-KEM-1024 Ciphertext from {responder_id}. Decapsulating...");
                            let ct_arr: [u8; MLKEM_CT_LEN] = share.ciphertext_bytes.try_into().unwrap();
                            let ct = match ml_kem_1024::CipherText::try_from_bytes(ct_arr) {
                                Ok(ct) => ct,
                                Err(e) => {
                                    error!("❌ Malformed ML-KEM-1024 ciphertext from {responder_id}: {e}");
                                    continue;
                                }
                            };
                            let ssk = match pending.kem_dk.try_decaps(&ct) {
                                Ok(ss) => ss,
                                Err(e) => {
                                    error!("❌ ML-KEM-1024 decapsulation failed: {e}");
                                    continue;
                                }
                            };

                            let ss_bytes = ssk.into_bytes();
                            let (session_id, i2r_key, r2i_key) = derive_session_keys(&ss_bytes, &share.transcript_hash);

                            authorized_peers.remove(&responder_id);
                            node_identity.sessions.lock().unwrap().insert(
                                responder_id.clone(),
                                PeerSession {
                                    session_id,
                                    tx_key: i2r_key,
                                    rx_key: r2i_key,
                                    is_initiator: true,
                                    send_seq: 0,
                                    last_recv_seq: 0,
                                    peer_mldsa_pk_hash,
                                    transcript_hash: share.transcript_hash,
                                },
                            );

                            spawn_zk_auth_task(
                                auth_tx.clone(),
                                topic_name.to_string(),
                                my_id,
                                node_identity.pqc_sig_pk_hash,
                                member_secret.clone(),
                                args.witness.clone(),
                                args.allowlist.clone(),
                                node_identity.anchored_root.clone(),
                            );
                        }

                        // ----------------------------------------------------------
                        // ZK receipt: rate-limit & verify off the main event loop
                        // ----------------------------------------------------------
                        Ok(NetworkPayload::Auth(auth)) => {
                            let current_root = *node_identity.anchored_root.lock().unwrap();
                            if let (Some(cur_root), Some(existing)) = (current_root, authorized_peers.get(&auth_source)) {
                                if existing.admitted_root == cur_root {
                                    continue;
                                }
                            }

                            let now = Instant::now();
                            let prev_failures = if let Some(rate) = peer_auth_rate.get(&auth_source) {
                                if now.duration_since(rate.last_attempt) < rate.cooldown {
                                    warn!("⚠️  Rate-limited AuthPayload from {auth_source}");
                                    continue;
                                }
                                rate.failures
                            } else {
                                0
                            };
                            peer_auth_rate.insert(
                                auth_source.clone(),
                                AuthRateState {
                                    last_attempt: now,
                                    cooldown: Duration::from_secs(AUTH_COOLDOWN_SECS),
                                    failures: prev_failures,
                                },
                            );

                            println!(
                                "🔄 Received ZK Visa from {} ({}). Verifying STARK proof...",
                                auth.display_peer_id, auth_source
                            );
                            spawn_stark_verify_task(
                                auth_source,
                                auth,
                                verify_tx.clone(),
                                verify_semaphore.clone(),
                            );
                        }

                        // ----------------------------------------------------------
                        // Encrypted chat message
                        // ----------------------------------------------------------
                        Ok(NetworkPayload::EncryptedChat(secure_msg)) => {
                            let sender_id = auth_source;
                            if secure_msg.ciphertext.len() > MAX_CHAT_CIPHERTEXT_BYTES {
                                warn!("⚠️  Oversized chat ciphertext from {sender_id} — dropped.");
                                continue;
                            }

                            let current_root = match *node_identity.anchored_root.lock().unwrap() {
                                Some(r) => r,
                                None => continue,
                            };

                            let valid_auth = authorized_peers
                                .get(&sender_id)
                                .map(|a| a.admitted_root == current_root)
                                .unwrap_or(false);
                            if !valid_auth {
                                error!("🚨 Access Denied: Chat from unauthorized/revoked peer {sender_id}.");
                                continue;
                            }

                            let mut sessions = node_identity.sessions.lock().unwrap();
                            match sessions.get_mut(&sender_id) {
                                Some(session) => {
                                    if secure_msg.session_id != session.session_id {
                                        warn!("⚠️  Dropped chat from {sender_id}: session_id mismatch.");
                                        continue;
                                    }
                                    if secure_msg.seq <= session.last_recv_seq {
                                        warn!(
                                            "⚠️  Dropped replayed message from {sender_id}: seq {} <= {}.",
                                            secure_msg.seq, session.last_recv_seq
                                        );
                                        continue;
                                    }
                                    let sender_is_initiator = !session.is_initiator;
                                    match secure_msg.decrypt(
                                        &session.rx_key,
                                        &sender_id,
                                        &session.session_id,
                                        sender_is_initiator,
                                    ) {
                                        Ok(plaintext) => {
                                            // Advance sequence state ONLY after AEAD authentication passes.
                                            session.last_recv_seq = secure_msg.seq;
                                            println!(
                                                "\n[🔒 Hybrid-PQC & ZK E2EE | {}]: {}",
                                                sender_id, plaintext
                                            );
                                        }
                                        Err(e) => error!("🚨 Decryption failed from {sender_id}: {e}"),
                                    }
                                }
                                None => {
                                    warn!("⚠️  Peer {sender_id} has no active session key.");
                                }
                            }
                        }

                        Err(e) => {
                            error!("🚨 Dropped malformed/oversized payload from {propagation_source}: {e}");
                        }
                    }
                }

                _ => {}
            }
        }
    }
}
