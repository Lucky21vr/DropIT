//! DropIT headless CLI for offline LAN discovery, receiving, sending, and resuming files.
//!
//! Original DropIT code (Apache License 2.0).

use clap::{Parser, Subcommand};
use dropit_core::{
    default_data_dir, default_download_dir, load_or_create_identity, send_files_resumable,
    SendRequest,
};
use dropit_discovery::{start_multicast, InterfaceFilter, MulticastConfig, MulticastDevice, MulticastEvent};
use dropit_network::{start_server, IncomingApproval, IncomingRequestEvent, ServerConfig};
use dropit_protocol::{
    DeviceType, ProtocolType, TransferState, DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_GROUP_V6,
    DEFAULT_PORT, PROTOCOL_VERSION_V2,
};
use dropit_storage::ConflictPolicy;
use dropit_transfer::{collect_send_items, format_bytes, format_duration, TransferConfig, TransferControl};
use std::collections::HashSet;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "dropit-cli", about = "DropIT — offline-first wireless file transfer")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Listen for incoming local transfers and advertise via UDP multicast.
    Receive {
        #[arg(long, default_value = "DropIT Device")]
        name: String,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        save_dir: Option<PathBuf>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long, default_value_t = false)]
        auto_accept: bool,
        #[arg(long, default_value_t = false)]
        insecure_http: bool,
    },
    /// Discover nearby DropIT / LocalSend v2.2 peers via UDP multicast.
    Discover {
        #[arg(long, default_value_t = 5)]
        seconds: u64,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
    /// Send one or more files/folders with chunked resumable transfer.
    Send {
        /// Target peer address, e.g. `192.168.1.42:53317`.
        #[arg(long)]
        to: String,
        /// Optional expected peer SHA-256 fingerprint to pin during TLS handshake.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Optional transfer ID (reuse to resume an interrupted transfer).
        #[arg(long)]
        transfer_id: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long, default_value_t = 4)]
        chunk_mib: u64,
        #[arg(long, default_value_t = false)]
        insecure_http: bool,
        /// Files or directories to transfer.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Receive {
            name,
            port,
            save_dir,
            pin,
            auto_accept,
            insecure_http,
        } => run_receive(name, port, save_dir, pin, auto_accept, !insecure_http).await,
        Commands::Discover { seconds, port } => run_discover(seconds, port).await,
        Commands::Send {
            to,
            fingerprint,
            transfer_id,
            pin,
            chunk_mib,
            insecure_http,
            paths,
        } => {
            run_send(
                to,
                fingerprint,
                transfer_id,
                pin,
                chunk_mib * 1024 * 1024,
                !insecure_http,
                paths,
            )
            .await
        }
    }
}

async fn run_receive(
    name: String,
    port: u16,
    save_dir: Option<PathBuf>,
    pin: Option<String>,
    auto_accept: bool,
    use_tls: bool,
) -> anyhow::Result<()> {
    let identity = load_or_create_identity(&default_data_dir().join("identity"))?;
    let save_dir = save_dir.unwrap_or_else(default_download_dir);
    let temp_dir = default_data_dir().join("temp");
    let (events_tx, mut events_rx) = mpsc::channel(64);

    let bind_addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;
    let server = start_server(ServerConfig {
        bind_addr,
        alias: name.clone(),
        device_model: Some(std::env::consts::OS.to_string()),
        identity: identity.clone(),
        save_dir: save_dir.clone(),
        temp_dir,
        use_tls,
        require_pin: pin,
        events_tx,
    })
    .await?;

    println!("DropIT Receiver listening on {}", server.local_addr);
    println!("  Device name: {name}");
    println!("  Save folder: {}", save_dir.display());
    println!("  TLS enabled: {use_tls}");
    println!("  Fingerprint: {}", identity.fingerprint);

    let (mc_tx, mut mc_rx) = mpsc::channel(32);
    let (stop_tx, stop_rx) = oneshot::channel();
    if let Ok(handle) = start_multicast(
        MulticastConfig {
            group: DEFAULT_MULTICAST_GROUP,
            group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
            port,
            interface_filter: InterfaceFilter::default(),
            device: MulticastDevice {
                alias: name,
                version: PROTOCOL_VERSION_V2.to_string(),
                device_model: Some(std::env::consts::OS.to_string()),
                device_type: Some(DeviceType::Desktop),
                fingerprint: identity.fingerprint.clone(),
                port: server.local_addr.port(),
                protocol: if use_tls {
                    ProtocolType::Https
                } else {
                    ProtocolType::Http
                },
                download: false,
            },
            event_tx: mc_tx,
        },
        stop_rx,
    )
    .await
    {
        tokio::spawn(async move {
            handle.announce().await;
            let _ = handle;
        });
    }

    tokio::spawn(async move {
        while let Some(ev) = mc_rx.recv().await {
            if let MulticastEvent::Discovered { ip, message, .. } = ev {
                tracing::info!("Nearby peer: {} ({ip}:{})", message.alias, message.port);
            }
        }
    });

    while let Some(event) = events_rx.recv().await {
        match event {
            IncomingRequestEvent::PeerRegistered { ip, info } => {
                println!("[peer] {} ({ip}:{})", info.alias, info.port);
            }
            IncomingRequestEvent::PrepareResumable {
                request,
                sender_ip,
                decision_tx,
            } => {
                let total: u64 = request.files.iter().map(|f| f.total_size).sum();
                println!(
                    "\nIncoming transfer {} from {} ({sender_ip}): {} file(s), {}",
                    request.transfer_id,
                    request.sender.alias,
                    request.files.len(),
                    format_bytes(total)
                );
                for f in &request.files {
                    println!("  - {} ({})", f.relative_path, format_bytes(f.total_size));
                }

                let accept = if auto_accept {
                    true
                } else {
                    print!("Accept transfer? [y/N]: ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                };

                if accept {
                    let file_ids: HashSet<String> =
                        request.files.iter().map(|f| f.file_id.clone()).collect();
                    let _ = decision_tx.send(IncomingApproval::Accept {
                        file_ids,
                        conflict_policy: ConflictPolicy::Rename,
                    });
                } else {
                    let _ = decision_tx.send(IncomingApproval::Decline);
                }
            }
            IncomingRequestEvent::FileProgress {
                file_name,
                completed_bytes,
                total_bytes,
                ..
            } => {
                let pct = if total_bytes > 0 {
                    (completed_bytes as f64 / total_bytes as f64) * 100.0
                } else {
                    100.0
                };
                print!(
                    "\r[receiving] {file_name}: {}/{} ({pct:5.1}%)",
                    format_bytes(completed_bytes),
                    format_bytes(total_bytes)
                );
                let _ = io::stdout().flush();
            }
            IncomingRequestEvent::FileCompleted {
                saved_path,
                total_bytes,
                sha256,
                ..
            } => {
                println!(
                    "\n[saved] {} ({}) SHA-256={sha256}",
                    saved_path.display(),
                    format_bytes(total_bytes)
                );
            }
        }
    }

    let _ = stop_tx.send(());
    server.stop();
    Ok(())
}

async fn run_discover(seconds: u64, port: u16) -> anyhow::Result<()> {
    let identity = load_or_create_identity(&default_data_dir().join("identity"))?;
    let (mc_tx, mut mc_rx) = mpsc::channel(64);
    let (stop_tx, stop_rx) = oneshot::channel();

    let handle = start_multicast(
        MulticastConfig {
            group: DEFAULT_MULTICAST_GROUP,
            group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
            port,
            interface_filter: InterfaceFilter::default(),
            device: MulticastDevice {
                alias: "DropIT Scanner".to_string(),
                version: PROTOCOL_VERSION_V2.to_string(),
                device_model: Some(std::env::consts::OS.to_string()),
                device_type: Some(DeviceType::Headless),
                fingerprint: identity.fingerprint,
                port,
                protocol: ProtocolType::Https,
                download: false,
            },
            event_tx: mc_tx,
        },
        stop_rx,
    )
    .await?;

    println!("Scanning local network for {seconds}s on UDP multicast port {port}...");
    let ann = tokio::spawn(async move {
        handle.announce().await;
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut seen = HashSet::new();
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), mc_rx.recv()).await {
            Ok(Some(MulticastEvent::Discovered { ip, message, .. })) => {
                if seen.insert(message.fingerprint.clone()) {
                    println!(
                        "  {} | {}:{} | {} | fp={}",
                        message.alias,
                        ip,
                        message.port,
                        message.protocol.as_str(),
                        &message.fingerprint[..message.fingerprint.len().min(12)]
                    );
                }
            }
            _ => continue,
        }
    }

    let _ = stop_tx.send(());
    ann.abort();
    println!("Found {} peer(s).", seen.len());
    Ok(())
}

async fn run_send(
    to: String,
    fingerprint: Option<String>,
    transfer_id: Option<String>,
    pin: Option<String>,
    chunk_size: u64,
    use_tls: bool,
    paths: Vec<PathBuf>,
) -> anyhow::Result<()> {
    let (host, port_s) = to
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("Expected --to host:port"))?;
    let port: u16 = port_s.parse()?;

    let items = collect_send_items(&paths)?;
    if items.is_empty() {
        anyhow::bail!("No transferable files found");
    }

    let transfer_id = transfer_id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let total: u64 = items.iter().map(|i| i.total_size).sum();
    println!(
        "Sending {} file(s) ({}) to {host}:{port} [transfer_id={transfer_id}]",
        items.len(),
        format_bytes(total)
    );

    let identity = load_or_create_identity(&default_data_dir().join("identity"))?;
    let (progress_tx, mut progress_rx) = mpsc::channel::<dropit_transfer::TransferProgressSnapshot>(64);

    let printer = tokio::spawn(async move {
        while let Some(snap) = progress_rx.recv().await {
            let pct = snap.fraction() * 100.0;
            let eta = snap
                .eta_seconds
                .map(format_duration)
                .unwrap_or_else(|| "--:--".to_string());
            match snap.state {
                TransferState::Completed => {
                    println!("\r[100.0%] Completed: {}", snap.file_name);
                }
                TransferState::Verifying => {
                    print!("\r[verifying] SHA-256 checking {}...", snap.file_name);
                    let _ = io::stdout().flush();
                }
                TransferState::Cancelled => {
                    println!("\nCancelled: {}", snap.file_name);
                }
                _ => {
                    print!(
                        "\r[{pct:5.1}%] {} — {}/{} @ {}/s ETA {eta}",
                        snap.file_name,
                        format_bytes(snap.completed_bytes),
                        format_bytes(snap.total_bytes),
                        format_bytes(snap.bytes_per_sec as u64)
                    );
                    let _ = io::stdout().flush();
                }
            }
        }
    });

    send_files_resumable(SendRequest {
        transfer_id,
        target_host: host.to_string(),
        target_port: port,
        target_name: to.clone(),
        protocol: if use_tls {
            ProtocolType::Https
        } else {
            ProtocolType::Http
        },
        expected_fingerprint: fingerprint,
        pin,
        sender_alias: "DropIT CLI".to_string(),
        identity,
        items,
        config: TransferConfig {
            chunk_size,
            ..TransferConfig::default()
        },
        control: TransferControl::new(),
        progress_tx,
    })
    .await?;

    let _ = printer.await;
    Ok(())
}
