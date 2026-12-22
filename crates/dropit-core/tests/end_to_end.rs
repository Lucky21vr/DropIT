//! End-to-end integration tests for DropIT:
//! 1. Discovery endpoints (`/api/localsend/v2/info` & `/register`)
//! 2. Chunked upload + full SHA-256 verification + finalization
//! 3. Resume after partial chunk upload (skips already-verified chunks)
//! 4. Path traversal rejection on `/api/dropit/v1/prepare`
//! 5. Conflict renaming (never silently overwrites)

use dropit_core::{send_files_resumable, SendRequest};
use dropit_network::{start_server, DropItClient, IncomingApproval, IncomingRequestEvent, ServerConfig};
use dropit_protocol::dropit_v1::{chunk_range, compute_chunk_count, ResumableFileOffer, ResumablePrepareRequest};
use dropit_protocol::{DeviceType, ProtocolType, RegisterDtoV2, DROPIT_PROTOCOL_VERSION, PROTOCOL_VERSION_V2};
use dropit_security::{generate_self_signed, hash::sha256_hex};
use dropit_storage::ConflictPolicy;
use dropit_transfer::{collect_send_items, TransferConfig, TransferControl};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

#[tokio::test]
async fn end_to_end_tls_transfer_and_conflict_rename() {
    let tmp = std::env::temp_dir().join(format!("dropit-e2e-{}", Uuid::new_v4()));
    let save_dir = tmp.join("received");
    let temp_dir = tmp.join("temp");
    let src_dir = tmp.join("src");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();

    // Create a ~250 KiB test file (multiple 64 KiB chunks, final chunk shorter).
    let mut data = Vec::with_capacity(250 * 1024);
    for i in 0..(250 * 1024usize) {
        data.push((i % 251) as u8);
    }
    let expected_sha = sha256_hex(&data);
    let src_file = src_dir.join("sample.bin");
    tokio::fs::write(&src_file, &data).await.unwrap();

    let receiver_id = generate_self_signed().unwrap();
    let receiver_fp = receiver_id.fingerprint.clone();
    let sender_id = generate_self_signed().unwrap();

    let (ev_tx, mut ev_rx) = mpsc::channel(64);
    let server = start_server(ServerConfig {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        alias: "TestReceiver".into(),
        device_model: Some("Test".into()),
        identity: receiver_id,
        save_dir: save_dir.clone(),
        temp_dir: temp_dir.clone(),
        use_tls: true,
        require_pin: None,
        events_tx: ev_tx,
    })
    .await
    .unwrap();
    let port = server.local_addr.port();

    // Auto-approve incoming requests on receiver side.
    let approval_task = tokio::spawn(async move {
        let mut completed = Vec::new();
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                IncomingRequestEvent::PrepareResumable {
                    request,
                    decision_tx,
                    ..
                } => {
                    let ids: HashSet<String> =
                        request.files.iter().map(|f| f.file_id.clone()).collect();
                    let _ = decision_tx.send(IncomingApproval::Accept {
                        file_ids: ids,
                        conflict_policy: ConflictPolicy::Rename,
                    });
                }
                IncomingRequestEvent::FileCompleted {
                    saved_path,
                    sha256,
                    total_bytes,
                    ..
                } => {
                    completed.push((saved_path, sha256, total_bytes));
                    if completed.len() == 2 {
                        break;
                    }
                }
                _ => {}
            }
        }
        completed
    });

    // Verify /info endpoint over pinned mTLS.
    let client = DropItClient::try_new(
        &sender_id.private_key_pem,
        &sender_id.certificate_pem,
        Some(receiver_fp.clone()),
        Some(Duration::from_secs(10)),
    )
    .unwrap();
    let info = client.info(ProtocolType::Https, "127.0.0.1", port).await.unwrap();
    assert_eq!(info.alias, "TestReceiver");
    assert_eq!(info.fingerprint, receiver_fp);

    // First send.
    let items = collect_send_items(&[src_file.clone()]).unwrap();
    let (ptx, _prx) = mpsc::channel(64);
    send_files_resumable(SendRequest {
        transfer_id: Uuid::new_v4().to_string(),
        target_host: "127.0.0.1".into(),
        target_port: port,
        target_name: "TestReceiver".into(),
        protocol: ProtocolType::Https,
        expected_fingerprint: Some(receiver_fp.clone()),
        pin: None,
        sender_alias: "TestSender".into(),
        identity: sender_id.clone(),
        items,
        config: TransferConfig {
            chunk_size: 64 * 1024,
            max_concurrency: 2,
            verify_chunk_hashes: true,
            verify_final_hash: true,
        },
        control: TransferControl::new(),
        progress_tx: ptx,
    })
    .await
    .unwrap();

    // Second send of same filename must be renamed, never silently overwritten.
    let items2 = collect_send_items(&[src_file.clone()]).unwrap();
    let (ptx2, _prx2) = mpsc::channel(64);
    send_files_resumable(SendRequest {
        transfer_id: Uuid::new_v4().to_string(),
        target_host: "127.0.0.1".into(),
        target_port: port,
        target_name: "TestReceiver".into(),
        protocol: ProtocolType::Https,
        expected_fingerprint: Some(receiver_fp),
        pin: None,
        sender_alias: "TestSender".into(),
        identity: sender_id,
        items: items2,
        config: TransferConfig {
            chunk_size: 64 * 1024,
            max_concurrency: 2,
            verify_chunk_hashes: true,
            verify_final_hash: true,
        },
        control: TransferControl::new(),
        progress_tx: ptx2,
    })
    .await
    .unwrap();

    let completed = tokio::time::timeout(Duration::from_secs(10), approval_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.len(), 2);
    assert_eq!(completed[0].1, expected_sha);
    assert_eq!(completed[1].1, expected_sha);
    assert_ne!(completed[0].0, completed[1].0, "conflict must rename");

    server.stop();
    let _ = tokio::fs::remove_dir_all(&tmp).await;
}

#[tokio::test]
async fn rejects_path_traversal_and_resumes_partial_transfer() {
    let tmp = std::env::temp_dir().join(format!("dropit-resume-{}", Uuid::new_v4()));
    let save_dir = tmp.join("received");
    let temp_dir = tmp.join("temp");
    let receiver_id = generate_self_signed().unwrap();
    let sender_id = generate_self_signed().unwrap();

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let server = start_server(ServerConfig {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        alias: "ResumeReceiver".into(),
        device_model: None,
        identity: receiver_id.clone(),
        save_dir: save_dir.clone(),
        temp_dir,
        use_tls: false,
        require_pin: None,
        events_tx: ev_tx,
    })
    .await
    .unwrap();
    let port = server.local_addr.port();

    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let IncomingRequestEvent::PrepareResumable {
                request,
                decision_tx,
                ..
            } = ev
            {
                let ids: HashSet<String> =
                    request.files.iter().map(|f| f.file_id.clone()).collect();
                let _ = decision_tx.send(IncomingApproval::Accept {
                    file_ids: ids,
                    conflict_policy: ConflictPolicy::Rename,
                });
            }
        }
    });

    let client = DropItClient::try_new_plaintext(Some(Duration::from_secs(10))).unwrap();

    // 1) Traversal path must be rejected with 400.
    let bad = ResumablePrepareRequest {
        protocol_version: DROPIT_PROTOCOL_VERSION.into(),
        transfer_id: "bad-tid".into(),
        sender: RegisterDtoV2 {
            alias: "Evil".into(),
            version: PROTOCOL_VERSION_V2.into(),
            device_model: None,
            device_type: Some(DeviceType::Desktop),
            fingerprint: sender_id.fingerprint.clone(),
            port: 0,
            protocol: ProtocolType::Http,
            download: false,
        },
        files: vec![ResumableFileOffer {
            file_id: "f0".into(),
            relative_path: "../../evil.exe".into(),
            total_size: 100,
            chunk_size: 64 * 1024,
            chunk_count: 1,
            mime_type: None,
            sha256: None,
            source_modified_ns: None,
        }],
    };
    assert!(client
        .prepare_resumable(ProtocolType::Http, "127.0.0.1", port, &bad, None)
        .await
        .is_err());

    // 2) Partial upload followed by resume with same transfer_id skips chunk 0.
    let payload: Vec<u8> = (0..(150 * 1024usize)).map(|i| (i % 199) as u8).collect();
    let full_sha = sha256_hex(&payload);
    let chunk_size = 64 * 1024u64;
    let total_size = payload.len() as u64;
    let chunk_count = compute_chunk_count(total_size, chunk_size);
    let tid = "resume-test-1".to_string();

    let prep_req = ResumablePrepareRequest {
        protocol_version: DROPIT_PROTOCOL_VERSION.into(),
        transfer_id: tid.clone(),
        sender: bad.sender,
        files: vec![ResumableFileOffer {
            file_id: "f0".into(),
            relative_path: "resumed.bin".into(),
            total_size,
            chunk_size,
            chunk_count,
            mime_type: None,
            sha256: Some(full_sha.clone()),
            source_modified_ns: Some(123456),
        }],
    };

    let p1 = client
        .prepare_resumable(ProtocolType::Http, "127.0.0.1", port, &prep_req, None)
        .await
        .unwrap();
    let (off0, len0) = chunk_range(total_size, chunk_size, 0).unwrap();
    let c0 = &payload[off0 as usize..(off0 + len0) as usize];
    client
        .upload_chunk(
            ProtocolType::Http,
            "127.0.0.1",
            port,
            &tid,
            "f0",
            0,
            off0,
            &p1.token,
            Some(&sha256_hex(c0)),
            bytes::Bytes::copy_from_slice(c0),
        )
        .await
        .unwrap();

    // Simulate reconnect: re-prepare same transfer_id and confirm chunk 0 is already verified.
    let p2 = client
        .prepare_resumable(ProtocolType::Http, "127.0.0.1", port, &prep_req, None)
        .await
        .unwrap();
    assert_eq!(p2.accepted["f0"].verified_chunks, vec![0]);

    for idx in 1..chunk_count {
        let (off, len) = chunk_range(total_size, chunk_size, idx).unwrap();
        let slice = &payload[off as usize..(off + len) as usize];
        client
            .upload_chunk(
                ProtocolType::Http,
                "127.0.0.1",
                port,
                &tid,
                "f0",
                idx,
                off,
                &p2.token,
                Some(&sha256_hex(slice)),
                bytes::Bytes::copy_from_slice(slice),
            )
            .await
            .unwrap();
    }

    let fin = client
        .finalize_file(
            ProtocolType::Http,
            "127.0.0.1",
            port,
            &tid,
            "f0",
            &p2.token,
            Some(full_sha.clone()),
        )
        .await
        .unwrap();
    assert_eq!(fin.sha256, full_sha);
    assert_eq!(fin.total_bytes, total_size);

    server.stop();
    let _ = tokio::fs::remove_dir_all(&tmp).await;
}
