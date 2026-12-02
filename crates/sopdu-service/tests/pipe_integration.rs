//! Integration test for `sopdu-service` named-pipe IPC and live scan streaming.

use std::fs::{self, OpenOptions};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use sopdu_engine::{sha256_bytes, EngineConfig, SignatureDb, SignatureEntry};
use sopdu_ipc::{read_frame, write_frame, ClientRequest, ScanModeDto, ServiceMessage};
use sopdu_service::pipe::run_pipe_server;
use sopdu_service::state::ServiceCore;
use tempfile::tempdir;
use tokio::sync::watch;

#[test]
fn named_pipe_ipc_streams_live_scan_progress_and_quarantine_actions() {
    let dir = tempdir().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    let sig_path = dir.path().join("signatures.db");
    let scan_dir = dir.path().join("scan_target");
    fs::create_dir_all(&scan_dir).expect("create scan_target");

    let payload = b"SOPDU-PIPE-TEST-PAYLOAD";
    let threat_file = scan_dir.join("bad.bin");
    fs::write(&threat_file, payload).expect("write threat file");
    fs::write(scan_dir.join("good.txt"), b"clean").expect("write clean file");

    let mut db = SignatureDb::from_bundled().expect("bundled db");
    db.insert(SignatureEntry {
        sha256: sha256_bytes(payload),
        threat_name: "Sopdu.PipeTest".to_string(),
        source: "integration-test".to_string(),
    })
    .expect("insert sig");
    db.save_to_file(&sig_path).expect("save sig db");

    let mut cfg = EngineConfig::default();
    cfg.signature_db_path = sig_path;
    cfg.quarantine_dir = dir.path().join("quarantine");
    cfg.log_dir = dir.path().join("logs");
    cfg.rules_dir = dir.path().join("empty_rules");
    cfg.save_to(&cfg_path).expect("save config");

    let core = ServiceCore::new(cfg_path).expect("init ServiceCore");
    let pipe_name = format!(r"\\.\pipe\SopduServiceTest_{}", std::process::id());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let pipe_clone = pipe_name.clone();
    let core_clone = Arc::clone(&core);
    let server_thread = thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("tokio rt");
        rt.block_on(async move {
            if let Err(e) = run_pipe_server(pipe_clone, core_clone, false, shutdown_rx).await {
                eprintln!("server error: {e}");
            }
        });
    });

    // Wait briefly for pipe server to bind
    let mut client = None;
    let mut last_err = None;
    for _ in 0..30 {
        match OpenOptions::new().read(true).write(true).open(&pipe_name) {
            Ok(f) => {
                client = Some(f);
                break;
            }
            Err(e) => last_err = Some(e),
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut client = client.unwrap_or_else(|| panic!("connect to test named pipe: {last_err:?}"));

    // 1. Ping
    write_frame(&mut client, &ClientRequest::Ping).expect("send ping");
    let pong: ServiceMessage = read_frame(&mut client).expect("read pong");
    assert!(matches!(pong, ServiceMessage::Pong));

    // 2. Subscribe & StartScan
    write_frame(&mut client, &ClientRequest::Subscribe).expect("send subscribe");
    let ack: ServiceMessage = read_frame(&mut client).expect("read subscribe ack");
    assert!(matches!(ack, ServiceMessage::Ack { .. }));

    write_frame(
        &mut client,
        &ClientRequest::StartScan {
            mode: ScanModeDto::Custom(vec![scan_dir.display().to_string()]),
        },
    )
    .expect("send start scan");

    let mut saw_progress = false;
    let mut saw_threat = false;
    let mut saw_completed = false;
    for _ in 0..20 {
        let msg: ServiceMessage = read_frame(&mut client).expect("read stream msg");
        match msg {
            ServiceMessage::ScanProgress(_) => saw_progress = true,
            ServiceMessage::ThreatDetected(t) => {
                assert_eq!(t.threat_name, "Sopdu.PipeTest");
                assert!(t.quarantined_id.is_some());
                saw_threat = true;
            }
            ServiceMessage::ScanCompleted(s) => {
                assert_eq!(s.threats_found, 1);
                saw_completed = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_progress);
    assert!(saw_threat);
    assert!(saw_completed);

    // 3. Verify quarantine list over IPC
    write_frame(&mut client, &ClientRequest::ListQuarantine).expect("send list quarantine");
    let qlist = loop {
        match read_frame::<_, ServiceMessage>(&mut client).expect("read qlist") {
            ServiceMessage::QuarantineList(items) => break items,
            _ => continue,
        }
    };
    assert_eq!(qlist.len(), 1);
    assert_eq!(qlist[0].threat_name, "Sopdu.PipeTest");

    let _ = shutdown_tx.send(true);
    drop(client);
    let _ = server_thread.join();
}
