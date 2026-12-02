//! `sopdu-service` — Windows Service (`SYSTEM`) owning `sopdu-engine`,
//! the named-pipe IPC server, and real-time protection.
//!
//! Run with `--console` for interactive local testing without installing the Windows Service.

use sopdu_service::{pipe, scheduler, state::ServiceCore, usb, watcher};

use std::env;
use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

use sopdu_engine::{default_config_path, init_file_logging, EngineConfig};
use sopdu_ipc::PIPE_NAME;
use tokio::sync::watch;
use tracing::{error, info};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "SopduService";

define_windows_service!(ffi_service_main, windows_service_main);

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--console") {
        return run_console();
    }

    if let Err(e) = service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        eprintln!(
            "Failed to start Windows Service dispatcher ({e}).\n\
             Tip: pass --console to run interactively for local testing."
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_console() -> ExitCode {
    let cfg_path = default_config_path();
    let cfg = EngineConfig::load_from(&cfg_path).unwrap_or_default();
    let _log_guard = init_file_logging(&cfg.log_dir).ok();

    println!("Sopdu Service running in console mode (pipe: {PIPE_NAME}). Press Ctrl+C to stop.");
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to create Tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    let core = match ServiceCore::new(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to initialize service core: {e}");
            return ExitCode::FAILURE;
        }
    };

    let _watcher = watcher::start_realtime_watcher(core.clone());
    usb::start_usb_monitor(core.clone());
    scheduler::start_scheduler(core.clone());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    rt.block_on(async move {
        let server_task = tokio::spawn(pipe::run_pipe_server(
            PIPE_NAME.to_string(),
            core,
            false,
            shutdown_rx,
        ));
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    });

    ExitCode::SUCCESS
}

fn windows_service_main(_arguments: Vec<OsString>) {
    let cfg_path = default_config_path();
    let cfg = EngineConfig::load_from(&cfg_path).unwrap_or_default();
    let _log_guard = init_file_logging(&cfg.log_dir).ok();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!("Windows SCM requested service stop");
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
        Ok(h) => h,
        Err(e) => {
            error!(error = %e, "failed to register service control handler");
            return;
        }
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    if let (Ok(rt), Ok(core)) = (tokio::runtime::Runtime::new(), ServiceCore::new(cfg_path)) {
        let _watcher = watcher::start_realtime_watcher(core.clone());
    usb::start_usb_monitor(core.clone());
    scheduler::start_scheduler(core.clone());
        if let Err(e) = rt.block_on(pipe::run_pipe_server(
            PIPE_NAME.to_string(),
            core,
            true,
            shutdown_rx,
        )) {
            error!(error = %e, "named-pipe server exited with error");
        }
    }

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}
