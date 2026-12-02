//! Windows named-pipe IPC server with DACL allowing unprivileged UI clients
//! to connect to the `SYSTEM` service.

use std::ffi::c_void;
use std::io;
use std::sync::Arc;

use sopdu_ipc::{encode_frame, ClientRequest, ServiceMessage, MAX_FRAME_BYTES};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

use crate::state::ServiceCore;

/// Runs the named-pipe IPC server on `pipe_name` until `shutdown` signals `true`.
///
/// When `service_dacl` is `true` (used when running as `SYSTEM` under SCM),
/// applies a DACL granting `Authenticated Users` read/write access so the
/// unprivileged `sopdu-ui` process can connect.
pub async fn run_pipe_server(
    pipe_name: String,
    core: Arc<ServiceCore>,
    service_dacl: bool,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut server = create_pipe_server(&pipe_name, true, service_dacl)?;
    info!(pipe = %pipe_name, service_dacl, "named-pipe IPC server listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("named-pipe IPC server shutting down");
                    break;
                }
            }
            res = server.connect() => {
                match res {
                    Ok(()) => {
                        let connected = server;
                        server = create_pipe_server(&pipe_name, false, service_dacl)?;
                        let core_clone = Arc::clone(&core);
                        tokio::spawn(async move {
                            handle_client(connected, core_clone).await;
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "named-pipe accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_client(pipe: NamedPipeServer, core: Arc<ServiceCore>) {
    debug!("UI client connected to named pipe");
    let (mut reader, mut writer) = tokio::io::split(pipe);
    let (out_tx, mut out_rx) = mpsc::channel::<ServiceMessage>(128);

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            match encode_frame(&msg) {
                Ok(frame) => {
                    if let Err(e) = writer.write_all(&frame).await {
                        debug!(error = %e, "pipe write error; closing client writer");
                        break;
                    }
                    let _ = writer.flush().await;
                }
                Err(e) => {
                    warn!(error = %e, "failed to encode service message");
                }
            }
        }
    });

    let mut sub_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        match read_async_frame(&mut reader).await {
            Ok(req) => {
                if matches!(req, ClientRequest::Subscribe) {
                    if sub_task.is_none() {
                        let mut rx = core.subscribe_events();
                        let tx = out_tx.clone();
                        sub_task = Some(tokio::spawn(async move {
                            loop {
                                match rx.recv().await {
                                    Ok(ev) => {
                                        if tx.send(ev).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                        warn!(lagged = n, "IPC subscriber lagged");
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }));
                    }
                    let _ = out_tx
                        .send(ServiceMessage::Ack {
                            message: "subscribed".to_string(),
                        })
                        .await;
                    continue;
                }

                let response = core.handle_request(req);
                if out_tx.send(response).await.is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                debug!("UI client disconnected cleanly");
                break;
            }
            Err(e) => {
                debug!(error = %e, "UI client pipe read error");
                break;
            }
        }
    }

    if let Some(handle) = sub_task {
        handle.abort();
    }
    drop(out_tx);
    let _ = writer_task.await;
}

async fn read_async_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<ClientRequest> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming frame too large: {len} bytes"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Creates a named-pipe server instance. When `service_dacl` is `true`, sets a
/// DACL granting `SYSTEM` and `Administrators` full access and `Authenticated Users`
/// read/write access.
fn create_pipe_server(
    pipe_name: &str,
    first_instance: bool,
    service_dacl: bool,
) -> io::Result<NamedPipeServer> {
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);

    if !service_dacl {
        return opts.create(pipe_name);
    }

    // SDDL: Allow SYSTEM (GA), Builtin Admins (GA), Authenticated Users (GRGW)
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)\0"
        .encode_utf16()
        .collect();
    let mut sd_ptr: *mut c_void = std::ptr::null_mut();

    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };

    if ok != 0 && !sd_ptr.is_null() {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };
        let res = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
            )
        };
        unsafe {
            LocalFree(sd_ptr as HLOCAL);
        }
        res
    } else {
        opts.create(pipe_name)
    }
}
