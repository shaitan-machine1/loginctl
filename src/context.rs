// SPDX-License-Identifier: GPL-3.0-only
//! Synchronous context administration. Access UUIDs are identifiers, not credentials.
use crate::cli::ContextCommand;
use crate::output;
use anyhow::{bail, Context as _, Result};
use seat_context::Client;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::time::Duration;

fn client(seconds: u64) -> Result<Client> {
    crate::admin::service_call(
        "seat-contextd",
        Client::system_with_timeout(Duration::from_secs(seconds.clamp(1, 300))),
        "connect to all-seat context service",
    )
}
fn authority(raw: i32) -> Result<OwnedFd> {
    if raw < 3 || unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
        bail!("authority must name a live inherited descriptor >= 3")
    }
    let copy = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}
pub fn contexts(seat: &str, command: ContextCommand, seconds: u64) -> Result<String> {
    let client = client(seconds)?;
    contexts_with_client(seat, command, &client)
}
pub fn contexts_with_client(
    seat: &str,
    command: ContextCommand,
    client: &Client,
) -> Result<String> {
    seat_context::validate_seat(seat)?;
    // Reject a wrong declared seat before an ID-selected administrative effect.
    let selected = match &command {
        ContextCommand::Show { context }
        | ContextCommand::Activate { context }
        | ContextCommand::Deactivate { context }
        | ContextCommand::Foreground { context }
        | ContextCommand::Remove { context } => Some(*context),
        _ => None,
    };
    if let Some(id) = selected {
        if client.get_context(id)?.seat != seat {
            bail!("context {id} is not on declared seat {seat}");
        }
    }
    match command {
        ContextCommand::List => Ok(output::contexts(
            &client
                .list_contexts()?
                .into_iter()
                .filter(|c| c.seat == seat)
                .collect::<Vec<_>>(),
        )),
        ContextCommand::Show { context } => Ok(output::contexts(&[client.get_context(context)?])),
        ContextCommand::Activate { context } => {
            client.activate_context(context)?;
            Ok(format!("Activated context {context}.\n"))
        }
        ContextCommand::Deactivate { context } => {
            client.deactivate_context(context)?;
            Ok(format!("Deactivated context {context}.\n"))
        }
        ContextCommand::Foreground { context } => {
            client.move_to_foreground(context)?;
            Ok(format!("Foreground context {context}.\n"))
        }
        ContextCommand::Remove { context } => {
            client.remove_context_by_id(context)?;
            Ok(format!(
                "Removed context {context}; no process was terminated.\n"
            ))
        }
        // Capability-selected operations use the owning context, never the seat
        // argument as a credential. The service verifies ownership of close IDs.
        ContextCommand::Grant { authority_fd, uid } => {
            let fd = authority(authority_fd)?;
            let access = client.open_acl_access(fd.as_fd(), uid)?;
            Ok(format!("Opened ACL access {access} for UID {uid}.\n"))
        }
        ContextCommand::Revoke {
            authority_fd,
            access,
        } => {
            let fd = authority(authority_fd)?;
            client.close_access("seat-deviced", fd.as_fd(), access)?;
            Ok(format!("Closed ACL access {access}.\n"))
        }
        ContextCommand::OpenAccess {
            service,
            authority_fd,
            payload,
        } => {
            let fd = authority(authority_fd)?;
            let access = client.open_access(&service, fd.as_fd(), &payload.0)?;
            Ok(format!("Opened {service} access {access}.\n"))
        }
        ContextCommand::CloseAccess {
            service,
            authority_fd,
            access,
        } => {
            let fd = authority(authority_fd)?;
            client.close_access(&service, fd.as_fd(), access)?;
            Ok(format!("Closed {service} access {access}.\n"))
        }
        ContextCommand::Create {
            vt,
            activate,
            command,
        } => {
            let context = client.create_context(seat, vt)?;
            let outcome = (|| -> Result<std::process::ExitStatus> {
                if activate {
                    client.activate_context(context.id)?;
                }
                let raw = context.as_fd().as_raw_fd();
                let mut child = std::process::Command::new(&command[0]);
                child
                    .args(&command[1..])
                    .env(seat_context::AUTHORITY_ENV, raw.to_string())
                    .env("LIBSEAT_BACKEND", "seat-contextd")
                    .env_remove("MULTISEATD_AUTHORITY_FD")
                    .env_remove("SEATD_FD")
                    .env("XDG_SEAT", seat)
                    .env_remove("XDG_VTNR");
                if vt != 0 {
                    child.env("XDG_VTNR", vt.to_string());
                }
                // Only async-signal-safe descriptor operations after fork.
                // All unrelated nonstandard FDs remain close-on-exec.
                unsafe {
                    child.pre_exec(move || {
                        if libc::syscall(
                            libc::SYS_close_range,
                            3u32,
                            u32::MAX,
                            libc::CLOSE_RANGE_CLOEXEC,
                        ) < 0
                            || libc::fcntl(raw, libc::F_SETFD, 0) < 0
                        {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                child.status().context("launch trusted context controller")
            })();
            let cleanup = client.remove_context(context.as_fd());
            let status = match (outcome, cleanup) {
                (Ok(status), Ok(())) => status,
                (Err(error), Ok(())) => return Err(error),
                (Ok(_), Err(error)) => return Err(error.into()),
                (Err(error), Err(cleanup)) => {
                    bail!("{error:#}; context teardown also failed: {cleanup}")
                }
            };
            if !status.success() {
                bail!("trusted context controller exited with {status}")
            }
            Ok(format!(
                "Removed context {} after controller exit.\n",
                context.id
            ))
        }
    }
}
pub fn disconnect(raw: i32) -> Result<String> {
    let fd = authority(raw)?;
    if unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok("Shut down connection; this does not certify device withdrawal.\n".into())
}
