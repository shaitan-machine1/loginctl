// SPDX-License-Identifier: GPL-3.0-only
//! Native power administration, without a component-local CLI or fallback.
use crate::cli::PowerCommand;
use anyhow::{bail, Context, Result};
use seat_power::{Client, Operation};
use std::fmt::Write;
use std::os::unix::process::CommandExt;

pub fn run(command: PowerCommand) -> Result<String> {
    let client = if matches!(command, PowerCommand::Status) {
        Client::observer()
    } else if unsafe { libc::geteuid() } == 0 {
        Client::root()
    } else {
        Client::system()
    }
    .context("connect to seat-powerd")?;
    with_client(command, &client)
}
pub fn with_client(command: PowerCommand, client: &Client) -> Result<String> {
    match command {
        PowerCommand::Status => {
            let s = client.snapshot()?;
            Ok(format!("preparing-sleep: {}\npreparing-shutdown: {}\ndelay-max-usec: {}\nblock-inhibited: {}\ndelay-inhibited: {}\nlid-closed: {:?}\n", s.preparing_for_sleep, s.preparing_for_shutdown, s.inhibit_delay_max_usec, s.block_inhibited, s.delay_inhibited, s.lid_closed))
        }
        PowerCommand::Capabilities => {
            let mut text = String::new();
            for op in [Operation::Suspend, Operation::PowerOff, Operation::Reboot] {
                writeln!(text, "{}: {:?}", op.method(), client.capability(op)?)?;
            }
            Ok(text)
        }
        PowerCommand::Suspend | PowerCommand::Poweroff | PowerCommand::Reboot => {
            let op = match command {
                PowerCommand::Suspend => Operation::Suspend,
                PowerCommand::Poweroff => Operation::PowerOff,
                _ => Operation::Reboot,
            };
            client.request(op, false)?;
            Ok(format!(
                "{} accepted by seat-powerd; completion is not certified.\n",
                op.method()
            ))
        }
        PowerCommand::Inhibitors => Ok(format!("{:#?}\n", client.list_inhibitors()?)),
        PowerCommand::Inhibit {
            what,
            mode,
            who,
            why,
            command,
        } => {
            let _inhibitor = client.inhibit(&what, &who, &why, &mode)?;
            let mut child = std::process::Command::new(&command[0]);
            child
                .args(&command[1..])
                .env_remove(seat_context::AUTHORITY_ENV)
                .env_remove("MULTISEATD_AUTHORITY_FD")
                .env_remove("SEATD_FD");
            // The parent retains authority and inhibitor. Unrelated child exec
            // gets neither, even if the caller deliberately inherited extra FDs.
            unsafe {
                child.pre_exec(|| {
                    if libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let status = child.status().context("run inhibited command")?;
            if !status.success() {
                bail!("inhibited command exited with {status}");
            }
            Ok("Released inhibitor after command exit.\n".into())
        }
    }
}
