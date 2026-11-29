use clap::{Parser, Subcommand};
use lib_scoped::{ScopeId, TargetId};
use seat_context::ContextId;
use seat_udev::SeatName;
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(version, about = "Administer the decoupled login stack")]
pub struct Args {
    /// Timeout for blocking bus, watch, and udev operations, in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout_seconds: u64,
    /// Cgroup-v2 mount used by direct scope commands.
    #[arg(long, default_value = "/sys/fs/cgroup")]
    pub cgroup_root: PathBuf,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Native power operations; successful requests mean accepted, not completed.
    Power {
        #[command(subcommand)]
        command: PowerCommand,
    },
    /// Inspect seats and manage seat assignments.
    Seat {
        #[command(subcommand)]
        command: SeatCommand,
    },
    /// Inspect and close login sessions.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Inspect and terminate process scopes.
    Scope {
        #[command(subcommand)]
        command: ScopeCommand,
    },
    /// Inspect or change PAM integration.
    Pam {
        #[command(subcommand)]
        command: PamCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum SeatCommand {
    /// List seats with live contexts (not hardware registration).
    List,
    /// Show udev seats, devices, and persistent assignments.
    Status,
    /// Inspect and control capability-authorized contexts (not processes).
    Context {
        #[arg(value_parser = parse_seat)]
        seat: String,
        #[command(subcommand)]
        command: ContextCommand,
    },
    /// Shut down a possessed inherited seatd endpoint; never a context/ID credential.
    Disconnect {
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        connection_fd: i32,
    },
    /// Assign a complete ID_FOR_SEAT device group to a seat.
    Assign { device: PathBuf, seat: SeatName },
    /// Remove the persistent assignment for a device group.
    Unassign { device: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum ContextCommand {
    List,
    Show {
        context: ContextId,
    },
    Activate {
        context: ContextId,
    },
    Deactivate {
        context: ContextId,
    },
    /// Request foreground without activating/replacing a context.
    Foreground {
        context: ContextId,
    },
    Remove {
        context: ContextId,
    },
    /// Delegate full authority to an explicitly trusted controller until exit.
    Create {
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=63))]
        vt: u32,
        #[arg(long)]
        activate: bool,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    Grant {
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        authority_fd: i32,
        uid: u32,
    },
    /// Close one ACL demand by access ID, not by UID.
    Revoke {
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        authority_fd: i32,
        access: ContextId,
    },
    /// Open a service-owned opaque access; payload is hexadecimal bytes.
    OpenAccess {
        service: String,
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        authority_fd: i32,
        #[arg(long, default_value = "", value_parser = parse_payload)]
        payload: Payload,
    },
    CloseAccess {
        service: String,
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        authority_fd: i32,
        access: ContextId,
    },
}

#[derive(Debug, Subcommand)]
pub enum PowerCommand {
    Status,
    Capabilities,
    Suspend,
    Poweroff,
    Reboot,
    Inhibitors,
    /// Hold an inhibitor while COMMAND runs; do not delegate authority to it.
    Inhibit {
        #[arg(long, default_value = "sleep:shutdown")]
        what: String,
        #[arg(long, default_value = "block")]
        mode: String,
        #[arg(long, default_value = "loginctl")]
        who: String,
        #[arg(long, default_value = "administrative command")]
        why: String,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionCommand {
    /// List managed sessions.
    List,
    /// Wait for session-tree removal, not shared manager/runtime reconciliation.
    Close {
        #[arg(value_parser = parse_session_id)]
        session: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// List scopes below PREFIX (default: sessiond).
    List {
        #[arg(value_parser = parse_scope)]
        prefix: Option<String>,
    },
    /// Show population, identity, and target diagnostics.
    Show {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    /// Show the scope containing a process in DOMAIN.
    Of {
        pid: u32,
        #[arg(long, default_value = "sessiond", value_parser = parse_domain)]
        domain: String,
    },
    /// Create one scope node. Its parent must already exist.
    Create {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    /// Move a process without assigning a target record.
    Move {
        pid: u32,
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    /// Remove one empty scope node; never recursive.
    Remove {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    /// Send SIGTERM to every process below a scope.
    Terminate {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    /// Immediately SIGKILL every process below a scope.
    Kill {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    /// Inspect or mutate scoped target records.
    Target {
        #[command(subcommand)]
        command: TargetCommand,
    },
    /// Block until a scope subtree becomes empty or timeout expires.
    Watch {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TargetCommand {
    List {
        #[arg(value_parser = parse_scope)]
        scope: String,
    },
    Show {
        #[arg(value_parser = parse_scope)]
        scope: String,
        #[arg(value_parser = parse_target)]
        target: String,
    },
    Assign {
        #[arg(value_parser = parse_scope)]
        scope: String,
        #[arg(value_parser = parse_target)]
        target: String,
        pid: u32,
    },
    Remove {
        #[arg(value_parser = parse_scope)]
        scope: String,
        #[arg(value_parser = parse_target)]
        target: String,
    },
    Terminate {
        #[arg(value_parser = parse_scope)]
        scope: String,
        #[arg(value_parser = parse_target)]
        target: String,
    },
    Kill {
        #[arg(value_parser = parse_scope)]
        scope: String,
        #[arg(value_parser = parse_target)]
        target: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PamCommand {
    /// Report PAM integration status.
    Status,
    /// Activate the managed PAM block.
    Activate,
    /// Deactivate the managed PAM block.
    Deactivate,
}

pub fn parse_session_id(value: &str) -> Result<String, String> {
    if value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(value.to_owned())
    } else {
        Err("session ID must be exactly 32 lowercase hexadecimal digits".to_owned())
    }
}

#[derive(Clone, Debug)]
pub struct Payload(pub Vec<u8>);
fn parse_payload(value: &str) -> Result<Payload, String> {
    if value.len() > 8192
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("payload must be at most 4096 hexadecimal-encoded bytes".into());
    }
    Ok(Payload(
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("validated hex"))
            .collect(),
    ))
}
fn parse_seat(value: &str) -> Result<String, String> {
    seat_context::validate_seat(value).map_err(|e| e.to_string())?;
    Ok(value.into())
}
fn parse_scope(value: &str) -> Result<String, String> {
    ScopeId::parse(value)
        .map(String::from)
        .map_err(|error| error.to_string())
}
fn parse_domain(value: &str) -> Result<String, String> {
    let scope = ScopeId::parse(value).map_err(|error| error.to_string())?;
    if scope.segments().count() == 1 {
        Ok(value.to_owned())
    } else {
        Err("domain must be one portable scope segment".into())
    }
}
fn parse_target(value: &str) -> Result<String, String> {
    TargetId::parse(value)
        .map(String::from)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    const SID: &str = "0123456789abcdef0123456789abcdef";
    const SCOPE: &str = "sessiond/user/1000/session/0123456789abcdef0123456789abcdef";

    #[test]
    fn parses_every_command_group() {
        for args in [
            vec!["loginctl", "seat", "list"],
            vec!["loginctl", "seat", "context", "seat/empty", "list"],
            vec!["loginctl", "seat", "status"],
            vec!["loginctl", "seat", "context", "seat0", "list"],
            vec!["loginctl", "seat", "disconnect", "--connection-fd", "3"],
            vec![
                "loginctl",
                "seat",
                "context",
                "seat0",
                "create",
                "--vt",
                "7",
                "--",
                "trusted-controller",
            ],
            vec![
                "loginctl",
                "seat",
                "context",
                "seat1",
                "grant",
                "--authority-fd",
                "3",
                "1000",
            ],
            vec![
                "loginctl",
                "seat",
                "context",
                "seat0",
                "foreground",
                "01900000-0000-7000-8000-000000000000",
            ],
            vec!["loginctl", "seat", "assign", "/dev/dri/card0", "seat1"],
            vec!["loginctl", "seat", "unassign", "/dev/dri/card0"],
            vec![
                "loginctl",
                "seat",
                "context",
                "seat0",
                "open-access",
                "seat-powerd",
                "--authority-fd",
                "3",
            ],
            vec!["loginctl", "session", "list"],
            vec!["loginctl", "session", "close", SID],
            vec!["loginctl", "scope", "list"],
            vec!["loginctl", "scope", "list", "sessiond"],
            vec!["loginctl", "scope", "show", SCOPE],
            vec!["loginctl", "scope", "of", "123", "--domain", "sessiond"],
            vec!["loginctl", "scope", "create", SCOPE],
            vec!["loginctl", "scope", "move", "123", SCOPE],
            vec!["loginctl", "scope", "remove", SCOPE],
            vec!["loginctl", "scope", "terminate", SCOPE],
            vec!["loginctl", "scope", "kill", SCOPE],
            vec!["loginctl", "scope", "target", "list", SCOPE],
            vec!["loginctl", "scope", "target", "show", SCOPE, "master"],
            vec![
                "loginctl", "scope", "target", "assign", SCOPE, "master", "123",
            ],
            vec!["loginctl", "scope", "target", "remove", SCOPE, "master"],
            vec!["loginctl", "scope", "target", "terminate", SCOPE, "master"],
            vec!["loginctl", "scope", "target", "kill", SCOPE, "master"],
            vec!["loginctl", "scope", "watch", SCOPE],
            vec!["loginctl", "pam", "status"],
            vec!["loginctl", "pam", "activate"],
            vec!["loginctl", "pam", "deactivate"],
        ] {
            Args::try_parse_from(args).expect("command parses");
        }
    }

    #[test]
    fn rejects_malformed_protocol_arguments() {
        let sid = Args::try_parse_from(["loginctl", "session", "close", "bad"])
            .expect_err("invalid session is rejected");
        assert_eq!(sid.kind(), ErrorKind::ValueValidation);

        let scope = Args::try_parse_from(["loginctl", "scope", "kill", "/absolute"])
            .expect_err("invalid scope is rejected");
        assert_eq!(scope.kind(), ErrorKind::ValueValidation);

        let seat = Args::try_parse_from(["loginctl", "seat", "assign", "/dev/null", "not/a/seat"])
            .expect_err("invalid seat is rejected");
        assert_eq!(seat.kind(), ErrorKind::ValueValidation);
        assert!(Args::try_parse_from(["loginctl", "seat", "refresh", "seat0"]).is_err());
        assert!(Args::try_parse_from(["loginctl", "acl", "status"]).is_err());
        for id in [
            "bad",
            "01900000-0000-4000-8000-000000000000",
            "01900000-0000-7000-C000-000000000000",
        ] {
            assert!(
                Args::try_parse_from(["loginctl", "seat", "context", "seat0", "remove", id])
                    .is_err()
            );
        }
    }
}
