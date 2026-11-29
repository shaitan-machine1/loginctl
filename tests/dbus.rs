use dbus::blocking::Connection;
use dbus::channel::MatchingReceiver;
use dbus::message::MatchRule;
use dbus_crossroads::Crossroads;
use loginctl::{
    admin,
    cli::{ContextCommand, ScopeCommand, SeatCommand, SessionCommand},
    config::Config,
};
use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
const CONTEXT_ID: &str = "01900000-0000-7000-8000-000000000002";
const SESSION: &str = "0123456789abcdef0123456789abcdef";
const MISSING_MASTER: &str = "1123456789abcdef0123456789abcdef";
const REMOVED: &str = "2123456789abcdef0123456789abcdef";
fn session_error(kind: &str) -> dbus::MethodErr {
    dbus::MethodErr::from((
        format!("org.SGLogin.Sessiond1.Error.{kind}"),
        "deliberate fixture result",
    ))
}
struct PrivateBus {
    pid: i32,
    old_address: Option<String>,
}
impl PrivateBus {
    fn start() -> Self {
        let output = Command::new("dbus-daemon")
            .args(["--session", "--fork", "--print-address=1", "--print-pid=1"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines = stdout.lines();
        let address = lines.next().unwrap().to_owned();
        let pid = lines.next().unwrap().parse().unwrap();
        let old_address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS").ok();
        // One integration test in this process, restored after all connections.
        unsafe { std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", address) };
        Self { pid, old_address }
    }
}
impl Drop for PrivateBus {
    fn drop(&mut self) {
        unsafe {
            if let Some(address) = &self.old_address {
                std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", address);
            } else {
                std::env::remove_var("DBUS_SYSTEM_BUS_ADDRESS");
            }
            libc::kill(self.pid, libc::SIGTERM);
        }
    }
}
struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn start(events: Arc<Mutex<Vec<String>>>) -> Self {
        let connection = Connection::new_system().unwrap();
        connection
            .request_name(seat_context::BUS_NAME, false, false, true)
            .unwrap();
        connection
            .request_name(lib_sessiond::bus::BUS_NAME, false, false, true)
            .unwrap();
        let mut crossroads = Crossroads::new();
        let session = crossroads.register(lib_sessiond::bus::INTERFACE_NAME, |builder| {
            builder.method("ListSessions", (), ("sessions",), |_, _, ()| {
                Ok((vec![
                    (SESSION.to_owned(), 1000u32, "/run/user/1000".to_owned()),
                    (MISSING_MASTER.to_owned(), 7u32, "/run/user/7".to_owned()),
                    (REMOVED.to_owned(), 8u32, "/run/user/8".to_owned()),
                ],))
            });
            builder.method(
                "GetSessionMasterPid",
                ("sid",),
                ("pid", "start_time"),
                |_, _, (sid,): (String,)| match sid.as_str() {
                    SESSION => Ok((42u32, 99u64)),
                    MISSING_MASTER => Err(session_error("MasterNotRecorded")),
                    REMOVED => Err(session_error("SessionNotFound")),
                    _ => Err(session_error("BackendError")),
                },
            );
            builder.method(
                "CloseSession",
                ("sid",),
                (),
                |_, _, (sid,): (String,)| match sid.as_str() {
                    SESSION => Ok(()),
                    MISSING_MASTER => Err(session_error("Pending")),
                    _ => Err(session_error("InvalidArgument")),
                },
            );
        });
        let seats = crossroads.register(seat_context::INTERFACE_NAME, |builder| {
            builder.method("ListContexts", (), ("contexts",), |_, _, ()| {
                Ok((vec![seat_context::ContextInfo {
                    id: CONTEXT_ID.parse().unwrap(),
                    vt: 7,
                    seat: "seat0".into(), master_pid: 42, master_start_time: 99,
                    active: true,
                    foreground: true,
                    effective: true,
                }],))
            });
            builder.method(
                "CreateContext",
                ("seat", "vt"),
                ("authority", "id"),
                |_, peers: &mut Vec<UnixStream>, (seat, vt): (String, u32)| {
                    assert_eq!(seat, "seat0");
                    assert_eq!(vt, 7);
                    let (endpoint, peer) = UnixStream::pair().unwrap();
                    peers.push(peer);
                    Ok((
                        unsafe { dbus::arg::OwnedFd::new(endpoint.into_raw_fd()) },
                        CONTEXT_ID.to_owned(),
                    ))
                },
            );
            builder.method(
                "OpenConnection",
                ("service", "authority", "payload"),
                ("id", "endpoint"),
                |_, peers: &mut Vec<UnixStream>, (service, _authority, payload): (String, dbus::arg::OwnedFd, Vec<u8>)| {
                    assert_eq!(service, "seat-deviced"); assert!(payload.is_empty());
                    let (endpoint, peer) = UnixStream::pair().unwrap();
                    peers.push(peer);
                    Ok((
                        CONTEXT_ID.to_owned(),
                        unsafe { dbus::arg::OwnedFd::new(endpoint.into_raw_fd()) },
                    ))
                },
            );
            for method in [
                "ActivateContext",
                "DeactivateContext",
                "MoveToForeground",
                "RemoveContextById",
            ] {
                builder.method(method, ("id",), (), |_, _, (id,): (String,)| {
                    assert_eq!(id, CONTEXT_ID);
                    Ok(())
                });
            }
            builder.method("GetContext", ("id",), ("context",), |_, _, (id,): (String,)| {
                assert_eq!(id, CONTEXT_ID);
                Ok((seat_context::ContextInfo {
                    id: id.parse().unwrap(), seat: "seat0".into(), vt: 7,
                    master_pid: 42, master_start_time: 99,
                    active: true, foreground: true, effective: true,
                },))
            });
            let opened = events.clone();
            builder.method("OpenAccess", ("service", "authority", "payload"), ("id",), move |_, _, (service, _authority, payload): (String, dbus::arg::OwnedFd, Vec<u8>)| {
                assert_eq!(service, "seat-deviced");
                assert_eq!(payload, [1, 0, 0, 3, 232]);
                opened.lock().unwrap().push("open-acl:1000".into());
                Ok((CONTEXT_ID.to_owned(),))
            });
            let closed = events.clone();
            builder.method("CloseAccess", ("service", "authority", "id"), (), move |_, _, (service, _authority, id): (String, dbus::arg::OwnedFd, String)| {
                assert_eq!(service, "seat-deviced"); assert_eq!(id, CONTEXT_ID);
                closed.lock().unwrap().push("close-acl".into()); Ok(())
            });
        });
        crossroads.insert(
            lib_sessiond::bus::OBJECT_PATH,
            &[session],
            Vec::<UnixStream>::new(),
        );
        crossroads.insert(
            seat_context::OBJECT_PATH,
            &[seats],
            Vec::<UnixStream>::new(),
        );
        connection.start_receive(
            MatchRule::new_method_call(),
            Box::new(move |message, connection| {
                crossroads.handle_message(message, connection).unwrap();
                true
            }),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                connection.process(Duration::from_millis(20)).unwrap();
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}
#[test]
fn native_context_access_root_owner_and_unchanged_session_scope_clients() {
    let _bus = PrivateBus::start();
    let events = Arc::new(Mutex::new(Vec::new()));
    let first = Server::start(events.clone());
    let config = Config::parse("pam_file = \"/etc/pam.d/system-login\"\n").unwrap();
    assert!(events.lock().unwrap().is_empty());
    if unsafe { libc::geteuid() } == 0 {
        let client = seat_context::Client::system_with_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            admin::seat_with_config(SeatCommand::List, 2, &config).unwrap(),
            "CONTEXT SEAT\nseat0\n"
        );
        let context = client.create_context("seat0", 7).unwrap();
        assert_eq!(context.id.to_string(), CONTEXT_ID);
        let connection = client
            .open_connection("seat-deviced", context.as_fd(), &[])
            .unwrap();
        assert_eq!(connection.id.to_string(), CONTEXT_ID);
        assert_ne!(
            unsafe { libc::fcntl(connection.as_fd().as_raw_fd(), libc::F_GETFD) }
                & libc::FD_CLOEXEC,
            0
        );
        let listed = admin::seat(
            SeatCommand::Context {
                seat: "seat0".into(),
                command: ContextCommand::List,
            },
            2,
        )
        .unwrap();
        assert!(listed.contains("seat0  7  42  99  true  true  true"));
        assert!(!listed.contains("PHASE"));
        for command in [
            ContextCommand::Activate {
                context: context.id,
            },
            ContextCommand::Deactivate {
                context: context.id,
            },
            ContextCommand::Foreground {
                context: context.id,
            },
        ] {
            admin::seat(
                SeatCommand::Context {
                    seat: "seat0".into(),
                    command,
                },
                2,
            )
            .unwrap();
        }
        let grant = loginctl::context::contexts_with_client(
            "seat0",
            ContextCommand::Grant {
                authority_fd: context.as_fd().as_raw_fd(),
                uid: 1000,
            },
            &client,
        )
        .unwrap();
        assert!(grant.contains(CONTEXT_ID));
        loginctl::context::contexts_with_client(
            "seat0",
            ContextCommand::Revoke {
                authority_fd: context.as_fd().as_raw_fd(),
                access: CONTEXT_ID.parse().unwrap(),
            },
            &client,
        )
        .unwrap();
        assert_eq!(*events.lock().unwrap(), ["open-acl:1000", "close-acl"]);
        assert!(loginctl::context::contexts_with_client(
            "seat-other",
            ContextCommand::Activate {
                context: context.id
            },
            &client
        )
        .is_err());
    } else {
        let client = seat_context::Client::system()
            .err()
            .expect("nonroot mock must not impersonate root service");
        assert_eq!(
            client.name().and_then(seat_context::ErrorKind::from_name),
            Some(seat_context::ErrorKind::NotAuthorized)
        );
    }
    let (endpoint, peer) = UnixStream::pair().unwrap();
    assert!(admin::seat(
        SeatCommand::Disconnect {
            connection_fd: endpoint.as_raw_fd()
        },
        1
    )
    .unwrap()
    .contains("does not certify device withdrawal"));
    let mut byte = [0];
    assert_eq!(std::io::Read::read(&mut &peer, &mut byte).unwrap(), 0);
    // Session commands never read daemon configuration or local containment.
    // A nonroot mock is not permitted to impersonate sessiond, even for reads.
    if unsafe { libc::geteuid() } == 0 {
        let listing = admin::session(SessionCommand::List, 2).unwrap();
        assert!(listing.lines().next().unwrap().contains("RUNTIME_DIR"));
        assert!(listing.contains("/run/user/1000") && listing.contains("42  99"));
        assert!(listing.contains(MISSING_MASTER));
        assert!(!listing.contains(REMOVED));
        assert!(admin::session(
            SessionCommand::Close {
                session: SESSION.into()
            },
            2
        )
        .unwrap()
        .contains("Closed session"));
        let pending = admin::session(
            SessionCommand::Close {
                session: MISSING_MASTER.into(),
            },
            2,
        )
        .unwrap_err();
        assert_eq!(
            pending.downcast_ref::<lib_sessiond::Error>().unwrap().code,
            lib_sessiond::ErrorCode::Pending
        );
        assert!(loginctl::output::failure(&pending).contains("org.SGLogin.Sessiond1.Error.Pending"));
        let rejected = admin::session(
            SessionCommand::Close {
                session: REMOVED.into(),
            },
            2,
        )
        .unwrap_err();
        assert!(loginctl::output::failure(&rejected).contains("InvalidArgument"));
    } else {
        let rejected = admin::session(SessionCommand::List, 2).unwrap_err();
        assert_eq!(
            rejected.downcast_ref::<lib_sessiond::Error>().unwrap().code,
            lib_sessiond::ErrorCode::NotAuthorized
        );
    }
    drop(first);
    let absent = admin::session(SessionCommand::List, 1).unwrap_err();
    assert!(format!("{absent:#}").contains("sessiond service is unavailable"));
    let unavailable = admin::seat(
        SeatCommand::Context {
            seat: "seat0".into(),
            command: ContextCommand::List,
        },
        1,
    )
    .unwrap_err();
    assert!(format!("{unavailable:#}").contains("seat-contextd service is unavailable"));
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("test")).unwrap();
    std::fs::create_dir(root.path().join("test/child")).unwrap();
    assert!(admin::scope(
        ScopeCommand::List {
            prefix: Some("test".into())
        },
        root.path(),
        1
    )
    .unwrap()
    .contains("test/child"));
}
