# loginctl

Synchronous administration for independent sessiond, seat-contextd,
seat-deviced and seat-powerd components. No executor, implicit sudo, service
activation or fallback to another seat owner. Missing components do not break
unrelated command groups. Exact public SDK revisions are in Cargo.toml/Cargo.lock.

## Native seats and contexts

```text
loginctl seat list|status
loginctl seat assign DEVICE SEAT
loginctl seat unassign DEVICE
loginctl seat context SEAT list
loginctl seat context SEAT show|activate|deactivate|foreground|remove CONTEXT
loginctl seat context SEAT create [--vt VT] [--activate] -- TRUSTED-CONTROLLER [ARGS...]
loginctl seat context SEAT grant --authority-fd FD UID
loginctl seat context SEAT revoke --authority-fd FD ACCESS
loginctl seat context SEAT open-access SERVICE --authority-fd FD [--payload HEX]
loginctl seat context SEAT close-access SERVICE --authority-fd FD ACCESS
loginctl seat disconnect --connection-fd FD
```

One pinned all-seat context owner supplies observations. Seat listing means seats
with live contexts, not a hardware/existence registry. Contexts on empty seats are
valid. Context IDs and access IDs are canonical UUIDv7 identifiers, not credentials
or login-session IDs. Public observations do not authorize mutation. Administrative
ID operations require root; access operations require the possessed authority FD.
The explicit seat must match the context. Removal does not terminate processes.

Context creation delegates full authority to an explicitly trusted controller and
checks removal after its exit. It does not activate unless requested; VT zero
means no VT. Never delegate this capability straight into an ordinary application.
Trusted clients retain the authority descriptor and environment marker with
CLOEXEC; only deliberately selected trusted children may inherit them. Ordinary
children must receive neither. `grant` creates one explicit UID demand and prints
its access ID; `revoke` closes that demand, not every demand for a UID.

Assignment commands update persistent udev rules for the complete ID_FOR_SEAT
group and trigger processing. Seat-deviced continuously reconciles assignment,
hotplug and device identity, withdrawing old access before destination grants.
There is no flush/refresh phase or configured participant coordinator. Status
separates observed hardware topology, access classes and persistent assignments.
ACL removal cannot revoke already-open descriptions. A timeout, EOF or vanished
process is not proof of completed physical withdrawal.

## Power

```text
loginctl power status|capabilities|inhibitors
loginctl power suspend|poweroff|reboot
loginctl power inhibit [--what sleep:shutdown] [--mode block] -- COMMAND [ARGS...]
```

Root uses the verified-root system route; other callers need their own native
access through retained authority. Inhibition holds an FD only while COMMAND
runs and does not delegate authority to that command. Effects return admission,
not completed suspend/shutdown. There is no blind replay after a lost response,
shell power fallback, hibernate or unsupported-operation success stub.

## Sessions, scopes and PAM

```text
loginctl session list
loginctl session close SESSION
loginctl scope list [PREFIX]
loginctl scope show|remove|terminate|kill|watch SCOPE
loginctl scope of PID [--domain DOMAIN]
loginctl scope create SCOPE
loginctl scope move PID SCOPE
loginctl scope target list SCOPE
loginctl scope target show|remove|terminate|kill SCOPE TARGET
loginctl scope target assign SCOPE TARGET PID
loginctl pam status|activate|deactivate
```

Session queries and close use sessiond's blocking daemon client, not direct local
containment inventory. Close success proves session-tree removal, not later
shared manager/runtime reconciliation; Pending/errors are not success. Scope
commands use daemonless lib-scoped. `--cgroup-root` selects their mount; callers
must avoid disrupting sessiond-owned coordination. Scope removal is single-node,
not recursive. Target removal only unregisters tracking.

`--timeout-seconds` bounds blocking operations. PAM commands read the strict
`/etc/loginctl.conf` setting `pam_file = "/etc/pam.d/system-login"`; retired
`seats` settings are rejected. Activation inserts the named `sessiond-session`
include before the sole active session pam_env anchor, or replaces an existing
well-formed marked block in place. Outside text/metadata are preserved and a
backup is made. Deactivation removes that block. Malformed/ambiguous markers are
rejected. The tool does not decide the included required-core/optional-readiness
policy or certify module availability. Builds/tests never activate installed PAM.

## Validation

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
./tests/pam-env.sh
```

Private-bus tests use mock services and disposable scope trees. Ordinary-user
runs verify non-root owner rejection; root-owner cases can run with the built
test executable inside an isolated user/network namespace, never Cargo as root.
Tests do not use production PAM, assignments, devices or cgroups. Synthetic
results are not graphical-login, physical revocation or power-effect acceptance.
