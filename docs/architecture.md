# Architecture

Browser → Nginx HTTPS/WSS → FastAPI → PostgreSQL, OpenBao, target SSH.

Windows uses Browser → Nginx WSS → FastAPI → internal guacd → target RDP/NLA.
Machine and ticket protocols are explicit. RDP shares account authentication,
group authorization, concurrency limits, lease renewal and termination. The
backend owns the Guacamole handshake, retrieves only the vault password and
pins the independently approved RDP certificate SHA256 fingerprint. Only bounded
input instructions reach guacd; credentials and connection IDs are never sent
to the browser. Both desktop and terminal outputs use encrypted recording
artifacts, with an authenticated format in their header. See the Windows guide.

PostgreSQL owns users, hashed opaque sessions, VM inventory, assignments, audit records, login-attempt counters, and hashed one-use terminal tickets. A ticket expires after 30 seconds. Its active lease expires if the backend crashes; active connections renew their lease every five seconds. Row locks serialize per-user connection admission across workers.

Cookie sessions have absolute and idle expiry. Mutations require a same-origin request and custom CSRF header. The WebSocket requires the configured Origin and an unused ticket; access is checked again during connection admission and throughout the session.

`CredentialProvider` returns SSH keys/certificates. The static OpenBao implementation logs in with AppRole, reads a KV v2 key into memory, and revokes the resulting token. The SSH bridge builds known-hosts data from an approved public key, verifies its algorithm/fingerprint consistency, and requires AsyncSSH host verification.

Binary frames carry terminal bytes. Text frames carry resize or ping controls. Terminal input is limited to 64 KiB per frame, control frames to 1 KiB. Input activity controls terminal idle expiry; ping and resize do not extend it. Pump tasks are canceled and awaited on exit; context managers close the process and SSH connection. Every admitted connection writes start and end audit events.

Only Nginx is published, bound to localhost. The backend uses the proxy address for login rate accounting, which gives local deployment a conservative shared limit. Before remote use, configure trusted proxy addresses and verified forwarding headers to support accurate per-client limits and audit IPs.


## Administration console

The console uses server-enforced admin routes for inventory, users, individual grants, terminal history, and audits. Administrative list APIs return `{items, total}` with bounded `limit` and `offset` pagination. Inventory, people, assignments, and audit lists support search; machine and audit views also support status/outcome filters. Audit CSV export contains only the displayed page and escapes spreadsheet formula prefixes.

The registration wizard accepts a credential reference and independently approved public host key. The OpenBao provider remains read-only; private-key provisioning is a vault administrator operation. Machine edits validate both key and fingerprint together. Disabling a user revokes every browser session; disabling a machine or removing a grant blocks admission and is detected by existing terminals at their next five-second access check.

Administrators can terminate a terminal by marking its ticket ended. The bridge monitor checks that flag, stops its pump tasks, and closes SSH through the existing cleanup path. Session lists use consumed tickets with connection leases, and never return ticket hashes or tokens. Administrator accounts are protected against disabling through the console.

Overview statistics are database aggregates. Enabled inventory status indicates permission to connect, not SSH reachability. Gateway status checks the API/database health endpoint; it does not claim cloud or credential-store availability. Security policy values are read from backend settings and are read-only in the UI.


## Group and MFA release

Groups have explicit memberships, VM grants, and exact environment grants. Authorization is an additive union of direct assignments and enabled groups, shared by all four access-check paths. The migration adds seven new tables without rewriting existing users, VM pins, assignments, or sessions.

MFA uses encrypted TOTP seeds and hashed one-use recovery codes. Password-only login on an enrolled account returns an MFA challenge and never creates a browser session. Enrollment confirmation and proof verification serialize on the account, with monotonic TOTP counters to prevent replay. Per-account security-attempt limits complement login IP limits. Password changes rotate the current opaque token and revoke other browser sessions. Operator recovery is a local CLI action and revokes every session. See the groups/MFA guide for operational details.


## Session recording

The SSH bridge records output before delivering it to the browser and records resize controls. Input frames and credential-provider data do not enter the recorder. Encrypted, ordered per-session artifacts live in a separate persistent volume; database metadata links them to terminal tickets. Completed files have a final authenticated frame and a digest checked before replay. Administrators access recordings through cookie-authenticated, audited APIs. The client player renders bytes in a read-only xterm instance. See the recording guide for quotas, retention, partial/crash behavior and operational boundaries.
