# Implementation status

Implemented in the first build: service layout, Compose, baseline migration, local authentication/admin CLI, user creation API, VM registration/disable and assignment APIs, OpenBao credential provider, pinned SSH bridge, database tickets/concurrency accounting, audit API, browser login/machines/terminal, and automated security/transport tests.

Before Phase 1 sign-off:

- Run the documented full-stack OpenBao → real EC2 browser validation.
- Add optional host-key capture with explicit independent approval. Registration/editing and approved key rotation are available in the console.
- Extend end-to-end tests to containerized OpenSSH and real OpenBao; test browser disconnect/SSH-drop cleanup under load.
- Add pre-commit secret scanning and a CI pipeline, review dependency/image updates.
- Validate trusted-proxy handling, audit retention, ticket history cleanup, backups, and operational secret rotation.

The console now includes user/inventory/access management, live session listing and termination, audit filtering/export, and security policy visibility.

Completed in the groups/MFA release:

- Group creation/editing/disable, user membership, machine grants, and environment grants covering current/future VMs.
- Shared authorization checks for inventory, tickets, WebSockets, and active-terminal revocation.
- Authenticator enrollment with QR/manual keys, encrypted seeds, one-use recovery codes, and OTP replay protection.
- Password changes, session token rotation, self-service session revocation, and operator MFA reset.
- Additive Alembic migration and automated permission/security/browser tests.

Deferred at the user's request: OIDC/SSO provider integration. Remaining later work: custom administrative roles, enforced-MFA policies, nested groups, automatic MFA key rotation, and high availability. A future credential provider can issue ephemeral SSH certificates without changing the bridge's credentials contract.


Completed in the recording release: encrypted output/resize artifacts, per-record/session storage limits, admin playback and export with audit events, manual deletion, expiry cleanup and crash/partial status. Recording is optional per deployment and does not backfill earlier sessions. External object storage, immutable retention, key rotation and input/command-level recording remain future work.

Windows RDP release: explicit SSH/RDP inventory, independently approved SHA256
RDP certificate pins, NLA-only guacd gateway, vault-backed Windows passwords,
shared access/ticket/revocation controls, browser desktop input and encrypted
read-only desktop recording replay. See `windows-rdp.md` for deployment,
network restrictions, supported controls and actual-Windows validation limits.
