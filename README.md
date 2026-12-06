# SecureGate

Identity-based browser access to SSH terminals and Windows RDP desktops. The backend retrieves credentials from OpenBao; browsers receive terminal output or desktop displays, never stored login credentials.

This is a working access gateway with an administration console. It includes a React/xterm terminal, FastAPI authentication and administration APIs, PostgreSQL sessions and assignments, single-use terminal tickets, OpenBao AppRole integration, pinned SSH host keys, and audit events. TLS terminates at Nginx.

Start with [the setup guide](docs/setup.md). The stack listens on **https://localhost:8443** after initialization. OpenBao must be initialized and unsealed; the application does not initialize it automatically or retain root/unseal keys.

```sh
cp .env.example .env
# Set POSTGRES_PASSWORD to a random hexadecimal value in .env.
mkdir -p deploy/nginx/tls
openssl req -x509 -newkey rsa:3072 -nodes -days 30 \
  -keyout deploy/nginx/tls/key.pem -out deploy/nginx/tls/cert.pem \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
docker compose up -d --build
```

Initialize OpenBao and configure AppRole using the setup guide, then create an administrator:

```sh
docker compose exec backend python -m app.cli create-admin --username admin --email admin@example.com
```

The console includes:

- A workspace overview with database-backed inventory, identity, session, and audit totals.
- Searchable, paginated machine inventory with a registration wizard, editing, and enable/disable controls.
- User creation, account disable/enable, and immediate browser-session revocation on disable.
- Individual access assignment and revocation.
- Groups, memberships, per-machine group grants, and grants to entire environments.
- Authenticator-app MFA, one-use recovery codes, password changes, and self-service browser session revocation.
- Terminal session history and administrative termination.
- Optional encrypted session recordings with admin replay, export, deletion and retention limits.
- Searchable audit history with outcome filters, event details, and CSV export of the displayed page.
- Read-only security policies, responsive navigation, and a browser SSH terminal that stays open while navigating.

Register a machine from **Machines → Register machine**. Supply the credential reference already provisioned in OpenBao, and independently verify and approve its public host key and fingerprint. Private-key provisioning remains a vault administrator operation; the backend's vault policy remains read-only.

This console does not establish production readiness by itself. SSO, high availability, and production secret/TLS operations remain separate work.

## Development checks

Python 3.12+ and Node 22+ are used by the container builds. For local checks:

```sh
python3 -m venv .venv
.venv/bin/pip install -c backend/requirements.lock -e './backend[test]'
npm ci --prefix frontend
npm run build --prefix frontend
# Use a dedicated PostgreSQL database; tests drop its application tables.
DATABASE_URL=postgresql+psycopg://securegate:test-only@localhost:54329/securegate_test .venv/bin/pytest backend/tests -q
```

Tests refuse to run destructive fixtures unless the database name is `securegate_test`. Tests cover authorization, CSRF, logout, ticket expiry/reuse, concurrency limits, rate limits, WebSocket origin checks and cleanup, SSH transport, host-key rejection, inherited group permissions, MFA replay rejection, recovery codes, and account-session security. A live EC2/OpenBao end-to-end validation remains required before using this outside local development.

See [groups and MFA](docs/groups-and-mfa.md) for enrollment, access inheritance, encryption-key backup, and operator recovery.

See [session recording](docs/session-recording.md) for capture scope, encrypted storage, retention, limits and replay.

See [Windows desktop access](docs/windows-rdp.md) for RDP setup, certificate verification, vault provisioning and validation boundaries.

See [architecture](docs/architecture.md), [threat model](docs/threat-model.md), and [remaining work](docs/roadmap.md).
