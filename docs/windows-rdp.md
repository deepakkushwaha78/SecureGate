# Windows desktop access

SecureGate supports SSH terminals and Windows desktops using RDP. No browser
extension or local RDP client is needed. The gateway retrieves the Windows
password from OpenBao; the browser receives Guacamole display instructions.

Browser → HTTPS/WSS → SecureGate → internal guacd → Windows RDP/NLA.

## Deploy the gateway

The Compose stack includes `guacamole/guacd:1.6.0`. It publishes no host port.
The backend and guacd share a dedicated internal control network; guacd also
has an egress network to reach Windows. Never expose port 4822: this daemon
trusts its caller and must be reachable only by the backend.

`RDP_ENABLED=true` enables desktop admission. Compose defaults this switch to
true; standalone backend deployments default to false. `GUACD_HOST` and
`GUACD_PORT` are operator configuration, never browser parameters. Configure
the same HTTPS origin and secure cookies used for SSH.

Before upgrading, back up PostgreSQL, OpenBao data, recording data and the
encryption keys. Build and recreate the application:

```sh
docker compose up -d --build
```

Migration `0004` defaults existing inventory and tickets to SSH. It preserves
users, MFA, group grants, SSH keys and recordings. Connection protocols cannot
be changed on an existing registration; register a separate machine instead.

The vault operator must update the existing read-only backend policy to include
`secret/data/securegate/rdp/*`. From an operator-authenticated OpenBao shell:

```sh
bao policy write securegate-backend /openbao/config/policy-backend.hcl
```

Existing AppRole tokens must have that policy. No root token belongs in backend
settings. Existing manual-unseal and AppRole SecretID rotation requirements
still apply.

## Prepare Windows

Use a Windows edition supporting incoming RDP, with Remote Desktop enabled and
Network Level Authentication required. The chosen local or domain account must
have Remote Desktop login permission. Use the minimum OS rights needed.

Allow inbound TCP 3389 (or your chosen RDP port) only from the gateway. For
private connections in the same VPC, allow the gateway's security group; for a
public endpoint, allow its fixed public egress IP as a `/32`. The gateway/guacd
must be able to reach that port. Do not open RDP to the whole internet.

### Independently verify the RDP certificate

From an independently trusted Windows administrator console, run PowerShell:

```powershell
$listener = Get-CimInstance -Namespace root/cimv2/terminalservices `
  -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
$boundThumbprint = ($listener.SSLCertificateSHA1Hash -replace '\s', '')
if (-not $boundThumbprint) { throw 'Inspect the active RDP certificate binding before continuing.' }
$cert = Get-ChildItem 'Cert:\LocalMachine\My', 'Cert:\LocalMachine\Remote Desktop' |
  Where-Object { $_.Thumbprint -eq $boundThumbprint } | Select-Object -First 1
if (-not $cert) { throw 'The bound RDP certificate was not found. Check the listener and certificate stores.' }
$sha256 = [System.Security.Cryptography.SHA256]::Create()
try {
  ([BitConverter]::ToString($sha256.ComputeHash($cert.RawData))).Replace('-', ':')
} finally { $sha256.Dispose() }
```

Copy this **SHA256** fingerprint, not Windows' usual SHA1 `Thumbprint`. The
registration accepts 64 hexadecimal digits, with optional colons and `sha256:`
prefix. SecureGate requires a matching pin, NLA, and certificate checking;
automatic first-use trust and certificate-ignore modes are disabled. When the
listener's certificate changes, independently verify the replacement and update
the registered fingerprint. A valid login password cannot fix a wrong pin.

### Store the Windows password

From the project directory on the gateway, run:

```sh
python3 scripts/store-rdp-credential.py windows-demo
```

Enter an OpenBao operator token and the Windows password at the hidden prompts.
The helper writes JSON through standard input to
`secret/securegate/rdp/windows-demo`, field `password`. Secrets are not placed
in command arguments or files. The reference name is safe to put in inventory.

### Register and connect

1. Open **Machines → Register machine → RDP · Windows desktop**.
2. Enter the display name, address, RDP port, Windows username and environment.
3. For a domain login, supply the optional domain separately; a UPN username
   such as `operator@example.com` is also accepted.
4. Enter `windows-demo` as the credential reference and approve the verified
   certificate SHA256 fingerprint.
5. Grant access through existing individual, group or environment grants.
6. Click **Connect**. Click the desktop to focus keyboard input. Use the toolbar
   to send Ctrl+Alt+Delete or reconnect.

The first version disables clipboard, file/drive transfers, printing, audio,
microphone, touch and RemoteApp configuration. Browser input is restricted to
validated keyboard, mouse, size and synchronization events. It cannot change
the server, password, protocol or certificate settings.

Ending access disconnects RDP; Windows may retain the disconnected login
session. Use **Windows Sign out**, or an OS session policy, when the Windows
login itself must end. SecureGate's idle, duration and concurrency limits apply
to both SSH and RDP. Access is rechecked every five seconds after connection.

## Auditing and recording

Both protocols use the same short-lived single-use tickets, account login/MFA,
assignments, lease accounting, administrative termination and start/end audit
records. Session history shows SSH or RDP explicitly.

When recording is enabled, RDP records the server's display instruction stream
to the existing encrypted recording store. It does not record the credential
handshake or client input events. Anything visible on the desktop can still
appear in the recording. Admin replay, export, deletion, retention and storage
limits apply to both protocols. Playback is a local read-only renderer and
does not reconnect to Windows. Older SSH recordings retain their original
format and player.

Desktop display data can reach the default **8 MiB encrypted per-session cap**
and **20,000 event cap** much faster than terminal output. Reaching either cap
ends access with a partial recording. Provision capacity and review
`RECORDING_MAX_BYTES`, `RECORDING_MAX_EVENTS` and `RECORDING_TOTAL_BYTES` for your
demo; the maximum configurable per-session size is 128 MiB. Storage or encryption
failures close the connection instead of continuing without recording.

## Validation boundaries

The local deployment has also been checked against a real EC2 Windows Server
2025 Full Base instance using a local account, NLA and an RDP certificate pin
verified against its authenticated EC2 console thumbprint. Browser desktop
rendering and encrypted recording replay were verified. This does not cover
domain-joined servers, every Windows edition, load or production readiness.

Automated tests cover permissions, protocol-bound tickets, parser/input bounds,
private handshakes over TCP, unsupported-daemon rejection, safe error messages,
encrypted recording/replay metadata, storage failure and upgrade preservation.
An actual Windows endpoint is still required to validate its certificate pin,
NLA/domain login, desktop rendering and OS-specific behavior. Mock transport
and browser fixtures do not establish Windows interoperability or production
readiness.

### Browser replay regression check

With Node 22+, Chrome and an isolated PostgreSQL database named
`securegate_test` listening on localhost:54329, run these in separate terminals:

```sh
# Project root. This fixture refuses any database with a different name.
PYTHONPATH=backend .venv/bin/python backend/tests/rdp_replay_fixture.py

# frontend/
npm exec vite -- --host 127.0.0.1 --config tests/rdp-replay.vite.mjs

# frontend/ (CHROME_BIN can select a different Chrome executable)
npm run test:rdp-replay
```

The fixture uses a generated PNG split across `img`, `blob` and `end` events
at different times. The check pauses mid-image, seeks across it, checks the
decoded pixel and completes timed playback without opening a WebSocket. This
covers a real replay deadlock: flushing an unfinished image prevented future
events from delivering its remaining bytes. No real VM or credential is used.

References: [Apache Guacamole RDP configuration](https://guacamole.apache.org/doc/gug/configuring-guacamole.html#rdp),
[protocol documentation](https://guacamole.apache.org/doc/gug/guacamole-protocol.html).
