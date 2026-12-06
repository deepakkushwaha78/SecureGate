# Terminal session recording

SecureGate records SSH **terminal output, relative timing and terminal resizes**. It does not capture input frames, authentication credentials, or a VM desktop/video. Commands echoed by the remote shell and sensitive information printed by programs can still appear in output. There is no automatic secret redaction.

## Enable recording

Configure the backend environment:

```dotenv
RECORDING_ENABLED=true
RECORDING_ENCRYPTION_KEY=YOUR_GENERATED_FERNET_KEY
RECORDING_RETENTION_DAYS=7
RECORDING_MAX_BYTES=8388608
RECORDING_TOTAL_BYTES=1073741824
RECORDING_MAX_EVENTS=20000
```

Generate a separate key using the backend dependencies:

```sh
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Keep this key private and back it up. Do not regenerate it on container restart; existing recordings cannot be decrypted with a different key. MFA uses its own separate encryption key. Fresh installations default to recording disabled until configured.

Compose persists artifacts in the `recording-data` volume, mounted at `/var/lib/securegate/recordings`. The backend runs as its unprivileged service user. Directory/file permissions are 0700/0600. Do not commit recordings, exports, keys or volume backups to Git.

After changing configuration, recreate the backend. Only **new connections** are recorded; earlier sessions have no recording. The console displays a recording notice before connection, and an active recording indicator appears in the terminal once recording starts.

## Playback and access

Open **Terminal sessions** after a session ends. An administrator can:

- Replay output with the original timing, ANSI colors, and terminal dimensions.
- Pause, seek, restart, and change playback speed.
- Export decrypted recording JSON for offline handling.
- Delete the recording without deleting session or audit metadata.

Playback, export and deletion require an authenticated administrator. Ordinary users cannot access recordings, including their own sessions. Each successful view/export/deletion is audited. An export is plaintext terminal output: protect downloaded files separately.

## Storage and integrity

Content is kept separately from PostgreSQL audit events. The database holds the terminal-session ID, a random artifact identifier, status, duration, event count, expiry, encrypted size and SHA256 digest. Artifact files contain individually Fernet-encrypted, authenticated frames. Each frame binds its session ID and ordered sequence number. Completed recordings have an authenticated end frame, event count and file digest; missing/reordered/modified data fails playback validation.

This detects file tampering; it is not immutable/WORM storage or a guarantee against an attacker who controls the gateway and encryption keys. There is no external signing or object-store integration in this release.

## Limits, expiry and failures

- Every active recording reserves its configured maximum size. A PostgreSQL advisory lock serializes reservations across workers so concurrent admissions cannot exceed the configured logical storage quota.
- Size is measured in **encrypted bytes**, including frame overhead. The event limit is an additional bound.
- Reaching either per-session limit ends the SSH session. Its retained recording is marked **truncated/partial**. The user can reconnect to start a new session.
- If recording is enabled but storage/encryption is unavailable, the connection closes. SecureGate does not silently continue an unrecorded session.
- Active files cannot be deleted through the API; end the session first.
- Cleanup runs approximately every minute and before recording admission. Expired artifacts are deleted while session/audit metadata remains. Playback is denied immediately after expiry, even before cleanup.
- Full storage blocks new recorded sessions until records expire or an administrator deletes recordings. Unexpired recordings are not automatically evicted to make space.
- Abrupt process/host termination can leave partial recordings. Stale leases are marked **interrupted** after a grace period; complete authenticated frames may be replayed as a partial recording. Corrupt partial files are rejected. Storage reservations for interrupted recordings are conservatively retained until expiry or deletion.
- Old orphan artifacts are removed after a one-hour grace period. Backups, snapshots and downloaded exports have their own retention requirements; deleting the live artifact does not remove those copies.

Back up `recording-data`, PostgreSQL metadata and the recording encryption key together. A dedicated local volume and logical quota do not replace filesystem capacity monitoring. Retention changes apply to new recordings; existing expiry timestamps are retained.
