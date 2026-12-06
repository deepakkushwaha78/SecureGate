# Groups and account security

## Group access

Open **Groups → Create group**, then **Manage access**:

1. Add individual users under **Members**.
2. Grant specific machines under **Machines**, or grant an environment under **Environments**.
3. Users see enabled machines permitted by any direct assignment or enabled group.

Environment grants match the VM's environment string exactly. They cover **all existing and future machines with that label**. Moving a VM between environments changes who inherits access. Review production environment grants carefully before applying them.

Access is additive. Removing one grant does not remove access supplied by another group or direct assignment. Disabling a group suspends its inherited permissions while preserving its membership and grants for later re-enabling. Administrator access remains global. There is no nested-group or deny-rule support in this release.

The same database authorization expression drives the machine list, ticket issue, WebSocket admission, and periodic terminal checks. Revocation is applied to active terminals at the next five-second monitor check. Group actions and target IDs are audited.

## MFA enrollment

Each user opens **My security → Set up MFA**, enters their current password, scans the QR code with an authenticator app, and confirms a six-digit code. Manual setup keys are also supported. Pending enrollment expires in ten minutes. MFA is enabled only after successful confirmation; existing accounts are not silently enrolled.

Download the ten recovery codes and keep them private. Each code works once and can replace an authenticator code during sign-in or account security changes. Recovery codes are shown only when created. Replacing them invalidates all previous codes.

Sign-in first checks the password, then requests an authenticator or recovery code. A password-only attempt for an MFA-enabled account does not create an authenticated session. Accepted TOTP counters are stored and serialized with row locks, preventing the same time step from being reused in concurrent requests. Codes have a one-step clock allowance; after an accepted code, use a fresh code for another action.

Account security attempts are limited per user, in addition to the existing IP-based login limits. MFA enrollment, disablement and password changes revoke other browser sessions. Password changes also rotate the current session token. **My security** lists the user's own active browser sessions and supports revocation; a user cannot inspect or revoke another user's sessions.

## Encryption key

Set `MFA_ENCRYPTION_KEY` once in the backend environment. Generate a Fernet key using the installed backend dependencies:

```sh
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

TOTP seeds, including pending enrollment seeds, are encrypted before storage. Recovery codes are random high-entropy values; only their SHA256 hashes are stored. QR images and manual setup keys are returned only to an authenticated, password-verified enrollment request. These responses are not cached.

Back up the encryption key separately and securely alongside database recovery material. Do not regenerate it on container restart. Missing or wrong encryption keys fail closed for TOTP verification. There is no automatic key-rotation workflow yet. Recovery codes remain usable if the encryption key is unavailable, allowing a user to disable and re-enroll MFA once the deployment is repaired.

## Lost authenticator and recovery codes

A trusted operator with local container access can reset an account's MFA:

```sh
docker compose exec backend python -m app.cli reset-mfa --username USERNAME
```

This removes the enrollment and recovery codes, revokes **all** browser sessions for the user, and records an audit event. It preserves the account password and access assignments. After the operator verifies the person's identity, the user signs in with their password and enrolls again. This is deliberately a server-operator operation, not a regular user's API capability.

## References

The implementation uses [PyOTP](https://pyauth.github.io/pyotp/) for authenticator provisioning and OTP calculation, and [cryptography Fernet](https://cryptography.io/en/stable/fernet/) for authenticated seed encryption.
