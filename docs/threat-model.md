# Phase 1 threat model

- Credential leakage: private keys never enter application tables, API responses, terminal control frames, or application logs. Keys are held in process memory; dropping references is not a guarantee of secure memory erasure.
- Session theft: HttpOnly/Secure/SameSite Strict cookies; stored token hashes; idle/absolute expiry; server-side logout. Passwords use Argon2id.
- Cross-origin requests: exact Origin validation plus custom mutation header; WebSocket connections require a one-use 30-second ticket and matching Origin.
- Unauthorized access: active user/VM and assignment checks at admission and every five seconds. Admins have explicit global VM access.
- Host spoofing: approved public-key pin; mismatches hard-fail and are audited. No automatic trust-on-first-use.
- Resource exhaustion: database-backed login limit, Nginx login limiter, per-user connection cap, idle/absolute terminal duration, bounded frames and SSH drain backpressure.
- Backend crash: lease expiry releases admission capacity; the OS closes transports. Abrupt process/host termination cannot guarantee an end audit record.

Remaining deployment work includes production TLS, secret rotation/operational procedures, trusted proxy source IPs, network egress controls, dependency pinning/scanning, backup/recovery, and load testing. An administrator controls target hosts and credentials, so registration privileges are trusted. Arbitrary host registration must remain an admin-only capability.
