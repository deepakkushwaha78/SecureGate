# Local setup

## 1. Start the containers

Follow the README to create `.env` and the TLS certificate. Use a hexadecimal database password to avoid URL-escaping requirements. Keep the default loopback port binding for local work. Accept your local self-signed certificate in the browser, or use a locally trusted certificate.

## 2. Initialize and unseal OpenBao

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao operator init -key-shares=1 -key-threshold=1
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao operator unseal
```

The second command prompts for the unseal key. Save the initialization output outside the repository in a secure location. The single-key setup is for local development. After an OpenBao restart, manually unseal it again.

Open an interactive shell to configure it without putting the root token in shell arguments/history:

```sh
docker compose cp deploy/openbao/bootstrap.sh openbao:/tmp/bootstrap.sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao sh
# Inside the container:
bao login -no-print
sh /tmp/bootstrap.sh
```

`bao login` prompts for the root token. Copy the generated Role ID and Secret ID into `BAO_ROLE_ID` and `BAO_SECRET_ID` in your local `.env`. The Secret ID expires in 24 hours; generate a new one with the same bootstrap script as needed. Remove the root CLI token after provisioning with `rm -f ~/.vault-token` inside that container. Keep the root token in your secure offline storage, not in backend settings.

From this authenticated OpenBao shell, load the SSH key using a file copied into the container:

```sh
# From the host, in a separate terminal:
docker compose cp /secure/location/ec2-key.pem openbao:/tmp/ec2-key.pem
# Inside the authenticated OpenBao shell:
bao kv put secret/securegate/ssh/ec2-poc private_key=@/tmp/ec2-key.pem
rm /tmp/ec2-key.pem
```

Use an unencrypted OpenSSH or PEM private key. The backend reads KV v2 at `secret/data/securegate/ssh/<credential_ref>` and revokes its temporary AppRole token after each read. Internal OpenBao HTTP stays on the Compose network; external deployments need appropriately secured service networking.

```sh
docker compose up -d --force-recreate backend
docker compose exec backend python -m app.cli create-admin --username admin --email admin@example.com
```

## 3. Register a VM and assign access

Obtain the server's **public host key** using an independently trusted channel, such as the EC2 console or an existing verified administrative session:

```sh
sudo cat /etc/ssh/ssh_host_ed25519_key.pub
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
```

Review the SHA256 fingerprint before registration. The instance login private key and the server public host key serve different purposes. SecureGate never automatically trusts a scanned key.

Sign in at https://localhost:8443. Open **Machines → Register machine**, enter the connection details and existing credential reference, then paste and approve the public host key and fingerprint. Create teammates under **People**. Use **Access control** for direct machine assignments, or **Groups** for team and environment grants. Users can enroll MFA and manage browser sessions under **My security**. You can inspect **Terminal sessions**, **Audit log**, and **Security policies** from the sidebar.

For scripted provisioning, administrative API calls require the session cookie, `Origin: https://localhost:8443`, and `X-SecureGate-CSRF: 1`. You can execute same-origin `fetch` calls through the browser developer console. For example:

```js
const call = async (path, method, body) => {
  const r = await fetch('/api' + path, {
    method,
    headers: {'Content-Type': 'application/json', 'X-SecureGate-CSRF': '1'},
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  if (!r.ok) throw new Error(await r.text());
  return r.status === 204 ? null : r.json();
};
const vm = await call('/admin/vms', 'POST', {
  hostname: 'ec2-poc', ip_address: 'YOUR_INSTANCE_ADDRESS', port: 22,
  username: 'ubuntu', environment: 'development', credential_ref: 'ec2-poc',
  host_key_pem: 'ssh-ed25519 AAAA_REPLACE_WITH_REAL_PUBLIC_KEY',
  host_key_fingerprint: 'SHA256:REPLACE_WITH_REVIEWED_FINGERPRINT'
});
// Use a unique local password; this example does not create a default account.
const user = await call('/admin/users', 'POST', {
  username: 'operator', email: 'operator@example.com', password: 'REPLACE_WITH_A_UNIQUE_PASSWORD'
});
await call(`/admin/vms/${vm.id}/access/${user.id}`, 'PUT');
```

Refresh the machines page. Admins can connect to all active VMs. Users see only assigned active VMs. Allow outbound TCP 22 from the Docker host and allow the host's public egress address in the EC2 security group. This code does not change AWS resources or security groups.

## 4. EC2 validation

- Open the terminal; verify colors, resize, `top`, and `vim`.
- Confirm an unassigned user cannot list/connect to the machine.
- Register a deliberately wrong, internally consistent host pin for a test VM: connection must fail and produce `host_key_rejected` in `/api/admin/audit`.
- Reuse a ticket and wait past its 30-second expiry: both must fail.
- Log out or remove an assignment while connected: the terminal must close within the monitor interval (about five seconds).
- Close the browser tab and interrupt the SSH service; confirm no orphaned SSH sessions and an audit end event.
- Check API responses, proxy logs, and database rows for absence of private keys.

## Shutdown

`docker compose down` stops the stack and keeps persistent data. OpenBao needs manual unsealing after restart. Do not delete volumes unless you intend to remove stored accounts, audit events, and keys.
