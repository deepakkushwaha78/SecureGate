#!/bin/sh
# Development helper: OpenBao must already be initialized, unsealed, and authenticated.
set -eu
bao secrets list | awk '$1 == "secret/" {found=1} END {exit !found}' || bao secrets enable -path=secret kv-v2
bao auth list | awk '$1 == "approle/" {found=1} END {exit !found}' || bao auth enable approle
bao policy write securegate-backend /openbao/config/policy-backend.hcl
bao write auth/approle/role/securegate token_policies=securegate-backend token_ttl=5m token_max_ttl=10m secret_id_ttl=24h
printf 'Role ID (store in .env):\n'
bao read -field=role_id auth/approle/role/securegate/role-id
printf '\nSecret ID (store securely in .env; rotate within 24 hours):\n'
bao write -field=secret_id -f auth/approle/role/securegate/secret-id
