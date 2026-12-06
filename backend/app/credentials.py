from dataclasses import dataclass
from typing import Protocol
import asyncssh
import httpx
from .config import settings

@dataclass
class SSHCredential:
    client_keys: list
    client_certs: list

class CredentialProvider(Protocol):
    async def get(self, reference: str) -> SSHCredential: ...

class OpenBaoStaticKeyProvider:
    async def get(self, reference: str) -> SSHCredential:
        async with httpx.AsyncClient(base_url=settings.bao_addr, timeout=10, trust_env=False) as client:
            login = await client.post("/v1/auth/approle/login", json={
                "role_id": settings.bao_role_id, "secret_id": settings.bao_secret_id})
            login.raise_for_status()
            token = login.json()["auth"]["client_token"]
            headers = {"X-Vault-Token": token}
            try:
                response = await client.get(f"/v1/secret/data/securegate/ssh/{reference}", headers=headers)
                response.raise_for_status()
                key = asyncssh.import_private_key(response.json()["data"]["data"]["private_key"])
                return SSHCredential([key], [])
            finally:
                await client.post("/v1/auth/token/revoke-self", headers=headers)
