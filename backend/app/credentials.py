from dataclasses import dataclass, field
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

async def read_secret(kind: str, reference: str):
    async with httpx.AsyncClient(base_url=settings.bao_addr, timeout=10, trust_env=False) as client:
        login = await client.post("/v1/auth/approle/login", json={
            "role_id": settings.bao_role_id, "secret_id": settings.bao_secret_id})
        login.raise_for_status()
        token = login.json()["auth"]["client_token"]
        headers = {"X-Vault-Token": token}
        try:
            response = await client.get(f"/v1/secret/data/securegate/{kind}/{reference}", headers=headers)
            response.raise_for_status()
            return response.json()["data"]["data"]
        finally:
            await client.post("/v1/auth/token/revoke-self", headers=headers)


class OpenBaoStaticKeyProvider:
    async def get(self, reference: str) -> SSHCredential:
        data = await read_secret("ssh", reference)
        key = asyncssh.import_private_key(data["private_key"])
        return SSHCredential([key], [])


@dataclass
class RDPCredential:
    password: str = field(repr=False)


class OpenBaoRDPProvider:
    async def get(self, reference: str) -> RDPCredential:
        data = await read_secret("rdp", reference)
        password = data.get("password")
        if not isinstance(password, str) or not password or len(password) > 1024 or "\x00" in password:
            raise ValueError("Invalid RDP credential")
        return RDPCredential(password)
