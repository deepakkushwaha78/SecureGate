"""Validate independently approved identities for each connection protocol."""
import re
import asyncssh
from fastapi import HTTPException


def rdp_fingerprint(value):
    # Windows certificate Thumbprint is usually SHA1. Require SHA256 of DER instead.
    value = value.strip()
    if value.lower().startswith("sha256:"):
        value = value[7:]
    value = value.replace(":", "")
    if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise HTTPException(422, "RDP identity requires the certificate's SHA256 fingerprint (64 hexadecimal digits)")
    return ":".join(value[i:i + 2].upper() for i in range(0, 64, 2))


def identity_fields(values):
    protocol = values["protocol"]
    if protocol == "rdp":
        if values.get("host_key_pem") or values.get("host_key_fingerprint"):
            raise HTTPException(422, "RDP uses a certificate fingerprint, not an SSH host key")
        return {"rdp_cert_fingerprint": rdp_fingerprint(values.get("rdp_cert_fingerprint", "")),
                "host_key_pem": "", "host_key_fingerprint": "", "host_key_type": ""}
    if values.get("rdp_domain") or values.get("rdp_cert_fingerprint"):
        raise HTTPException(422, "RDP identity fields cannot be used for SSH")
    try:
        key = asyncssh.import_public_key(values.get("host_key_pem", ""))
        if key.get_fingerprint() != values.get("host_key_fingerprint"):
            raise ValueError()
    except (ValueError, asyncssh.KeyImportError):
        raise HTTPException(422, "Public host key and approved fingerprint must match")
    return {"host_key_type": key.get_algorithm()}
