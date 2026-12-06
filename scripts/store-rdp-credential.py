#!/usr/bin/env python3
"""Store a Windows password in local OpenBao without command-line secrets."""
import argparse
import getpass
import json
import os
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("reference", help="Credential reference entered in the machine registration form")
args = parser.parse_args()
if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", args.reference):
    parser.error("Reference must contain 1–128 letters, digits, underscores or hyphens")
token = os.environ.get("BAO_TOKEN") or getpass.getpass("OpenBao operator token (hidden): ")
password = getpass.getpass("Windows RDP password (hidden): ")
if not token or not password or len(password) > 1024 or "\x00" in password:
    parser.error("A token and a non-empty Windows password are required")
result = subprocess.run([
    "docker", "compose", "exec", "-T", "-e", "BAO_TOKEN", "-e", "BAO_ADDR=http://127.0.0.1:8200",
    "openbao", "bao", "kv", "put", f"secret/securegate/rdp/{args.reference}", "-"],
    input=json.dumps({"password": password}), text=True,
    env={**os.environ, "BAO_TOKEN": token}, capture_output=True)
password = token = ""
if result.returncode:
    raise SystemExit("Credential write failed. Check OpenBao is unsealed and the operator token can write this path.")
print(f"Stored RDP credential reference: {args.reference}. No password was printed or written to the repository.")
