"""Generate development 3072-bit RSA key pairs for bidirectional Agent <-> Server communication.

Run once from Monitoring.Agent:
    python generate_dev_keys.py

When config.json has "agentId": "AUTO", this script generates the Server RSA-3072 pair
(server_private.pem & server_public.pem). Each Agent will automatically generate its own
RSA-3072 key pair and request an auto-assigned AgentId via Enrollment Token on first run.
"""
from __future__ import annotations

import json
from pathlib import Path
from Crypto.PublicKey import RSA

AGENT_DIR = Path(__file__).resolve().parent
ROOT_DIR = AGENT_DIR.parent
CONFIG_PATH = AGENT_DIR / "config.json"

agent_id = "AUTO"
if CONFIG_PATH.is_file():
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(cfg, dict) and isinstance(cfg.get("agentId"), str) and cfg["agentId"].strip():
            agent_id = cfg["agentId"].strip()
    except (OSError, json.JSONDecodeError):
        pass

AGENT_KEYS = AGENT_DIR / "keys"
SERVER_KEYS = ROOT_DIR / "Monitoring.Server" / "keys"
SERVER_AGENT_KEYS = SERVER_KEYS / "agents"

AGENT_KEYS.mkdir(parents=True, exist_ok=True)
SERVER_AGENT_KEYS.mkdir(parents=True, exist_ok=True)

server_key = RSA.generate(3072)
server_private = SERVER_KEYS / "server_private.pem"
server_public = AGENT_KEYS / "server_public.pem"

server_private.write_bytes(server_key.export_key())
server_public.write_bytes(server_key.public_key().export_key())

try:
    server_private.chmod(0o600)
except OSError:
    pass

print("Development 3072-bit Server RSA keys generated successfully:")
print(f"  Server private key : {server_private}")
print(f"  Server public key  : {server_public}")

if agent_id.upper() != "AUTO":
    agent_key = RSA.generate(3072)
    agent_private = AGENT_KEYS / "agent_private.pem"
    agent_public = SERVER_AGENT_KEYS / f"{agent_id}_public.pem"
    agent_private.write_bytes(agent_key.export_key())
    agent_public.write_bytes(agent_key.public_key().export_key())
    try:
        agent_private.chmod(0o600)
    except OSError:
        pass
    print(f"  Agent private key  : {agent_private}")
    print(f"  Agent public key   : {agent_public}")
else:
    print("  Agent mode         : AUTO (Agent.py will self-generate RSA-3072 key & auto-enroll).")

print("Never commit private keys (.pem) to version control.")
