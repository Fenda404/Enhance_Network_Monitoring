from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import platform
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.DH import key_agreement
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC, RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent

for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

CONFIG_PATH = BASE_DIR / "config.json"
PSS_SALT_BYTES = 32  # Matches .NET 8 RSASignaturePadding.Pss with SHA-256 (hLen = 32)
MAX_REMEMBERED_COMMANDS = 256

COMPRESSION_NONE = "none"
COMPRESSION_ZLIB = "zlib"
SUPPORTED_COMPRESSIONS = {COMPRESSION_NONE, COMPRESSION_ZLIB}
DEFAULT_COMPRESSION_LEVEL = 6
DEFAULT_COMPRESSION_MIN_BYTES = 256
DEFAULT_MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MiB Zip Bomb cap
SESSION_PROTOCOL_VERSION = 2
DEFAULT_SESSION_TTL_SECONDS = 900
DEFAULT_SESSION_MAX_FRAMES = 100_000


class AgentConfigError(Exception):
    pass


class EnvelopeCryptoError(Exception):
    pass


class EnrollmentRejectedError(Exception):
    pass


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc_iso(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def require_string(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise AgentConfigError(f"Cấu hình '{key}' phải là chuỗi không được để trống.")
    return value.strip()


def require_number(data: dict[str, Any], key: str, default: float, minimum: float) -> float:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AgentConfigError(f"Cấu hình '{key}' phải là số.")
    value = float(value)
    if not math.isfinite(value) or value < minimum:
        raise AgentConfigError(f"Cấu hình '{key}' phải >= {minimum}.")
    return value


def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.is_file():
        raise AgentConfigError(f"Không tìm thấy cấu hình: {CONFIG_PATH}")
    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AgentConfigError(f"Không đọc được config.json: {exc}") from exc
    if not isinstance(config, dict):
        raise AgentConfigError("config.json phải là JSON object.")

    raw_agent_id = str(config.get("agentId", "AUTO")).strip()
    if not raw_agent_id:
        raw_agent_id = "AUTO"
    if len(raw_agent_id) > 100:
        raise AgentConfigError("agentId không được vượt quá 100 ký tự.")

    raw_key_id = str(config.get("keyId", "AUTO")).strip()
    if not raw_key_id:
        raw_key_id = "AUTO"
    if len(raw_key_id) > 100:
        raise AgentConfigError("keyId không được vượt quá 100 ký tự.")

    auto_assign_id = raw_agent_id.upper() == "AUTO"

    host = require_string(config, "serverHost")
    port = config.get("serverPort", 9000)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise AgentConfigError("serverPort phải từ 1 đến 65535.")

    max_frame_bytes = int(config.get("maxFrameBytes", 1_048_576))
    if not 1024 <= max_frame_bytes <= 10_485_760:
        raise AgentConfigError("maxFrameBytes phải từ 1024 đến 10485760.")

    compression_level = int(config.get("compressionLevel", DEFAULT_COMPRESSION_LEVEL))
    if not 1 <= compression_level <= 9:
        raise AgentConfigError("compressionLevel phải từ 1 đến 9.")

    compression_min_bytes = int(config.get("compressionMinBytes", DEFAULT_COMPRESSION_MIN_BYTES))
    if compression_min_bytes < 0:
        raise AgentConfigError("compressionMinBytes phải >= 0.")

    max_decompressed_bytes = int(config.get("maxDecompressedBytes", DEFAULT_MAX_DECOMPRESSED_BYTES))
    if not 1024 <= max_decompressed_bytes <= 20_971_520:
        raise AgentConfigError("maxDecompressedBytes phải từ 1024 đến 20971520.")

    auto_enroll = bool(config.get("autoEnroll", True))
    enrollment_token = str(config.get("enrollmentToken", "")).strip()

    if auto_assign_id and not (auto_enroll and enrollment_token):
        raise AgentConfigError(
            "Khi dùng agentId='AUTO', bắt buộc bật 'autoEnroll': true và cấu hình 'enrollmentToken'."
        )

    raw_ca = str(config.get("tlsCaFile", "")).strip()
    resolved_ca = ""
    if raw_ca:
        ca_path = Path(raw_ca)
        resolved_ca = str(ca_path if ca_path.is_absolute() else (BASE_DIR / ca_path))

    normalized = {
        "agentId": raw_agent_id,
        "keyId": raw_key_id,
        "autoAssignId": auto_assign_id,
        "serverHost": host,
        "serverPort": port,
        "autoEnroll": auto_enroll,
        "enrollmentToken": enrollment_token,
        "intervalSeconds": require_number(config, "intervalSeconds", 5, 2),
        "heartbeatIntervalSeconds": require_number(config, "heartbeatIntervalSeconds", 5, 1),
        "connectRetrySeconds": require_number(config, "connectRetrySeconds", 5, 1),
        "socketTimeoutSeconds": require_number(config, "socketTimeoutSeconds", 15, 2),
        "clockSkewSeconds": require_number(config, "clockSkewSeconds", 300, 10),
        "maxFrameBytes": max_frame_bytes,
        "enableCompression": bool(config.get("enableCompression", True)),
        "compressionLevel": compression_level,
        "compressionMinBytes": compression_min_bytes,
        "maxDecompressedBytes": max_decompressed_bytes,
        "serverPublicKeyPath": BASE_DIR / require_string(config, "serverPublicKeyPath"),
        "agentPrivateKeyPath": BASE_DIR / require_string(config, "agentPrivateKeyPath"),
        "useTls": bool(config.get("useTls", True)),
        "tlsCaFile": resolved_ca,
        "tlsServerName": str(config.get("tlsServerName", "")).strip(),
        "maxProcesses": int(config.get("maxProcesses", 10)),
        "services": config.get("services", []),
        "latencyTargets": config.get("latencyTargets", []),
    }

    if not normalized["serverPublicKeyPath"].is_file():
        raise AgentConfigError(
            "Chưa có server_public.pem. Vui lòng chạy lại bộ cài đặt Agent hoặc sao chép keys/server_public.pem từ Server."
        )
    if normalized["useTls"] and normalized["tlsCaFile"] and not Path(normalized["tlsCaFile"]).is_file():
        raise AgentConfigError(
            f"Chưa có chứng chỉ xác thực Server (tlsCaFile): {normalized['tlsCaFile']}"
        )
    if not normalized["agentPrivateKeyPath"].is_file():
        if not (auto_enroll and enrollment_token):
            raise AgentConfigError(
                "Chưa có agent_private.pem. Hãy cấu hình 'enrollmentToken' + 'autoEnroll': true để tự sinh khóa & đăng ký."
            )
    if not 1 <= normalized["maxProcesses"] <= 50:
        raise AgentConfigError("maxProcesses phải từ 1 đến 50.")
    for key in ("services", "latencyTargets"):
        if not isinstance(normalized[key], list):
            raise AgentConfigError(f"'{key}' phải là danh sách.")
    return normalized


def load_or_generate_keys(config: dict[str, Any], force_new_key: bool = False):
    try:
        server_public = RSA.import_key(config["serverPublicKeyPath"].read_bytes())
    except (OSError, ValueError, IndexError) as exc:
        raise AgentConfigError(f"Không nạp được server_public.pem: {exc}") from exc

    if server_public.has_private():
        raise AgentConfigError("server_public.pem phải là public key.")

    priv_path: Path = config["agentPrivateKeyPath"]
    marker = _enrollment_marker_path(config)
    if force_new_key:
        if marker.is_file():
            try:
                marker.unlink()
            except OSError:
                pass
        if priv_path.is_file():
            try:
                priv_path.unlink()
            except OSError as exc:
                raise AgentConfigError(f"Không thể xóa khóa cũ {priv_path}: {exc}") from exc

    if not priv_path.is_file():
        label = "AUTO" if (force_new_key or config.get("autoAssignId")) else config["agentId"]
        print(f"[*] {'Tạo mới' if force_new_key else 'Không tìm thấy ' + priv_path.name + ' -> Tự động sinh'} cặp khóa RSA-3072 mới cho {label}...")
        priv_path.parent.mkdir(parents=True, exist_ok=True)
        agent_private = RSA.generate(3072)
        priv_path.write_bytes(agent_private.export_key())
        try:
            priv_path.chmod(0o600)
        except OSError:
            pass
        print(f"[+] Đã lưu khóa bí mật Agent mới tại: {priv_path} (SHA-256={_public_key_sha256(agent_private)[:16]}...)")
    else:
        try:
            agent_private = RSA.import_key(priv_path.read_bytes())
        except (OSError, ValueError, IndexError) as exc:
            raise AgentConfigError(f"Không nạp được agent_private.pem: {exc}") from exc

    if not agent_private.has_private():
        raise AgentConfigError("agent_private.pem phải là private key.")

    return server_public, agent_private


def create_connection(config: dict[str, Any]) -> socket.socket:
    raw = socket.create_connection(
        (config["serverHost"], config["serverPort"]),
        timeout=config["socketTimeoutSeconds"],
    )
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    if not config["useTls"]:
        return raw
    context = ssl.create_default_context(cafile=config["tlsCaFile"] or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_name = config["tlsServerName"] or config["serverHost"]
    try:
        return context.wrap_socket(raw, server_hostname=server_name)
    except Exception:
        raw.close()
        raise


def get_local_ip(host: str, port: int) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((host, port))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def _check_target(target: dict[str, Any]) -> tuple[float | None, bool]:
    started = time.perf_counter()
    try:
        with socket.create_connection(
            (target["host"], int(target["port"])),
            timeout=float(target.get("timeoutSeconds", 1)),
        ):
            return (time.perf_counter() - started) * 1000.0, True
    except (OSError, ValueError, KeyError, TypeError):
        return None, False


def collect_network(config: dict[str, Any], previous: dict[str, tuple[int, int]], elapsed: float):
    interfaces = []
    total_up = 0.0
    total_down = 0.0
    current = psutil.net_io_counters(pernic=True)
    stats = psutil.net_if_stats()

    for name, counters in current.items():
        old_sent, old_recv = previous.get(name, (counters.bytes_sent, counters.bytes_recv))
        up = max(0, counters.bytes_sent - old_sent) / max(elapsed, 0.001)
        down = max(0, counters.bytes_recv - old_recv) / max(elapsed, 0.001)
        iface = stats.get(name)
        is_up = bool(iface.isup) if iface else False
        interfaces.append({
            "name": name,
            "isUp": is_up,
            "bytesSent": int(counters.bytes_sent),
            "bytesReceived": int(counters.bytes_recv),
            "uploadBytesPerSecond": round(up, 2),
            "downloadBytesPerSecond": round(down, 2),
        })
        if is_up:
            total_up += up
            total_down += down

    targets = config["latencyTargets"]
    samples = []
    failures = 0
    if targets:
        with ThreadPoolExecutor(max_workers=min(len(targets), 16)) as pool:
            outcomes = list(pool.map(_check_target, targets))
        for latency, success in outcomes:
            if success and latency is not None:
                samples.append(latency)
            else:
                failures += 1

    latency_ms = round(sum(samples) / len(samples), 2) if samples else None
    loss = round((failures / len(targets)) * 100.0, 2) if targets else 0.0
    previous.clear()
    previous.update({name: (c.bytes_sent, c.bytes_recv) for name, c in current.items()})
    return interfaces, round(total_up, 2), round(total_down, 2), latency_ms, loss


def collect_processes(limit: int) -> list[dict[str, Any]]:
    cpu_cores = max(1, psutil.cpu_count(logical=True) or 1)
    processes = []
    for proc in psutil.process_iter(["pid", "name", "memory_info", "memory_percent"]):
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "unknown").strip()

            # Skip Windows System Idle Process (PID 0) which reports unused CPU capacity
            if pid == 0 or name.lower() == "system idle process":
                continue

            raw_cpu = proc.cpu_percent(interval=None)
            normalized_cpu = min(100.0, round(raw_cpu / cpu_cores, 2))
            processes.append({
                "pid": pid,
                "name": name[:255],
                "cpuPercent": normalized_cpu,
                "memoryBytes": int(info["memory_info"].rss) if info.get("memory_info") else 0,
                "memoryPercent": round(float(info.get("memory_percent") or 0), 2),
            })
        except (psutil.Error, OSError, PermissionError):
            continue
    return sorted(
        processes,
        key=lambda item: (item["cpuPercent"], item["memoryBytes"]),
        reverse=True,
    )[:limit]


def collect_disks() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Collect disks using JSON keys matching Monitoring.Shared.DTOs.DiskMetricDto."""
    disks = []
    visited = set()
    for partition in psutil.disk_partitions(all=False):
        mount = partition.mountpoint
        if not mount or mount in visited:
            continue
        visited.add(mount)
        try:
            usage = psutil.disk_usage(mount)
            disks.append({
                "diskPath": mount,
                "device": (partition.device or mount).strip(),
                "diskTotalBytes": int(usage.total),
                "diskUsedBytes": int(usage.used),
                "diskFreeBytes": int(usage.free),
                "diskUsage": round(usage.percent, 2),
            })
        except (OSError, ValueError):
            continue

    primary_path = (os.environ.get("SystemDrive", "C:").rstrip("\\/") + "\\") if os.name == "nt" else "/"
    primary = next(
        (d for d in disks if os.path.normcase(d["diskPath"]) == os.path.normcase(primary_path)),
        None,
    )
    if primary is None and disks:
        primary = disks[0]
    if primary is None:
        primary = {
            "diskPath": primary_path,
            "device": primary_path,
            "diskTotalBytes": 0,
            "diskUsedBytes": 0,
            "diskFreeBytes": 0,
            "diskUsage": 0.0,
        }
    return primary, disks


def _check_service_target(target: dict[str, Any]) -> tuple[float | None, str]:
    protocol = str(target.get("protocol", "tcp")).strip().lower()
    timeout = float(target.get("timeoutSeconds", 2))
    started = time.perf_counter()

    if protocol not in ("http", "https"):
        latency, ok = _check_target(target)
        return latency, ("UP" if ok else "DOWN")

    url = str(target.get("url") or "").strip()
    if not url:
        host = str(target["host"]).strip()
        port = int(target.get("port", 443 if protocol == "https" else 80))
        url = f"{protocol}://{host}:{port}/"

    expected_codes = set(target.get("expectedStatusCodes") or range(200, 400))
    cert_warn_days = int(target.get("certWarnDays", 14))

    try:
        req = urllib.request.Request(url, method="GET")
        ctx = ssl.create_default_context() if protocol == "https" else None
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            if resp.status not in expected_codes:
                return elapsed_ms, "DOWN"
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if exc.code not in expected_codes:
            return elapsed_ms, "DOWN"
    except ssl.SSLCertVerificationError:
        return (time.perf_counter() - started) * 1000.0, "DOWN"
    except (OSError, urllib.error.URLError, ValueError):
        return None, "DOWN"

    if protocol == "https":
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or str(target.get("host", ""))
        port = parsed.port or int(target.get("port", 443))
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
                    not_after = cert.get("notAfter") if cert else None
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp_dt - datetime.now(timezone.utc)).total_seconds() / 86400.0
                        if days_left <= 0:
                            print(f"[ALERT] HTTPS certificate EXPIRED for {url}")
                            return elapsed_ms, "DOWN"
                        if days_left <= cert_warn_days:
                            print(f"[WARN] HTTPS certificate expires in {days_left:.1f} days for {url}")
                            return elapsed_ms, "DEGRADED"
        except (OSError, ssl.SSLError, ValueError):
            return elapsed_ms, "DOWN"

    return elapsed_ms, "UP"


def check_services(services: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not services:
        return []
    with ThreadPoolExecutor(max_workers=min(len(services), 16)) as pool:
        outcomes = list(pool.map(_check_service_target, services))
    result = []
    for service, (latency, status) in zip(services, outcomes):
        result.append({
            "name": str(service.get("name", "service")).strip(),
            "host": str(service.get("host", "")).strip(),
            "port": int(service.get("port", 0)),
            "status": status,
            "responseTimeMs": round(latency, 2) if latency is not None else 0.0,
        })
    return result


# =====================================================================
# PAYLOAD COMPRESSION (ZLIB RFC 1950 + ZIP BOMB PROTECTION)
# =====================================================================

def compress_payload(
    raw_bytes: bytes,
    message_type: str,
    config: dict[str, Any],
) -> tuple[bytes, str]:
    """Compress JSON bytes with zlib BEFORE AES-GCM encryption.
    Skips REGISTER (contains enrollmentToken + high-entropy PEM) and small payloads.
    """
    if (
        not config.get("enableCompression", True)
        or message_type == "REGISTER"
        or len(raw_bytes) < config.get("compressionMinBytes", DEFAULT_COMPRESSION_MIN_BYTES)
    ):
        return raw_bytes, COMPRESSION_NONE

    compressed = zlib.compress(
        raw_bytes,
        level=config.get("compressionLevel", DEFAULT_COMPRESSION_LEVEL),
    )
    if len(compressed) < len(raw_bytes):
        return compressed, COMPRESSION_ZLIB

    return raw_bytes, COMPRESSION_NONE


def decompress_payload(data: bytes, compression: str, max_bytes: int) -> bytes:
    """Decompress payload AFTER AES-GCM decryption with strict output size cap."""
    if compression == COMPRESSION_NONE:
        if len(data) > max_bytes:
            raise EnvelopeCryptoError(f"Decrypted payload exceeds maxDecompressedBytes ({max_bytes}).")
        return data

    if compression != COMPRESSION_ZLIB:
        raise EnvelopeCryptoError(f"Unsupported compression algorithm: '{compression}'.")

    try:
        decompressor = zlib.decompressobj()
        output = decompressor.decompress(data, max_bytes + 1)
        if len(output) > max_bytes or decompressor.unconsumed_tail:
            raise EnvelopeCryptoError(
                f"Decompressed payload exceeds maxDecompressedBytes ({max_bytes}) - possible zip bomb."
            )
        tail = decompressor.flush()
        if len(output) + len(tail) > max_bytes:
            raise EnvelopeCryptoError(
                f"Decompressed payload exceeds maxDecompressedBytes ({max_bytes}) - possible zip bomb."
            )
        if not decompressor.eof:
            raise EnvelopeCryptoError("Truncated or malformed zlib stream.")
        return output + tail
    except zlib.error as exc:
        raise EnvelopeCryptoError(f"Zlib decompression failed: {exc}") from exc


# =====================================================================
# BIDIRECTIONAL RSA HYBRID CRYPTO (COMPRESS -> AES-256-GCM -> RSA-OAEP -> RSA-PSS)
# =====================================================================

def seal_agent_envelope(
    message_type: str,
    body: dict[str, Any],
    message_id: str,
    timestamp_utc: str,
    config: dict[str, Any],
    server_public,
    agent_private,
    stats_out: dict[str, Any] | None = None,
) -> str:
    """Uplink (Agent -> Server): METRIC, HEARTBEAT, COMMAND_ACK, or REGISTER.
    1. Serialize body to UTF-8 JSON and compress with zlib (if beneficial).
    2. Encrypt compressed bytes with per-message AES-256-GCM + AAD (binds compression).
    3. Encrypt AES key with Server Public Key (RSA-OAEP-SHA256).
    4. Sign canonical envelope with Agent Private Key (RSA-PSS-SHA256).
    """
    aes_key = get_random_bytes(32)
    nonce = get_random_bytes(12)
    direction = "AGENT_TO_SERVER"
    key_id = config["keyId"]
    agent_id = config["agentId"]

    raw_plaintext = json.dumps(
        body, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    payload_bytes, compression = compress_payload(raw_plaintext, message_type, config)

    if stats_out is not None:
        stats_out["compression"] = compression
        stats_out["rawBytes"] = len(raw_plaintext)
        stats_out["payloadBytes"] = len(payload_bytes)

    aad = (
        f"{direction}|{message_type}|{key_id}|{agent_id}|{message_id}|{timestamp_utc}|{compression}"
    ).encode("utf-8")

    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(payload_bytes)

    encrypted_key = PKCS1_OAEP.new(server_public, hashAlgo=SHA256).encrypt(aes_key)

    signed_payload = {
        "version": 1,
        "direction": direction,
        "messageType": message_type,
        "keyId": key_id,
        "agentId": agent_id,
        "messageId": message_id,
        "timestampUtc": timestamp_utc,
        "compression": compression,
        "aad": base64.b64encode(aad).decode("ascii"),
        "encryptedSessionKey": base64.b64encode(encrypted_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }
    canonical = json.dumps(signed_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = pss.new(agent_private, salt_bytes=PSS_SALT_BYTES).sign(SHA256.new(canonical))

    return json.dumps(
        {
            "payload": base64.b64encode(canonical).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
        },
        separators=(",", ":"),
    ) + "\n"


def open_server_envelope(
    frame: str,
    expected_message_type: str,
    config: dict[str, Any],
    server_public,
    agent_private,
    seen_ids: set[str] | None = None,
    seen_queue: deque[str] | None = None,
    allow_assigned_agent_id: bool = False,
) -> dict[str, Any]:
    """Downlink (Server -> Agent): COMMAND or REGISTER_ACK.
    1. Verify RSA-PSS-SHA256 signature with Server Public Key BEFORE decrypting.
    2. Validate direction, messageType, agentId, compression, clock skew, and anti-replay.
    3. Decrypt AES-256 session key with Agent Private Key (RSA-OAEP-SHA256).
    4. Verify AAD in constant time & decrypt AES-256-GCM ciphertext.
    5. Decompress payload (zlib/none) with Zip Bomb protection and parse JSON.
    """
    try:
        outer = json.loads(frame)
        signed_bytes = base64.b64decode(outer["payload"], validate=True)
        signature = base64.b64decode(outer["signature"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise EnvelopeCryptoError(f"Malformed outer server frame: {exc}") from exc

    # STEP 1: Verify Server RSA-PSS signature BEFORE decrypting anything!
    try:
        pss.new(server_public, salt_bytes=PSS_SALT_BYTES).verify(
            SHA256.new(signed_bytes), signature
        )
    except (ValueError, TypeError) as exc:
        raise EnvelopeCryptoError("Server RSA-PSS signature verification failed.") from exc

    try:
        env = json.loads(signed_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnvelopeCryptoError(f"Malformed signed envelope JSON: {exc}") from exc

    if env.get("version") != 1:
        raise EnvelopeCryptoError("Unsupported server envelope version.")
    if env.get("direction") != "SERVER_TO_AGENT":
        raise EnvelopeCryptoError("Invalid server envelope direction.")
    if env.get("messageType") != expected_message_type:
        raise EnvelopeCryptoError(
            f"Unexpected server messageType '{env.get('messageType')}' (expected '{expected_message_type}')."
        )

    agent_id = str(env.get("agentId", ""))
    key_id = str(env.get("keyId", ""))
    message_id = str(env.get("messageId", ""))
    timestamp_text = str(env.get("timestampUtc", ""))

    has_compression_field = "compression" in env
    compression = str(env.get("compression", COMPRESSION_NONE)).strip().lower()
    if compression not in SUPPORTED_COMPRESSIONS:
        raise EnvelopeCryptoError(f"Unsupported server compression '{compression}'.")

    if not allow_assigned_agent_id and agent_id != config["agentId"]:
        raise EnvelopeCryptoError("Server message target AgentId does not match this Agent.")
    if not agent_id or not key_id or not message_id or not timestamp_text:
        raise EnvelopeCryptoError("Missing required identity fields in server envelope.")

    try:
        ts = parse_utc_iso(timestamp_text)
    except ValueError as exc:
        raise EnvelopeCryptoError("Invalid server timestampUtc.") from exc

    skew = abs((datetime.now(timezone.utc) - ts).total_seconds())
    if skew > config["clockSkewSeconds"]:
        raise EnvelopeCryptoError(f"Server timestamp skew ({skew:.1f}s) exceeds limit.")

    if seen_ids is not None and message_id in seen_ids:
        raise EnvelopeCryptoError("Duplicate server messageId rejected (replay protection).")

    try:
        encrypted_key = base64.b64decode(env["encryptedSessionKey"], validate=True)
        nonce = base64.b64decode(env["nonce"], validate=True)
        ciphertext = base64.b64decode(env["ciphertext"], validate=True)
        tag = base64.b64decode(env["tag"], validate=True)
        aad = base64.b64decode(env["aad"], validate=True)
    except (KeyError, ValueError) as exc:
        raise EnvelopeCryptoError(f"Invalid Base64 crypto field in server envelope: {exc}") from exc

    if has_compression_field:
        expected_aad = (
            f"SERVER_TO_AGENT|{expected_message_type}|{key_id}|{agent_id}|{message_id}|{timestamp_text}|{compression}"
        ).encode("utf-8")
    else:
        expected_aad = (
            f"SERVER_TO_AGENT|{expected_message_type}|{key_id}|{agent_id}|{message_id}|{timestamp_text}"
        ).encode("utf-8")

    if not hmac.compare_digest(aad, expected_aad):
        raise EnvelopeCryptoError("AAD mismatch on server envelope.")

    if len(nonce) != 12 or len(tag) != 16:
        raise EnvelopeCryptoError("Invalid AES-GCM nonce or tag length.")

    # STEP 2: Decrypt AES session key using Agent Private Key (RSA-OAEP-SHA256)
    try:
        aes_key = PKCS1_OAEP.new(agent_private, hashAlgo=SHA256).decrypt(encrypted_key)
    except ValueError as exc:
        raise EnvelopeCryptoError("RSA-OAEP decryption of session key failed.") from exc

    if len(aes_key) != 32:
        raise EnvelopeCryptoError("Decrypted AES key is not 32 bytes.")

    # STEP 3: Decrypt and verify AES-256-GCM payload
    try:
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce, mac_len=16)
        cipher.update(aad)
        decrypted_bytes = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise EnvelopeCryptoError("AES-256-GCM authentication tag verification failed.") from exc

    # STEP 4: Decompress payload AFTER decryption
    plaintext = decompress_payload(
        decrypted_bytes,
        compression=compression,
        max_bytes=config.get("maxDecompressedBytes", DEFAULT_MAX_DECOMPRESSED_BYTES),
    )

    try:
        body = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnvelopeCryptoError(f"Decrypted server payload is not valid JSON: {exc}") from exc

    expected_id_field = "commandId" if expected_message_type == "COMMAND" else "requestId"
    if body.get(expected_id_field) != message_id or body.get("agentId") != agent_id:
        raise EnvelopeCryptoError("Decrypted server payload identity does not match signed envelope.")

    if seen_ids is not None and seen_queue is not None:
        seen_ids.add(message_id)
        seen_queue.append(message_id)
        while len(seen_queue) > MAX_REMEMBERED_COMMANDS:
            seen_ids.discard(seen_queue.popleft())

    return body


# =====================================================================
# PROTOCOL V2: AUTHENTICATED ECDHE P-256 + HKDF-SHA256 + AES-256-GCM
# =====================================================================

class PendingHandshake:
    def __init__(
        self,
        session_id: str,
        eph_key: Any,
        client_nonce: bytes,
        canonical_hello: bytes,
    ) -> None:
        self.session_id = session_id
        self.eph_key = eph_key
        self.client_nonce = client_nonce
        self.canonical_hello = canonical_hello


class SessionCryptoContext:
    def __init__(
        self,
        agent_id: str,
        session_id: str,
        master_key_material: bytes,
        ttl_seconds: int,
        max_frames: int = DEFAULT_SESSION_MAX_FRAMES,
    ) -> None:
        if len(master_key_material) != 72:
            raise EnvelopeCryptoError("Master key material must be 72 bytes.")
        self.agent_id = agent_id
        self.session_id = session_id
        self._k_a2s = bytearray(master_key_material[0:32])
        self._k_s2a = bytearray(master_key_material[32:64])
        self._iv_salt_a2s = bytearray(master_key_material[64:68])
        self._iv_salt_s2a = bytearray(master_key_material[68:72])
        self.expires_monotonic = time.monotonic() + max(60, ttl_seconds)
        self.max_frames = max_frames
        self.send_seq = 0
        self.recv_seq = 0
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._wiped = False

    def should_rotate(self) -> bool:
        with self._send_lock:
            return (
                self._wiped
                or time.monotonic() >= self.expires_monotonic
                or self.send_seq >= self.max_frames
            )

    def wipe(self) -> None:
        with self._send_lock:
            with self._recv_lock:
                if self._wiped:
                    return
                self._wiped = True
                for buf in (self._k_a2s, self._k_s2a, self._iv_salt_a2s, self._iv_salt_s2a):
                    for idx in range(len(buf)):
                        buf[idx] = 0

    def seal_frame(
        self,
        message_type: str,
        body: dict[str, Any],
        timestamp_utc: str,
        config: dict[str, Any],
        stats_out: dict[str, Any] | None = None,
    ) -> str:
        raw_plaintext = json.dumps(
            body, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        payload_bytes, compression = compress_payload(raw_plaintext, message_type, config)

        with self._send_lock:
            if self._wiped:
                raise EnvelopeCryptoError("Session has been wiped.")
            self.send_seq += 1
            seq = self.send_seq
            nonce = bytes(self._iv_salt_a2s) + struct.pack(">Q", seq)
            aad = (
                f"v2|A2S|{message_type}|{self.agent_id}|{self.session_id}|{seq}|{compression}|{timestamp_utc}"
            ).encode("utf-8")
            cipher = AES.new(bytes(self._k_a2s), AES.MODE_GCM, nonce=nonce, mac_len=16)
            cipher.update(aad)
            ciphertext, tag = cipher.encrypt_and_digest(payload_bytes)

        frame = json.dumps(
            {
                "v": SESSION_PROTOCOL_VERSION,
                "type": message_type,
                "agentId": self.agent_id,
                "sessionId": self.session_id,
                "seq": seq,
                "comp": compression,
                "ts": timestamp_utc,
                "ct": base64.b64encode(ciphertext).decode("ascii"),
                "tag": base64.b64encode(tag).decode("ascii"),
            },
            separators=(",", ":"),
        ) + "\n"

        if stats_out is not None:
            stats_out["compression"] = compression
            stats_out["rawBytes"] = len(raw_plaintext)
            stats_out["payloadBytes"] = len(payload_bytes)
            stats_out["frameBytes"] = len(frame.encode("ascii"))

        return frame

    def open_frame(
        self,
        frame_dict: dict[str, Any],
        expected_message_type: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        if frame_dict.get("v") != SESSION_PROTOCOL_VERSION:
            raise EnvelopeCryptoError("Unsupported session frame version.")
        msg_type = str(frame_dict.get("type", ""))
        if msg_type != expected_message_type:
            raise EnvelopeCryptoError(f"Unexpected v2 message type '{msg_type}'.")

        agent_id = str(frame_dict.get("agentId", ""))
        session_id = str(frame_dict.get("sessionId", ""))
        seq = frame_dict.get("seq")
        comp = str(frame_dict.get("comp", COMPRESSION_NONE)).strip().lower()
        ts_text = str(frame_dict.get("ts", ""))

        if agent_id != self.agent_id:
            raise EnvelopeCryptoError("Session frame agentId mismatch.")
        if session_id != self.session_id:
            raise EnvelopeCryptoError("Session frame sessionId mismatch.")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
            raise EnvelopeCryptoError("Session frame seq must be >= 1.")
        if comp not in SUPPORTED_COMPRESSIONS:
            raise EnvelopeCryptoError(f"Unsupported session compression '{comp}'.")

        try:
            ts = parse_utc_iso(ts_text)
        except ValueError as exc:
            raise EnvelopeCryptoError("Invalid session frame timestamp.") from exc
        skew = abs((datetime.now(timezone.utc) - ts).total_seconds())
        if skew > config["clockSkewSeconds"]:
            raise EnvelopeCryptoError(f"Session frame timestamp skew ({skew:.1f}s) exceeds limit.")

        try:
            ct = base64.b64decode(frame_dict["ct"], validate=True)
            tag = base64.b64decode(frame_dict["tag"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeCryptoError(f"Invalid Base64 in session frame: {exc}") from exc

        if len(tag) != 16:
            raise EnvelopeCryptoError("Invalid AES-GCM tag length.")

        with self._recv_lock:
            if self._wiped:
                raise EnvelopeCryptoError("Session has been wiped.")
            if seq <= self.recv_seq:
                raise EnvelopeCryptoError(f"Replay/out-of-order v2 frame rejected (seq={seq}, last={self.recv_seq}).")

            nonce = bytes(self._iv_salt_s2a) + struct.pack(">Q", seq)
            aad = (
                f"v2|S2A|{msg_type}|{agent_id}|{session_id}|{seq}|{comp}|{ts_text}"
            ).encode("utf-8")
            try:
                cipher = AES.new(bytes(self._k_s2a), AES.MODE_GCM, nonce=nonce, mac_len=16)
                cipher.update(aad)
                decrypted = cipher.decrypt_and_verify(ct, tag)
            except ValueError as exc:
                raise EnvelopeCryptoError("AES-256-GCM authentication tag verification failed.") from exc

            self.recv_seq = seq

        plaintext = decompress_payload(
            decrypted,
            compression=comp,
            max_bytes=config.get("maxDecompressedBytes", DEFAULT_MAX_DECOMPRESSED_BYTES),
        )
        try:
            body = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EnvelopeCryptoError(f"Decrypted session payload is not valid JSON: {exc}") from exc

        if body.get("agentId") != agent_id:
            raise EnvelopeCryptoError("Decrypted session payload agentId mismatch.")
        return body


def create_hello_handshake(config: dict[str, Any], agent_private) -> tuple[str, PendingHandshake]:
    session_id = str(uuid.uuid4())
    eph_key = ECC.generate(curve="P-256")
    client_pub_spki = eph_key.public_key().export_key(format="DER")
    client_nonce = get_random_bytes(16)
    ts = utc_now_iso()

    hello_body = {
        "v": SESSION_PROTOCOL_VERSION,
        "type": "HELLO",
        "agentId": config["agentId"],
        "keyId": config["keyId"],
        "sessionId": session_id,
        "clientNonce": base64.b64encode(client_nonce).decode("ascii"),
        "clientEcdhePub": base64.b64encode(client_pub_spki).decode("ascii"),
        "timestampUtc": ts,
    }
    canonical_hello = json.dumps(
        hello_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    signature = pss.new(agent_private, salt_bytes=PSS_SALT_BYTES).sign(SHA256.new(canonical_hello))

    hello_frame = json.dumps(
        {**hello_body, "signature": base64.b64encode(signature).decode("ascii")},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ) + "\n"

    return hello_frame, PendingHandshake(session_id, eph_key, client_nonce, canonical_hello)


def complete_hello_ack(
    ack_dict: dict[str, Any],
    pending: PendingHandshake,
    config: dict[str, Any],
    server_public,
) -> SessionCryptoContext:
    if ack_dict.get("v") != SESSION_PROTOCOL_VERSION or ack_dict.get("type") != "HELLO_ACK":
        raise EnvelopeCryptoError("Invalid HELLO_ACK version or type.")

    agent_id = str(ack_dict.get("agentId", ""))
    session_id = str(ack_dict.get("sessionId", ""))
    server_nonce_b64 = str(ack_dict.get("serverNonce", ""))
    server_pub_b64 = str(ack_dict.get("serverEcdhePub", ""))
    ts_text = str(ack_dict.get("timestampUtc", ""))
    ttl_seconds = ack_dict.get("ttlSeconds", DEFAULT_SESSION_TTL_SECONDS)
    sig_b64 = str(ack_dict.get("signature", ""))

    if agent_id != config["agentId"] or session_id != pending.session_id:
        raise EnvelopeCryptoError("HELLO_ACK agentId or sessionId mismatch.")
    if not isinstance(ttl_seconds, int) or ttl_seconds < 60:
        raise EnvelopeCryptoError("Invalid HELLO_ACK ttlSeconds.")

    try:
        ts = parse_utc_iso(ts_text)
    except ValueError as exc:
        raise EnvelopeCryptoError("Invalid HELLO_ACK timestampUtc.") from exc
    skew = abs((datetime.now(timezone.utc) - ts).total_seconds())
    if skew > config["clockSkewSeconds"]:
        raise EnvelopeCryptoError(f"HELLO_ACK timestamp skew ({skew:.1f}s) exceeds limit.")

    ack_body = {
        "v": SESSION_PROTOCOL_VERSION,
        "type": "HELLO_ACK",
        "agentId": agent_id,
        "sessionId": session_id,
        "serverNonce": server_nonce_b64,
        "serverEcdhePub": server_pub_b64,
        "timestampUtc": ts_text,
        "ttlSeconds": ttl_seconds,
    }
    canonical_ack = json.dumps(
        ack_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    transcript_hash = SHA256.new(pending.canonical_hello + canonical_ack).digest()

    try:
        sig = base64.b64decode(sig_b64, validate=True)
        pss.new(server_public, salt_bytes=PSS_SALT_BYTES).verify(SHA256.new(transcript_hash), sig)
    except (ValueError, TypeError) as exc:
        raise EnvelopeCryptoError("HELLO_ACK RSA-PSS signature verification failed.") from exc

    try:
        server_nonce = base64.b64decode(server_nonce_b64, validate=True)
        server_pub_der = base64.b64decode(server_pub_b64, validate=True)
        server_pub_ecc = ECC.import_key(server_pub_der)
    except (ValueError, TypeError) as exc:
        raise EnvelopeCryptoError(f"Invalid serverEcdhePub SPKI key: {exc}") from exc

    if server_pub_ecc.curve != "NIST P-256":
        raise EnvelopeCryptoError(f"Unexpected ECDHE curve '{server_pub_ecc.curve}'.")
    if len(server_nonce) != 16:
        raise EnvelopeCryptoError("serverNonce must be 16 bytes.")

    z = bytearray(key_agreement(static_priv=pending.eph_key, static_pub=server_pub_ecc, kdf=lambda x: x))
    pending.eph_key = None

    salt = pending.client_nonce + server_nonce
    info = f"Nhóm 1 - Đề tài 1-Session-v2|{agent_id}|{session_id}".encode("utf-8") + transcript_hash
    master = bytearray(HKDF(master=bytes(z), key_len=72, salt=salt, hashmod=SHA256, num_keys=1, context=info))
    try:
        return SessionCryptoContext(agent_id, session_id, bytes(master), ttl_seconds)
    finally:
        for buf in (z, master):
            for idx in range(len(buf)):
                buf[idx] = 0


def perform_ecdhe_handshake(sock: socket.socket, runtime: "AgentRuntime") -> SessionCryptoContext:
    hello_frame, pending = create_hello_handshake(runtime.config, runtime.agent_private)
    runtime.send_frame(sock, hello_frame)
    ack_frame = read_single_ascii_frame(
        sock,
        max_frame_bytes=runtime.config["maxFrameBytes"],
        timeout_seconds=runtime.config["socketTimeoutSeconds"],
    )
    try:
        ack_dict = json.loads(ack_frame)
    except json.JSONDecodeError as exc:
        raise EnvelopeCryptoError(f"Malformed HELLO_ACK JSON: {exc}") from exc

    session = complete_hello_ack(ack_dict, pending, runtime.config, runtime.server_public)
    runtime.set_session(session)
    ttl_rem = int(max(0.0, session.expires_monotonic - time.monotonic()))
    print(
        f"[+] Handshake OK: ECDHE-P256 + HKDF-SHA256 + AES-256-GCM "
        f"(SessionId={session.session_id[:8]}..., TTL={ttl_rem}s)"
    )
    return session


def read_single_ascii_frame(sock: socket.socket, max_frame_bytes: int, timeout_seconds: float) -> str:
    """Reads one newline-delimited ASCII frame synchronously (used for REGISTER_ACK handshake)."""
    deadline = time.monotonic() + timeout_seconds
    buffer = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out waiting for Server REGISTER_ACK.")
        sock.settimeout(min(1.0, remaining))
        try:
            chunk = sock.recv(8192)
        except socket.timeout:
            continue
        if not chunk:
            raise ConnectionError(
                "Server closed connection during auto-enrollment (check enrollmentToken / AgentId)."
            )
        for b in chunk:
            if b == 10:  # '\n'
                if buffer and buffer[-1] == 13:  # '\r'
                    del buffer[-1]
                if not buffer:
                    continue
                return buffer.decode("ascii")
            if b > 0x7F:
                raise EnvelopeCryptoError("Server REGISTER_ACK frame contains non-ASCII bytes.")
            if len(buffer) >= max_frame_bytes:
                raise EnvelopeCryptoError("Server REGISTER_ACK frame exceeds maxFrameBytes.")
            buffer.append(b)


# =====================================================================
# AUTO-ENROLLMENT & AUTO-ASSIGNED AGENT ID VIA ENROLLMENT TOKEN
# =====================================================================

def _enrollment_marker_path(config: dict[str, Any]) -> Path:
    return config["agentPrivateKeyPath"].parent / ".enrolled"


def _public_key_sha256(agent_private) -> str:
    pub_der = agent_private.public_key().export_key(format="DER")
    return hashlib.sha256(pub_der).hexdigest()


def _sanitize_host_prefix(hostname: str) -> str:
    clean = re.sub(r"[^A-Z0-9-]", "-", (hostname or "").strip().upper())
    clean = re.sub(r"-{2,}", "-", clean).strip("-")
    if not clean:
        clean = "NODE"
    if len(clean) > 20:
        clean = clean[:20].rstrip("-")
    return clean


def _enrollment_matches_current_host(saved: dict[str, Any]) -> bool:
    cur_host = socket.gethostname().strip()
    saved_host = str(saved.get("hostname", "")).strip()
    if saved_host:
        return saved_host.lower() == cur_host.lower()
    saved_agent_id = str(saved.get("agentId", "")).strip().upper()
    if saved_agent_id.startswith("AGT-") and len(saved_agent_id) > 11 and saved_agent_id[-7] == "-":
        embedded_host = saved_agent_id[4:-7]
        return embedded_host == _sanitize_host_prefix(cur_host)
    return True


def restore_enrolled_identity(config: dict[str, Any], agent_private) -> bool:
    """Khôi phục AgentId & KeyId đã được Server cấp phát từ keys/.enrolled nếu khớp khóa riêng và đúng hostname."""
    marker = _enrollment_marker_path(config)
    if not marker.is_file():
        return False
    try:
        saved = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False

    if not _enrollment_matches_current_host(saved):
        print(
            f"[!] Phát hiện keys/.enrolled thuộc máy khác "
            f"('{saved.get('hostname') or saved.get('agentId')}' != '{socket.gethostname()}') -> hủy cache cũ để tránh trùng Agent ID."
        )
        try:
            marker.unlink()
        except OSError:
            pass
        return False

    if (
        saved.get("serverHost") != config["serverHost"]
        or saved.get("serverPort") != config["serverPort"]
        or saved.get("publicKeySha256") != _public_key_sha256(agent_private)
    ):
        return False

    saved_agent_id = str(saved.get("agentId", "")).strip()
    saved_key_id = str(saved.get("keyId", "")).strip()
    if not saved_agent_id or not saved_key_id or saved_agent_id.upper() == "AUTO":
        return False

    if config.get("autoAssignId"):
        config["agentId"] = saved_agent_id
        config["keyId"] = saved_key_id
        return True

    return saved_agent_id == config["agentId"] and saved_key_id == config["keyId"]


def reset_agent_identity(config: dict[str, Any], regenerate_key: bool = True):
    """Xóa danh tính cũ và sinh private key RSA-3072 mới để tạo phiên Agent độc lập."""
    config["agentId"] = "AUTO"
    config["keyId"] = "AUTO"
    config["autoAssignId"] = True
    _, new_priv = load_or_generate_keys(config, force_new_key=regenerate_key)
    return new_priv


def is_already_enrolled(config: dict[str, Any], agent_private) -> bool:
    if config["agentId"].upper() == "AUTO" or config["keyId"].upper() == "AUTO":
        return False
    return restore_enrolled_identity(config, agent_private)


def ensure_enrolled(sock: socket.socket, runtime: "AgentRuntime") -> None:
    config = runtime.config
    if not config["autoEnroll"] or not config["enrollmentToken"]:
        return

    if is_already_enrolled(config, runtime.agent_private):
        return

    request_id = str(uuid.uuid4())
    timestamp_utc = utc_now_iso()
    agent_pub_pem = runtime.agent_private.public_key().export_key(format="PEM").decode("ascii")

    requesting_auto_id = config.get("autoAssignId", False) or config["agentId"].upper() == "AUTO"
    wire_agent_id = f"AUTO-{uuid.uuid4().hex[:12]}" if requesting_auto_id else config["agentId"]
    wire_key_id = "AUTO" if (requesting_auto_id or config["keyId"].upper() == "AUTO") else config["keyId"]

    enroll_config = {**config, "agentId": wire_agent_id, "keyId": wire_key_id}
    enroll_body = {
        "agentId": wire_agent_id,
        "keyId": wire_key_id,
        "enrollmentToken": config["enrollmentToken"],
        "agentPublicKeyPem": agent_pub_pem,
        "hostname": socket.gethostname(),
        "operatingSystem": platform.system(),
    }

    if requesting_auto_id:
        print("[*] Đang gửi yêu cầu đăng ký & xin Server tự động cấp phát AgentId...")
    else:
        print(f"[*] Auto-enrolling Agent '{wire_agent_id}' (KeyId: {wire_key_id}) via Enrollment Token...")

    register_frame = seal_agent_envelope(
        message_type="REGISTER",
        body=enroll_body,
        message_id=request_id,
        timestamp_utc=timestamp_utc,
        config=enroll_config,
        server_public=runtime.server_public,
        agent_private=runtime.agent_private,
    )
    runtime.send_frame(sock, register_frame)

    ack_frame = read_single_ascii_frame(
        sock,
        max_frame_bytes=config["maxFrameBytes"],
        timeout_seconds=config["socketTimeoutSeconds"],
    )
    ack = open_server_envelope(
        frame=ack_frame,
        expected_message_type="REGISTER_ACK",
        config=enroll_config,
        server_public=runtime.server_public,
        agent_private=runtime.agent_private,
        allow_assigned_agent_id=requesting_auto_id,
    )

    if ack.get("requestId") != request_id:
        raise EnvelopeCryptoError("REGISTER_ACK requestId does not match our enrollment request.")

    status = str(ack.get("status", "")).upper()
    if status == "REJECTED":
        raise EnrollmentRejectedError(
            f"Server từ chối đăng ký Agent '{wire_agent_id}': "
            f"{ack.get('message', 'Trùng AgentId với khóa công khai khác.')}"
        )
    if status not in ("ENROLLED", "ALREADY_ENROLLED"):
        raise EnvelopeCryptoError(f"Auto-enrollment rejected by Server: {ack}")

    assigned_agent_id = str(ack.get("agentId", "")).strip()
    assigned_key_id = str(ack.get("keyId", "")).strip()
    if not assigned_agent_id or not assigned_key_id or assigned_agent_id.upper() == "AUTO":
        raise EnvelopeCryptoError("Server REGISTER_ACK did not return a valid assigned AgentId/KeyId.")

    config["agentId"] = assigned_agent_id
    config["keyId"] = assigned_key_id

    marker = _enrollment_marker_path(config)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        json.dumps(
            {
                "agentId": assigned_agent_id,
                "keyId": assigned_key_id,
                "hostname": socket.gethostname(),
                "serverHost": config["serverHost"],
                "serverPort": config["serverPort"],
                "publicKeySha256": _public_key_sha256(runtime.agent_private),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(
        f"[+] Auto-enrollment succeeded: status={status} | "
        f"AgentId={assigned_agent_id} | KeyId={assigned_key_id} | {ack.get('message', '')}"
    )


# =====================================================================
# RUNTIME STATE & COMMAND EXECUTION
# =====================================================================

class AgentRuntime:
    def __init__(self, config: dict[str, Any], server_public, agent_private) -> None:
        self.config = config
        self.server_public = server_public
        self.agent_private = agent_private
        self.started_monotonic = time.monotonic()

        self.state_lock = threading.Lock()
        self.send_lock = threading.Lock()
        self.rotation_lock = threading.Lock()
        self.poll_now_event = threading.Event()
        self.connection_lost_event = threading.Event()
        self.handshake_ready_event = threading.Event()
        self.handshake_ready_event.set()

        self.session_id = str(uuid.uuid4())
        self.sequence = 0
        self.session: SessionCryptoContext | None = None
        self.pending_handshake: PendingHandshake | None = None
        self.interval_seconds = float(config["intervalSeconds"])
        self.seen_commands: set[str] = set()
        self.seen_command_queue: deque[str] = deque()

    def set_session(self, new_session: SessionCryptoContext) -> None:
        old_session: SessionCryptoContext | None
        with self.state_lock:
            old_session = self.session
            self.session = new_session
            self.session_id = new_session.session_id
            self.sequence = 0
        if old_session is not None:
            old_session.wipe()

    def wipe_session(self) -> None:
        with self.state_lock:
            old_session = self.session
            self.session = None
        if old_session is not None:
            old_session.wipe()

    def begin_rotation(self, sock: socket.socket) -> None:
        with self.rotation_lock:
            if self.pending_handshake is not None:
                return
            self.handshake_ready_event.clear()
            hello_frame, pending = create_hello_handshake(self.config, self.agent_private)
            self.pending_handshake = pending
        self.send_frame(sock, hello_frame)
        print(f"[*] Sent ECDHE HELLO for session rotation (SessionId={pending.session_id[:8]}...).")

    def complete_rotation(self, ack_dict: dict[str, Any]) -> None:
        with self.rotation_lock:
            pending = self.pending_handshake
            if pending is None:
                raise EnvelopeCryptoError("Received unexpected HELLO_ACK with no pending handshake.")
            try:
                new_session = complete_hello_ack(ack_dict, pending, self.config, self.server_public)
                self.set_session(new_session)
                ttl_rem = int(max(0.0, new_session.expires_monotonic - time.monotonic()))
                print(
                    f"[+] Session rotated: ECDHE-P256 + HKDF-SHA256 + AES-256-GCM "
                    f"(SessionId={new_session.session_id[:8]}..., TTL={ttl_rem}s)"
                )
            finally:
                self.pending_handshake = None
                self.handshake_ready_event.set()

    def ensure_active_session(self, sock: socket.socket) -> SessionCryptoContext:
        if not self.handshake_ready_event.wait(timeout=self.config["socketTimeoutSeconds"]):
            raise TimeoutError("Timed out waiting for ECDHE session rotation.")

        with self.state_lock:
            sess = self.session

        if sess is None or sess.should_rotate():
            self.begin_rotation(sock)
            if not self.handshake_ready_event.wait(timeout=self.config["socketTimeoutSeconds"]):
                raise TimeoutError("Timed out waiting for HELLO_ACK during session rotation.")
            with self.state_lock:
                sess = self.session
            if sess is None:
                raise EnvelopeCryptoError("Session unavailable after handshake.")

        return sess

    def seal_uplink_frame(
        self,
        sock: socket.socket,
        message_type: str,
        body: dict[str, Any],
        timestamp_utc: str,
        stats_out: dict[str, Any] | None = None,
    ) -> str:
        sess = self.ensure_active_session(sock)
        return sess.seal_frame(message_type, body, timestamp_utc, self.config, stats_out=stats_out)

    def next_sequence(self) -> tuple[str, int]:
        with self.state_lock:
            self.sequence += 1
            return self.session_id, self.sequence

    def get_session_id(self) -> str:
        with self.state_lock:
            return self.session_id

    def get_interval(self) -> float:
        with self.state_lock:
            return self.interval_seconds

    def send_frame(self, sock: socket.socket, frame: str) -> None:
        data = frame.encode("ascii")
        with self.send_lock:
            sock.sendall(data)

    def execute_command(self, command: dict[str, Any]) -> dict[str, Any]:
        cmd_id = str(command.get("commandId", ""))
        cmd_type = str(command.get("commandType", "")).strip().upper()
        params = command.get("parameters") or {}
        if not isinstance(params, dict):
            params = {}

        status = "SUCCEEDED"
        message = ""

        if cmd_type == "POLL_NOW":
            self.poll_now_event.set()
            message = "Triggered immediate telemetry collection."

        elif cmd_type == "SET_INTERVAL":
            raw_interval = params.get("intervalSeconds")
            try:
                new_interval = float(raw_interval)
                if not math.isfinite(new_interval) or not 2.0 <= new_interval <= 60.0:
                    raise ValueError("out of range")
                with self.state_lock:
                    self.interval_seconds = new_interval
                self.poll_now_event.set()
                message = f"Collection interval updated to {new_interval:g}s."
            except (TypeError, ValueError):
                status = "REJECTED"
                message = "intervalSeconds must be between 2 and 60."

        elif cmd_type == "PING_AGENT":
            uptime_sec = int(time.monotonic() - self.started_monotonic)
            message = (
                f"PONG from {socket.gethostname()} | uptime={uptime_sec}s | "
                f"interval={self.get_interval():g}s"
            )

        elif cmd_type == "ROTATE_SESSION":
            self.poll_now_event.set()
            message = "Initiating ECDHE P-256 session rotation."

        else:
            status = "REJECTED"
            message = f"Unsupported commandType '{cmd_type}'."

        return {
            "commandId": cmd_id,
            "agentId": self.config["agentId"],
            "commandType": cmd_type,
            "status": status,
            "message": message,
            "executedAtUtc": utc_now_iso(),
        }


def command_receiver_loop(sock: socket.socket, runtime: AgentRuntime, stop_event: threading.Event) -> None:
    """Listens on the shared TCP socket for RSA-encrypted Server -> Agent commands."""
    max_frame_bytes = runtime.config["maxFrameBytes"]
    buffer = bytearray()
    discarding_frame = False

    while not stop_event.is_set():
        try:
            sock.settimeout(1.0)
            chunk = sock.recv(8192)
            if not chunk:
                runtime.connection_lost_event.set()
                return

            for b in chunk:
                if b == 10:  # '\n'
                    if discarding_frame:
                        discarding_frame = False
                        buffer.clear()
                        continue
                    if buffer and buffer[-1] == 13:  # '\r'
                        del buffer[-1]
                    if not buffer:
                        continue
                    frame = buffer.decode("ascii")
                    buffer.clear()
                    try:
                        handle_server_frame(sock, runtime, frame)
                    except EnvelopeCryptoError as exc:
                        print(f"[SECURITY] Rejected invalid Server command: {exc}")
                elif not discarding_frame:
                    if b > 0x7F:
                        print("[SECURITY] Rejected Server frame: contains non-ASCII bytes.")
                        buffer.clear()
                        discarding_frame = True
                        continue
                    if len(buffer) >= max_frame_bytes:
                        print("[SECURITY] Rejected Server frame: exceeds maxFrameBytes.")
                        buffer.clear()
                        discarding_frame = True
                        continue
                    buffer.append(b)

        except socket.timeout:
            continue
        except (OSError, ssl.SSLError) as exc:
            if not stop_event.is_set():
                print(f"[!] Downlink receiver lost connection: {exc}")
                runtime.connection_lost_event.set()
            return


def heartbeat_sender_loop(
    sock: socket.socket,
    runtime: AgentRuntime,
    stop_event: threading.Event,
) -> None:
    """Sends lightweight encrypted HEARTBEAT frames independently of metric intervalSeconds."""
    hb_interval = float(runtime.config["heartbeatIntervalSeconds"])
    while not stop_event.wait(timeout=hb_interval):
        if runtime.connection_lost_event.is_set():
            return
        try:
            message_id = str(uuid.uuid4())
            timestamp_utc = utc_now_iso()
            body = {
                "agentId": runtime.config["agentId"],
                "sessionId": runtime.get_session_id(),
                "messageId": message_id,
                "timestampUtc": timestamp_utc,
                "intervalSeconds": runtime.get_interval(),
                "uptimeSeconds": int(time.monotonic() - runtime.started_monotonic),
            }
            frame = runtime.seal_uplink_frame(
                sock=sock,
                message_type="HEARTBEAT",
                body=body,
                timestamp_utc=timestamp_utc,
            )
            runtime.send_frame(sock, frame)
        except (OSError, ssl.SSLError) as exc:
            if not stop_event.is_set():
                print(f"[!] Heartbeat sender lost connection: {exc}")
                runtime.connection_lost_event.set()
            return
        except Exception as exc:
            print(f"[!] Heartbeat error: {exc}")


def handle_server_frame(sock: socket.socket, runtime: AgentRuntime, frame: str) -> None:
    try:
        parsed = json.loads(frame)
    except json.JSONDecodeError as exc:
        raise EnvelopeCryptoError(f"Malformed server frame JSON: {exc}") from exc

    if isinstance(parsed, dict) and parsed.get("v") == SESSION_PROTOCOL_VERSION:
        msg_type = str(parsed.get("type", ""))
        if msg_type == "HELLO_ACK":
            runtime.complete_rotation(parsed)
            return
        with runtime.state_lock:
            sess = runtime.session
        if sess is None:
            raise EnvelopeCryptoError("Received v2 server frame with no active session.")
        command = sess.open_frame(parsed, "COMMAND", runtime.config)
    else:
        command = open_server_envelope(
            frame=frame,
            expected_message_type="COMMAND",
            config=runtime.config,
            server_public=runtime.server_public,
            agent_private=runtime.agent_private,
            seen_ids=runtime.seen_commands,
            seen_queue=runtime.seen_command_queue,
        )

    cmd_type = str(command.get("commandType", "")).strip().upper()
    print(
        f"[<-] Verified & decrypted Server command: "
        f"{cmd_type} (id={str(command.get('commandId', ''))[:8]}...)"
    )

    ack = runtime.execute_command(command)
    with runtime.state_lock:
        active_sess = runtime.session
    if active_sess is not None:
        ack_frame = active_sess.seal_frame("COMMAND_ACK", ack, ack["executedAtUtc"], runtime.config)
    else:
        ack_frame = seal_agent_envelope(
            message_type="COMMAND_ACK",
            body=ack,
            message_id=ack["commandId"],
            timestamp_utc=ack["executedAtUtc"],
            config=runtime.config,
            server_public=runtime.server_public,
            agent_private=runtime.agent_private,
        )
    runtime.send_frame(sock, ack_frame)
    print(f"[->] Sent encrypted COMMAND_ACK: status={ack['status']} | {ack['message']}")

    if cmd_type == "ROTATE_SESSION" and ack["status"] == "SUCCEEDED":
        runtime.begin_rotation(sock)


def collect_metric(
    config: dict[str, Any],
    local_ip: str,
    session_id: str,
    sequence: int,
    previous_net: dict[str, tuple[int, int]],
    elapsed: float,
) -> dict[str, Any]:
    memory = psutil.virtual_memory()
    primary_disk, disks = collect_disks()
    interfaces, upload, download, latency, packet_loss = collect_network(config, previous_net, elapsed)
    return {
        "agentId": config["agentId"],
        "sessionId": session_id,
        "sequence": sequence,
        "messageId": str(uuid.uuid4()),
        "timestamp": utc_now_iso(),
        "hostname": socket.gethostname(),
        "ipAddress": local_ip,
        "operatingSystem": platform.system(),
        "osVersion": platform.release(),
        "cpuUsage": round(psutil.cpu_percent(interval=None), 2),
        "ramUsage": round(memory.percent, 2),
        "ramTotalBytes": int(memory.total),
        "ramAvailableBytes": int(memory.available),
        "diskPath": primary_disk["diskPath"],
        "diskUsage": primary_disk["diskUsage"],
        "diskTotalBytes": primary_disk["diskTotalBytes"],
        "diskUsedBytes": primary_disk["diskUsedBytes"],
        "diskFreeBytes": primary_disk["diskFreeBytes"],
        "disks": disks,
        "services": check_services(config["services"]),
        "networkUploadBytesPerSecond": upload,
        "networkDownloadBytesPerSecond": download,
        "networkLatencyMs": latency,
        "packetLossPercent": packet_loss,
        "networkInterfaces": interfaces,
        "topProcesses": collect_processes(config["maxProcesses"]),
    }


class PersistentMetricBuffer:
    def __init__(self, path: Path, maxlen: int = 200) -> None:
        self.path = path
        self.maxlen = maxlen
        self.items: deque[dict[str, Any]] = deque(maxlen=maxlen)
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data[-self.maxlen:]:
                    if isinstance(item, dict):
                        self.items.append(item)
        except (OSError, json.JSONDecodeError):
            pass

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(list(self.items), separators=(",", ":")), encoding="utf-8")
        tmp.replace(self.path)

    def enqueue(self, metric: dict[str, Any]) -> None:
        self.items.append(metric)
        self._save()

    def pop_left(self) -> dict[str, Any] | None:
        if not self.items:
            return None
        item = self.items.popleft()
        self._save()
        return item

    def __len__(self) -> int:
        return len(self.items)


async def open_async_connection(
    config: dict[str, Any],
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    ssl_ctx = None
    server_hostname = None
    if config["useTls"]:
        ssl_ctx = ssl.create_default_context(cafile=config["tlsCaFile"] or None)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server_hostname = config["tlsServerName"] or config["serverHost"]

    return await asyncio.wait_for(
        asyncio.open_connection(
            config["serverHost"],
            config["serverPort"],
            ssl=ssl_ctx,
            server_hostname=server_hostname,
            limit=max(65536, config["maxFrameBytes"] + 16),
        ),
        timeout=config["socketTimeoutSeconds"],
    )


async def read_single_ascii_frame_async(
    reader: asyncio.StreamReader,
    max_frame_bytes: int,
    timeout_seconds: float,
) -> str:
    raw = await asyncio.wait_for(reader.readuntil(b"\n"), timeout=timeout_seconds)
    if len(raw) > max_frame_bytes + 2:
        raise EnvelopeCryptoError("Server frame exceeds maxFrameBytes.")
    return raw.rstrip(b"\r\n").decode("ascii")


async def ensure_enrolled_async(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    runtime: AgentRuntime,
) -> None:
    config = runtime.config
    if not config["autoEnroll"] or not config["enrollmentToken"]:
        return
    if is_already_enrolled(config, runtime.agent_private):
        return

    request_id = str(uuid.uuid4())
    timestamp_utc = utc_now_iso()
    agent_pub_pem = runtime.agent_private.public_key().export_key(format="PEM").decode("ascii")

    requesting_auto_id = config.get("autoAssignId", False) or config["agentId"].upper() == "AUTO"
    wire_agent_id = f"AUTO-{uuid.uuid4().hex[:12]}" if requesting_auto_id else config["agentId"]
    wire_key_id = "AUTO" if (requesting_auto_id or config["keyId"].upper() == "AUTO") else config["keyId"]

    enroll_config = {**config, "agentId": wire_agent_id, "keyId": wire_key_id}
    enroll_body = {
        "agentId": wire_agent_id,
        "keyId": wire_key_id,
        "enrollmentToken": config["enrollmentToken"],
        "agentPublicKeyPem": agent_pub_pem,
        "hostname": socket.gethostname(),
        "operatingSystem": platform.system(),
    }
    register_frame = seal_agent_envelope(
        message_type="REGISTER",
        body=enroll_body,
        message_id=request_id,
        timestamp_utc=timestamp_utc,
        config=enroll_config,
        server_public=runtime.server_public,
        agent_private=runtime.agent_private,
    )
    writer.write(register_frame.encode("ascii"))
    await writer.drain()

    ack_frame = await read_single_ascii_frame_async(
        reader, config["maxFrameBytes"], config["socketTimeoutSeconds"]
    )
    ack = open_server_envelope(
        frame=ack_frame,
        expected_message_type="REGISTER_ACK",
        config=enroll_config,
        server_public=runtime.server_public,
        agent_private=runtime.agent_private,
        allow_assigned_agent_id=requesting_auto_id,
    )
    if ack.get("requestId") != request_id:
        raise EnvelopeCryptoError("REGISTER_ACK requestId does not match our enrollment request.")

    status = str(ack.get("status", "")).upper()
    if status == "REJECTED":
        raise EnrollmentRejectedError(
            f"Server từ chối đăng ký Agent '{wire_agent_id}': "
            f"{ack.get('message', 'Trùng AgentId với khóa công khai khác.')}"
        )
    if status not in ("ENROLLED", "ALREADY_ENROLLED"):
        raise EnvelopeCryptoError(f"Auto-enrollment rejected by Server: {ack}")

    assigned_agent_id = str(ack.get("agentId", "")).strip()
    assigned_key_id = str(ack.get("keyId", "")).strip()
    if not assigned_agent_id or not assigned_key_id or assigned_agent_id.upper() == "AUTO":
        raise EnvelopeCryptoError("Server REGISTER_ACK did not return a valid assigned AgentId/KeyId.")

    config["agentId"] = assigned_agent_id
    config["keyId"] = assigned_key_id
    marker = _enrollment_marker_path(config)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        json.dumps(
            {
                "agentId": assigned_agent_id,
                "keyId": assigned_key_id,
                "hostname": socket.gethostname(),
                "serverHost": config["serverHost"],
                "serverPort": config["serverPort"],
                "publicKeySha256": _public_key_sha256(runtime.agent_private),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(
        f"[+] Auto-enrollment succeeded: status={status} | "
        f"AgentId={assigned_agent_id} | KeyId={assigned_key_id} | {ack.get('message', '')}"
    )


async def perform_ecdhe_handshake_async(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    runtime: AgentRuntime,
) -> SessionCryptoContext:
    hello_frame, pending = create_hello_handshake(runtime.config, runtime.agent_private)
    writer.write(hello_frame.encode("ascii"))
    await writer.drain()

    ack_frame = await read_single_ascii_frame_async(
        reader, runtime.config["maxFrameBytes"], runtime.config["socketTimeoutSeconds"]
    )
    ack_dict = json.loads(ack_frame)
    session = complete_hello_ack(ack_dict, pending, runtime.config, runtime.server_public)
    runtime.set_session(session)
    ttl_rem = int(max(0.0, session.expires_monotonic - time.monotonic()))
    print(
        f"[+] Handshake OK: ECDHE-P256 + HKDF-SHA256 + AES-256-GCM "
        f"(SessionId={session.session_id[:8]}..., TTL={ttl_rem}s)"
    )
    return session


async def writer_loop_async(
    writer: asyncio.StreamWriter,
    send_queue: asyncio.Queue[str],
    stop_event: asyncio.Event,
) -> None:
    try:
        while not stop_event.is_set():
            frame = await send_queue.get()
            writer.write(frame.encode("ascii"))
            await writer.drain()
    except (OSError, ssl.SSLError, asyncio.CancelledError):
        stop_event.set()


async def command_receiver_loop_async(
    reader: asyncio.StreamReader,
    send_queue: asyncio.Queue[str],
    runtime: AgentRuntime,
    stop_event: asyncio.Event,
    poll_event: asyncio.Event,
) -> None:
    max_frame_bytes = runtime.config["maxFrameBytes"]
    try:
        while not stop_event.is_set():
            raw = await reader.readuntil(b"\n")
            if len(raw) > max_frame_bytes + 2:
                print("[SECURITY] Rejected Server frame: exceeds maxFrameBytes.")
                continue
            frame = raw.rstrip(b"\r\n").decode("ascii")
            if not frame:
                continue
            try:
                parsed = json.loads(frame)
            except json.JSONDecodeError as exc:
                print(f"[SECURITY] Malformed server frame: {exc}")
                continue

            if isinstance(parsed, dict) and parsed.get("v") == SESSION_PROTOCOL_VERSION:
                if parsed.get("type") == "HELLO_ACK":
                    runtime.complete_rotation(parsed)
                    continue
                with runtime.state_lock:
                    sess = runtime.session
                if sess is None:
                    print("[SECURITY] Received v2 frame with no active session.")
                    continue
                try:
                    command = sess.open_frame(parsed, "COMMAND", runtime.config)
                except EnvelopeCryptoError as exc:
                    print(f"[SECURITY] Rejected invalid Server command: {exc}")
                    continue
            else:
                try:
                    command = open_server_envelope(
                        frame=frame,
                        expected_message_type="COMMAND",
                        config=runtime.config,
                        server_public=runtime.server_public,
                        agent_private=runtime.agent_private,
                        seen_ids=runtime.seen_commands,
                        seen_queue=runtime.seen_command_queue,
                    )
                except EnvelopeCryptoError as exc:
                    print(f"[SECURITY] Rejected invalid Server command: {exc}")
                    continue

            cmd_type = str(command.get("commandType", "")).strip().upper()
            print(
                f"[<-] Verified & decrypted Server command: "
                f"{cmd_type} (id={str(command.get('commandId', ''))[:8]}...)"
            )
            ack = runtime.execute_command(command)
            if runtime.poll_now_event.is_set():
                poll_event.set()

            with runtime.state_lock:
                active_sess = runtime.session
            if active_sess is not None:
                ack_frame = active_sess.seal_frame("COMMAND_ACK", ack, ack["executedAtUtc"], runtime.config)
            else:
                ack_frame = seal_agent_envelope(
                    message_type="COMMAND_ACK",
                    body=ack,
                    message_id=ack["commandId"],
                    timestamp_utc=ack["executedAtUtc"],
                    config=runtime.config,
                    server_public=runtime.server_public,
                    agent_private=runtime.agent_private,
                )
            await send_queue.put(ack_frame)
            print(f"[->] Sent encrypted COMMAND_ACK: status={ack['status']} | {ack['message']}")

            if cmd_type == "ROTATE_SESSION" and ack["status"] == "SUCCEEDED":
                with runtime.rotation_lock:
                    if runtime.pending_handshake is None:
                        runtime.handshake_ready_event.clear()
                        hello_frame, pending = create_hello_handshake(runtime.config, runtime.agent_private)
                        runtime.pending_handshake = pending
                        await send_queue.put(hello_frame)
    except (asyncio.IncompleteReadError, OSError, ssl.SSLError, asyncio.CancelledError):
        stop_event.set()


async def heartbeat_sender_loop_async(
    send_queue: asyncio.Queue[str],
    runtime: AgentRuntime,
    stop_event: asyncio.Event,
) -> None:
    hb_interval = float(runtime.config["heartbeatIntervalSeconds"])
    while not stop_event.is_set():
        await asyncio.sleep(hb_interval)
        if stop_event.is_set():
            return
        if not runtime.handshake_ready_event.is_set():
            continue
        try:
            with runtime.state_lock:
                sess = runtime.session
            if sess is None:
                continue
            message_id = str(uuid.uuid4())
            ts = utc_now_iso()
            body = {
                "agentId": runtime.config["agentId"],
                "sessionId": sess.session_id,
                "messageId": message_id,
                "timestampUtc": ts,
                "intervalSeconds": runtime.get_interval(),
                "uptimeSeconds": int(time.monotonic() - runtime.started_monotonic),
            }
            frame = sess.seal_frame("HEARTBEAT", body, ts, runtime.config)
            await send_queue.put(frame)
        except Exception as exc:
            print(f"[!] Heartbeat error: {exc}")


def parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MonitoringAgent (Protocol v2 + TLSv1.2+)")
    parser.add_argument(
        "--new-key",
        "--reset-key",
        "--reset-identity",
        action="store_true",
        dest="new_key",
        help="Delete cached .enrolled & old agent_private.pem, generate a fresh RSA-3072 key, and enroll a new Agent session.",
    )
    parser.add_argument(
        "--gen-key-only",
        action="store_true",
        dest="gen_key_only",
        help="Generate a fresh RSA-3072 keys/agent_private.pem (clearing old .enrolled) and exit.",
    )
    args, _ = parser.parse_known_args(argv)
    return args


async def run_agent_async(cli_args: argparse.Namespace | None = None) -> None:
    if cli_args is None:
        cli_args = parse_cli_args()
    config = load_config()
    force_new = bool(cli_args.new_key or cli_args.gen_key_only)
    server_public, agent_private = load_or_generate_keys(config, force_new_key=force_new)
    if cli_args.gen_key_only:
        print(f"[+] Hoàn tất tạo private key RSA-3072 mới cho phiên Agent tiếp theo: {config['agentPrivateKeyPath']}")
        return

    had_marker = _enrollment_marker_path(config).is_file()
    restored = False if force_new else restore_enrolled_identity(config, agent_private)
    if config.get("autoAssignId") and had_marker and not restored and not force_new:
        agent_private = reset_agent_identity(config, regenerate_key=True)
    runtime = AgentRuntime(config, server_public, agent_private)
    offline_buffer = PersistentMetricBuffer(BASE_DIR / "buffer" / "offline_metrics.json", maxlen=200)

    psutil.cpu_percent(interval=0.5)
    for proc in psutil.process_iter():
        try:
            proc.cpu_percent(interval=None)
        except psutil.Error:
            pass
    initial_net = psutil.net_io_counters(pernic=True)
    previous_net: dict[str, tuple[int, int]] = {
        name: (c.bytes_sent, c.bytes_recv) for name, c in initial_net.items()
    }

    comp_status = (
        f"ZLIB (level={config['compressionLevel']}, min={config['compressionMinBytes']}B)"
        if config["enableCompression"]
        else "OFF"
    )
    id_display = (
        f"{config['agentId']} (Auto-assigned, cached)"
        if (config["autoAssignId"] and restored)
        else ("AUTO (chờ Server cấp phát)" if config["autoAssignId"] else f"{config['agentId']} (Manual)")
    )
    print("=" * 72)
    print("NETWORK MONITORING AGENT (ASYNCIO + PROTOCOL v2 ECDHE-P256 + AES-256-GCM)")
    print(f"Agent ID  : {id_display} (KeyId: {config['keyId']})")
    print(f"Server    : {config['serverHost']}:{config['serverPort']} (TLS={'ON' if config['useTls'] else 'OFF'})")
    print(f"Heartbeat : every {config['heartbeatIntervalSeconds']:g}s | Metric: every {config['intervalSeconds']:g}s")
    print(f"Compress  : {comp_status}")
    print(f"Enroll    : {'AUTO (Token configured)' if (config['autoEnroll'] and config['enrollmentToken']) else 'PRE-REGISTERED'}")
    print("Handshake : ECDHE P-256 (SPKI) + RSA-3072 PSS + HKDF-SHA256 (PFS)")
    print("Session   : Compress-then-Encrypt AES-256-GCM (12B Nonce, 1-layer NDJSON)")
    print(f"OfflineBuf: {len(offline_buffer)} queued metric(s)")
    print("=" * 72)

    last_cycle = time.monotonic()

    while True:
        writer: asyncio.StreamWriter | None = None
        stop_event = asyncio.Event()
        poll_event = asyncio.Event()
        tasks: list[asyncio.Task[Any]] = []

        handshake_phase = False
        try:
            print(f"[*] Connecting to Monitoring.Server {config['serverHost']}:{config['serverPort']}...")
            reader, writer = await open_async_connection(config)
            local_ip = get_local_ip(config["serverHost"], config["serverPort"])
            print(f"[+] Connected to Monitoring.Server (Local IP: {local_ip}).")

            await ensure_enrolled_async(reader, writer, runtime)
            handshake_phase = True
            await perform_ecdhe_handshake_async(reader, writer, runtime)
            handshake_phase = False

            send_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=256)
            tasks = [
                asyncio.create_task(writer_loop_async(writer, send_queue, stop_event)),
                asyncio.create_task(command_receiver_loop_async(reader, send_queue, runtime, stop_event, poll_event)),
                asyncio.create_task(heartbeat_sender_loop_async(send_queue, runtime, stop_event)),
            ]

            while not stop_event.is_set():
                cycle_start = time.monotonic()
                elapsed = max(1.0, cycle_start - last_cycle)
                last_cycle = cycle_start

                # Wait briefly if a live rotation is in progress
                for _ in range(int(config["socketTimeoutSeconds"] * 10)):
                    if runtime.handshake_ready_event.is_set() or stop_event.is_set():
                        break
                    await asyncio.sleep(0.1)

                with runtime.state_lock:
                    sess = runtime.session
                if sess is not None and sess.should_rotate():
                    with runtime.rotation_lock:
                        if runtime.pending_handshake is None:
                            runtime.handshake_ready_event.clear()
                            hello_frame, pending = create_hello_handshake(config, runtime.agent_private)
                            runtime.pending_handshake = pending
                            await send_queue.put(hello_frame)
                    continue

                # Flush any buffered offline metrics first (with fresh envelopeTimestamp)
                while len(offline_buffer) > 0 and not stop_event.is_set():
                    buffered = offline_buffer.pop_left()
                    if buffered is None:
                        break
                    session_id, sequence = runtime.next_sequence()
                    buffered["agentId"] = config["agentId"]
                    buffered["sessionId"] = session_id
                    buffered["sequence"] = sequence
                    if sess is None:
                        offline_buffer.enqueue(buffered)
                        break
                    frame = sess.seal_frame("METRIC", buffered, utc_now_iso(), config)
                    await send_queue.put(frame)

                session_id, sequence = runtime.next_sequence()
                metric = collect_metric(config, local_ip, session_id, sequence, previous_net, elapsed)
                if sess is None or stop_event.is_set():
                    offline_buffer.enqueue(metric)
                    break

                stats: dict[str, Any] = {}
                frame = sess.seal_frame("METRIC", metric, utc_now_iso(), config, stats_out=stats)
                await send_queue.put(frame)

                lat = f"{metric['networkLatencyMs']:.1f}ms" if metric["networkLatencyMs"] is not None else "N/A"
                raw_b = stats.get("rawBytes", 0)
                pay_b = stats.get("payloadBytes", 0)
                frm_b = stats.get("frameBytes", len(frame))
                comp_name = stats.get("compression", COMPRESSION_NONE)
                saved_pct = ((1.0 - (pay_b / raw_b)) * 100.0) if raw_b > 0 else 0.0
                print(
                    f"[->] {config['agentId']} seq={sequence} CPU={metric['cpuUsage']:.1f}% "
                    f"RAM={metric['ramUsage']:.1f}% Disk={metric['diskUsage']:.1f}% "
                    f"NET↓={metric['networkDownloadBytesPerSecond']:.0f}B/s "
                    f"NET↑={metric['networkUploadBytesPerSecond']:.0f}B/s RTT={lat} "
                    f"[{comp_name}:{raw_b}B->{pay_b}B ({saved_pct:.0f}%), frame={frm_b}B]"
                )

                wait_seconds = max(0.0, runtime.get_interval() - (time.monotonic() - cycle_start))
                if wait_seconds > 0:
                    try:
                        await asyncio.wait_for(poll_event.wait(), timeout=wait_seconds)
                        poll_event.clear()
                        runtime.poll_now_event.clear()
                    except asyncio.TimeoutError:
                        pass

        except EnrollmentRejectedError as exc:
            err_msg = str(exc)
            if config.get("autoAssignId") and config.get("autoEnroll") and (
                "already belongs to host" in err_msg.lower()
                or "trùng" in err_msg.lower()
                or "disabled" in err_msg.lower()
                or "expired" in err_msg.lower()
            ):
                print(f"[!] {err_msg} -> Tự động sinh khóa RSA-3072 mới và đăng ký lại phiên Agent mới...")
                agent_private = reset_agent_identity(config, regenerate_key=True)
                runtime.agent_private = agent_private
                await asyncio.sleep(config["connectRetrySeconds"])
                continue
            print("\n" + "!" * 72)
            print(f"[ENROLLMENT REJECTED] {exc}")
            print("!" * 72)
            sys.exit(2)
        except (OSError, ssl.SSLError, ValueError, TimeoutError, EnvelopeCryptoError, asyncio.IncompleteReadError) as exc:
            if handshake_phase and config.get("autoAssignId") and config.get("autoEnroll") and isinstance(exc, (asyncio.IncompleteReadError, ConnectionResetError, ConnectionAbortedError, EnvelopeCryptoError)):
                print(f"[!] Handshake bị từ chối với danh tính '{config['agentId']}' ({exc}) -> Tự động sinh private_key mới & đăng ký Agent ID mới...")
                agent_private = reset_agent_identity(config, regenerate_key=True)
                runtime.agent_private = agent_private
            # Buffer a metric snapshot while offline so telemetry isn't lost
            try:
                cycle_start = time.monotonic()
                elapsed = max(1.0, cycle_start - last_cycle)
                last_cycle = cycle_start
                snap = collect_metric(config, "127.0.0.1", runtime.get_session_id(), 1, previous_net, elapsed)
                offline_buffer.enqueue(snap)
            except Exception:
                pass
            print(f"[!] Server connection error: {exc}. Buffered={len(offline_buffer)}. Retry in {config['connectRetrySeconds']}s...")
            await asyncio.sleep(config["connectRetrySeconds"])
        finally:
            stop_event.set()
            for t in tasks:
                t.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            runtime.wipe_session()
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass


def run_agent() -> None:
    cli_args = parse_cli_args()
    asyncio.run(run_agent_async(cli_args))


if __name__ == "__main__":
    try:
        run_agent()
    except AgentConfigError as exc:
        print(f"[CONFIG ERROR] {exc}")
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(0)
