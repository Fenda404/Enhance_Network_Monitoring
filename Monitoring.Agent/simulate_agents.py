from __future__ import annotations

import argparse
import asyncio
import json
import random
import statistics
import time
import uuid
from pathlib import Path

from Crypto.PublicKey import RSA
import Agent

PROFILES = [
    ("WEB-SRV", "Ubuntu", "24.04", [("Web_HTTP", 80), ("Web_HTTPS", 443)]),
    ("DB-SRV", "Debian", "12", [("Database_PostgreSQL", 5432), ("Cache_Redis", 6379)]),
    ("FILE-SRV", "Windows", "11", [("Windows_RDP", 3389), ("SMB_FileShare", 445)]),
]


def build_sim_metric(agent_id: str, session_id: str, seq: int, idx: int, fault: bool) -> dict:
    prefix, os_name, os_ver, svcs = PROFILES[idx % len(PROFILES)]
    cpu = random.uniform(91.0, 99.0) if (fault and idx % 3 == 0) else random.uniform(8.0, 45.0)
    ram = random.uniform(91.0, 97.0) if (fault and idx % 3 == 1) else random.uniform(30.0, 65.0)
    svc_status = "DOWN" if (fault and idx % 3 == 2) else "UP"
    ram_total = 16 * 1024 * 1024 * 1024
    ram_avail = int(ram_total * (1.0 - ram / 100.0))

    return {
        "agentId": agent_id,
        "sessionId": session_id,
        "sequence": seq,
        "messageId": str(uuid.uuid4()),
        "timestamp": Agent.utc_now_iso(),
        "hostname": f"{prefix}-{idx + 1:02d}",
        "ipAddress": f"10.10.{idx // 250}.{(idx % 250) + 10}",
        "operatingSystem": os_name,
        "osVersion": os_ver,
        "cpuUsage": round(cpu, 2),
        "ramUsage": round(ram, 2),
        "ramTotalBytes": ram_total,
        "ramAvailableBytes": ram_avail,
        "diskPath": "/" if os_name != "Windows" else "C:\\",
        "diskUsage": round(random.uniform(25.0, 75.0), 2),
        "diskTotalBytes": 512 * 1024 * 1024 * 1024,
        "diskUsedBytes": 200 * 1024 * 1024 * 1024,
        "diskFreeBytes": 312 * 1024 * 1024 * 1024,
        "disks": [
            {
                "diskPath": "/" if os_name != "Windows" else "C:\\",
                "device": "nvme0n1",
                "diskTotalBytes": 512 * 1024 * 1024 * 1024,
                "diskUsedBytes": 200 * 1024 * 1024 * 1024,
                "diskFreeBytes": 312 * 1024 * 1024 * 1024,
                "diskUsage": 39.06,
            }
        ],
        "services": [
            {
                "name": name,
                "host": "127.0.0.1",
                "port": port,
                "status": svc_status,
                "responseTimeMs": -1.0 if svc_status == "DOWN" else round(random.uniform(0.8, 12.5), 2),
            }
            for name, port in svcs
        ],
        "networkUploadBytesPerSecond": round(random.uniform(5000, 180000), 2),
        "networkDownloadBytesPerSecond": round(random.uniform(12000, 950000), 2),
        "networkLatencyMs": round(random.uniform(1.0, 35.0), 2),
        "packetLossPercent": 0.0,
        "networkInterfaces": [
            {"name": "eth0", "uploadBytesPerSecond": 24000.0, "downloadBytesPerSecond": 145000.0}
        ],
        "topProcesses": [
            {"pid": 1000 + p, "name": f"worker-{p}", "cpuPercent": 2.5, "memoryPercent": 1.2, "memoryBytes": 120_000_000}
            for p in range(5)
        ],
    }


async def simulate_one_agent(
    idx: int,
    config: dict,
    server_public,
    rounds: int,
    interval: float,
    inject_fault: bool,
    metrics_out: list[dict],
) -> None:
    agent_priv = RSA.generate(3072)
    agent_cfg = {
        **config,
        "agentId": "AUTO",
        "keyId": "AUTO",
        "autoAssignId": True,
        "autoEnroll": True,
    }
    runtime = Agent.AgentRuntime(agent_cfg, server_public, agent_priv)
    writer = None
    try:
        reader, writer = await Agent.open_async_connection(agent_cfg)
        await Agent.ensure_enrolled_async(reader, writer, runtime)
        session = await Agent.perform_ecdhe_handshake_async(reader, writer, runtime)

        for r in range(1, rounds + 1):
            if inject_fault and r == rounds // 2 and idx % 5 == 0:
                # Simulate transient disconnect & reconnect
                writer.close()
                await writer.wait_closed()
                reader, writer = await Agent.open_async_connection(agent_cfg)
                session = await Agent.perform_ecdhe_handshake_async(reader, writer, runtime)

            t0 = time.perf_counter()
            sid, seq = runtime.next_sequence()
            m = build_sim_metric(agent_cfg["agentId"], sid, seq, idx, fault=inject_fault and r >= 2)
            stats: dict = {}
            frame = session.seal_frame("METRIC", m, Agent.utc_now_iso(), agent_cfg, stats_out=stats)
            writer.write(frame.encode("ascii"))
            await writer.drain()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            metrics_out.append({
                "rawBytes": stats["rawBytes"],
                "payloadBytes": stats["payloadBytes"],
                "frameBytes": stats["frameBytes"],
                "elapsedMs": elapsed_ms,
            })
            await asyncio.sleep(interval)
    finally:
        runtime.wipe_session()
        if writer is not None:
            writer.close()


async def main_async(count: int, rounds: int, interval: float, inject_fault: bool) -> None:
    config = Agent.load_config()
    server_public, _ = Agent.load_or_generate_keys(config)
    results: list[dict] = []

    print(f"[*] Starting {count} simulated Agents ({rounds} rounds, fault_injection={inject_fault})...")
    t_start = time.perf_counter()
    await asyncio.gather(*(
        simulate_one_agent(i, config, server_public, rounds, interval, inject_fault, results)
        for i in range(count)
    ))
    total_sec = time.perf_counter() - t_start

    if not results:
        print("[!] No frames recorded.")
        return

    avg_raw = statistics.mean(r["rawBytes"] for r in results)
    avg_pay = statistics.mean(r["payloadBytes"] for r in results)
    avg_frm = statistics.mean(r["frameBytes"] for r in results)
    avg_ms = statistics.mean(r["elapsedMs"] for r in results)
    ratio = (1.0 - (avg_pay / avg_raw)) * 100.0

    print("\n" + "=" * 68)
    print("SIMULATION BENCHMARK SUMMARY")
    print("=" * 68)
    print(f"Agents Simulated     : {count}")
    print(f"Total METRIC Frames  : {len(results)} in {total_sec:.2f}s")
    print(f"Avg Raw JSON Size    : {avg_raw:.1f} B")
    print(f"Avg Zlib Payload     : {avg_pay:.1f} B (compression saved {ratio:.1f}%)")
    print(f"Avg v2 Wire Frame    : {avg_frm:.1f} B")
    print(f"Avg Seal+Send Latency: {avg_ms:.2f} ms")
    print("=" * 68)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate concurrent Nhóm 1 - Đề tài 1 Monitoring Agents")
    parser.add_argument("--agents", type=int, default=15, help="Number of concurrent agents (10-30)")
    parser.add_argument("--rounds", type=int, default=3, help="Metric rounds per agent")
    parser.add_argument("--interval", type=float, default=1.0, help="Seconds between rounds")
    parser.add_argument("--inject-fault", action="store_true", help="Inject CPU/RAM/service/disconnect faults")
    args = parser.parse_args()
    asyncio.run(main_async(args.agents, args.rounds, args.interval, args.inject_fault))
