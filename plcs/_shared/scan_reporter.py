"""
Helper minimo para que cada PLC reporte conexiones entrantes a Redis.
El coordinator drena estos eventos y los cuenta como "paquetes" para la
mecanica de deteccion de scanning agresivo (rompe-mina).

Por que esto: el bridge Docker no entrega trafico unicast inter-contenedor
a un sniffer en otra interfaz, asi que la deteccion pasiva por scapy en
el coordinator solo ve ARP/broadcast. Para captar conexiones de protocolo
(Modbus reads, S7 sessions, IEC-104 STARTDT, etc.) cada PLC reporta el
evento desde su propio handler de accept.
"""
from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Optional

import redis.asyncio as redis_async
import redis as redis_sync

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")
REDIS_PORT = 6379
EVENT_KEY = "ot:scan_events"
MAX_QUEUE = 5000


_async_client: Optional["redis_async.Redis"] = None
_sync_client: Optional["redis_sync.Redis"] = None


def _async_redis():
    global _async_client
    if _async_client is None:
        _async_client = redis_async.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
    return _async_client


def _sync_redis():
    global _sync_client
    if _sync_client is None:
        _sync_client = redis_sync.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                                         socket_connect_timeout=2)
    return _sync_client


def _payload(src_ip: str, dst_port: int, proto: str) -> str:
    return json.dumps({
        "ts": time.time(),
        "src": src_ip,
        "dst_port": dst_port,
        "proto": proto,
    })


async def report_async(src_ip: str, dst_port: int, proto: str) -> None:
    try:
        r = _async_redis()
        await r.lpush(EVENT_KEY, _payload(src_ip, dst_port, proto))
        await r.ltrim(EVENT_KEY, 0, MAX_QUEUE - 1)
    except Exception:
        pass


def report_sync(src_ip: str, dst_port: int, proto: str) -> None:
    try:
        r = _sync_redis()
        r.lpush(EVENT_KEY, _payload(src_ip, dst_port, proto))
        r.ltrim(EVENT_KEY, 0, MAX_QUEUE - 1)
    except Exception:
        pass


def fire_and_forget(src_ip: str, dst_port: int, proto: str) -> None:
    """Para handlers que no son async — encola la tarea en el loop si hay,
    si no usa el cliente sync (bloquea muy poco gracias al timeout)."""
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(report_async(src_ip, dst_port, proto))
    except RuntimeError:
        report_sync(src_ip, dst_port, proto)
