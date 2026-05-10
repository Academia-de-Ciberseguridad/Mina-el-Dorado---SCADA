#!/usr/bin/env python3
"""
Sniffer raw-socket que corre dentro de cada contenedor PLC. El bridge Docker
SI entrega cada paquete dirigido al PLC (es la destinacion), asi que aqui
vemos TODO lo que el atacante manda contra este PLC: ping sweeps,
SYN port scans, NULL/FIN/Xmas, paquetes UDP, etc. — incluso los que el
kernel iba a responder con RST.

Cada paquete "interesante" (no proviene de un IP interno conocido) se
reporta al canal Redis `ot:scan_events`, que el coordinator drena para la
mecanica de "rompe la mina".

Necesita CAP_NET_RAW. No depende de scapy: socket(AF_PACKET, SOCK_RAW).
"""
from __future__ import annotations

import json
import os
import socket
import struct
import time

import redis

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")
EVENT_KEY = "ot:scan_events"
MAX_QUEUE = 5000

INTERNAL_OT_IPS = frozenset({
    "172.25.10.5",   # redis
    "172.25.10.6",   # coordinator
    "172.25.10.10",  # hmi (interfaz ot)
    "172.25.10.21", "172.25.10.22", "172.25.10.23", "172.25.10.24",
    "172.25.10.25", "172.25.10.26", "172.25.10.27", "172.25.10.28",
    "172.25.10.30",  # snmp switch
    "172.25.10.40",  # engineering-ws (interfaz ot)
    "172.25.10.50",  # historian (interfaz ot)
})


def parse_ip(pkt: bytes):
    if len(pkt) < 20:
        return None
    vihl = pkt[0]
    if vihl >> 4 != 4:
        return None
    ihl = (vihl & 0x0F) * 4
    proto = pkt[9]
    src = socket.inet_ntoa(pkt[12:16])
    dst = socket.inet_ntoa(pkt[16:20])
    payload = pkt[ihl:]
    return src, dst, proto, payload


def parse_tcp_flags(payload: bytes) -> int:
    if len(payload) < 14:
        return 0
    return payload[13]


def proto_label(dst_port: int, ip_proto: int, flags: int) -> str:
    """Devuelve una etiqueta GENERICA (no incluye puerto) para que el HMI no
    se llene con una entrada por cada puerto escaneado."""
    if ip_proto == 1:
        return "ICMP_ECHO"
    if ip_proto == 17:
        return "UDP_SCAN"
    if ip_proto == 6:
        if flags == 0x00:
            return "NULL_SCAN"
        if flags == 0x01:
            return "FIN_SCAN"
        if flags == 0x29:
            return "XMAS_SCAN"
        if flags == 0x02:
            return "SYN_SCAN"
        if flags & 0x10 and not flags & 0x02:
            return "ACK_SCAN"
        return "TCP_CONNECT"
    return f"IP_PROTO_{ip_proto}"


def main():
    r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True, socket_connect_timeout=2)
    # SOCK_DGRAM (no SOCK_RAW) entrega el paquete YA sin cabecera Ethernet
    # — empieza directamente en la cabecera IP. Vemos todo lo IPv4 que entra
    # al namespace del contenedor.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))

    print(f"[scan-sniffer] activo (uid={os.getuid()}) — reporta a {REDIS_HOST}:6379/{EVENT_KEY}")
    last_flush = time.time()
    pending = []

    while True:
        try:
            data, _ = s.recvfrom(65535)
            parsed = parse_ip(data)
            if parsed is None:
                continue
            src, dst, ip_proto, payload = parsed
            if src in INTERNAL_OT_IPS and dst in INTERNAL_OT_IPS:
                continue
            dst_port = 0
            flags = 0
            if ip_proto in (6, 17) and len(payload) >= 4:
                dst_port = (payload[2] << 8) | payload[3]
            if ip_proto == 6:
                flags = parse_tcp_flags(payload)
            evt = {
                "ts": time.time(),
                "src": src,
                "dst": dst,
                "dst_port": dst_port,
                "proto": proto_label(dst_port, ip_proto, flags),
            }
            pending.append(json.dumps(evt))

            now = time.time()
            if pending and (len(pending) >= 50 or now - last_flush > 0.25):
                try:
                    pipe = r.pipeline()
                    for e in pending:
                        pipe.lpush(EVENT_KEY, e)
                    pipe.ltrim(EVENT_KEY, 0, MAX_QUEUE - 1)
                    pipe.execute()
                except Exception:
                    pass
                pending.clear()
                last_flush = now
        except Exception as e:
            print(f"[scan-sniffer err] {e}")
            time.sleep(0.5)


if __name__ == "__main__":
    main()
