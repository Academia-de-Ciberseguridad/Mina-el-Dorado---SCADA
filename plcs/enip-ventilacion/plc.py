#!/usr/bin/env python3
"""
PLC-004 Ventilacion Subterranea Tunel Norte
Vendor: Rockwell Automation | Modelo: CompactLogix 5380 | Firmware: 32.013
Protocolos:
  - EtherNet/IP (CIP) en puerto 44818 - protocolo Allen-Bradley
  - EtherCAT en puerto 2222

Implementacion minima de EtherNet/IP que responde a List Identity
(comando 0x63) que es lo que nmap --script enip-info envia para
identificar el dispositivo. La respuesta incluye Vendor ID 0x001D
(Rockwell Automation/Allen-Bradley) y product code que identifica
correctamente el modelo CompactLogix.
"""
import asyncio
import json
import os
import struct
import time

import redis.asyncio as redis

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")
PLC_ID = "ventilacion"


class ENIPProtocol(asyncio.Protocol):
    """Maneja comandos EtherNet/IP basicos."""

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data):
        if len(data) < 24:
            return
        # Encapsulation header: command (2), length (2), session (4), status (4), context (8), options (4)
        command = struct.unpack("<H", data[0:2])[0]

        if command == 0x0065:  # Register Session
            session = 0x0000ABCD
            response = struct.pack("<HHIIII",
                                   0x0065, 4, session, 0,
                                   int.from_bytes(data[12:16], "little"),
                                   int.from_bytes(data[16:20], "little"))
            response += data[20:24]
            response += b"\x01\x00\x00\x00"
            self.transport.write(response)
            return

        if command == 0x0063:  # List Identity
            # Construir respuesta List Identity con datos del dispositivo
            product_name = b"1769-L36ERM/A LOGIX5336ERM"
            vendor_id = 0x001D    # Rockwell Automation
            device_type = 0x000C  # Communications Adapter
            product_code = 0x008C # CompactLogix 5380
            major_rev = 32
            minor_rev = 13
            status = 0x0030
            serial = 0x12AB34CD

            cip_data = struct.pack("<H", 1)  # Encapsulation Protocol Version
            cip_data += struct.pack(">HHI8s", 2, 0xAF12, 0xC0A80119, b"\x00" * 8)  # socket addr
            cip_data += struct.pack("<HHHH", vendor_id, device_type, product_code,
                                    (major_rev << 8) | minor_rev)
            cip_data += struct.pack("<HI", status, serial)
            cip_data += struct.pack("<B", len(product_name)) + product_name
            cip_data += b"\xff"  # state

            item = struct.pack("<HH", 0x000C, len(cip_data)) + cip_data
            cpf = struct.pack("<H", 1) + item

            response_header = struct.pack("<HHIIII",
                                          0x0063, len(cpf), 0, 0,
                                          int.from_bytes(data[12:16], "little"),
                                          int.from_bytes(data[16:20], "little"))
            response_header += data[20:24]
            response_header += b"\x01\x00\x00\x00"

            self.transport.write(response_header + cpf)
            return


async def server_enip():
    loop = asyncio.get_event_loop()
    server = await loop.create_server(lambda: ENIPProtocol(), "0.0.0.0", 44818)
    print("[ENIP] Escuchando 0.0.0.0:44818 (Allen-Bradley CompactLogix)")
    async with server:
        await server.serve_forever()


async def server_enip_udp():
    """EtherNet/IP UDP en mismo puerto, responde List Identity."""
    class UDP(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if len(data) >= 24 and struct.unpack("<H", data[0:2])[0] == 0x0063:
                product_name = b"1769-L36ERM/A LOGIX5336ERM"
                cip_data = struct.pack("<H", 1)
                cip_data += struct.pack(">HHI8s", 2, 0xAF12, 0xC0A80119, b"\x00" * 8)
                cip_data += struct.pack("<HHHH", 0x001D, 0x000C, 0x008C, (32 << 8) | 13)
                cip_data += struct.pack("<HI", 0x0030, 0x12AB34CD)
                cip_data += struct.pack("<B", len(product_name)) + product_name
                cip_data += b"\xff"
                item = struct.pack("<HH", 0x000C, len(cip_data)) + cip_data
                cpf = struct.pack("<H", 1) + item
                hdr = struct.pack("<HHIIII", 0x0063, len(cpf), 0, 0,
                                  int.from_bytes(data[12:16], "little"),
                                  int.from_bytes(data[16:20], "little"))
                hdr += data[20:24] + b"\x01\x00\x00\x00"
                self.transport.sendto(hdr + cpf, addr)

        def connection_made(self, transport):
            self.transport = transport

    loop = asyncio.get_event_loop()
    await loop.create_datagram_endpoint(UDP, local_addr=("0.0.0.0", 44818))
    print("[ENIP-UDP] Escuchando 0.0.0.0:44818/udp")


async def server_ecat():
    """Puerto 2222 EtherCAT - solo lo abrimos para que aparezca en nmap."""
    loop = asyncio.get_event_loop()

    class Echo(asyncio.Protocol):
        def connection_made(self, t):
            t.write(b"EtherCAT Master 1.0\r\n")
            t.close()

    server = await loop.create_server(lambda: Echo(), "0.0.0.0", 2222)
    print("[ECAT] Puerto 2222 abierto (EtherCAT)")
    async with server:
        await server.serve_forever()


async def sync_redis():
    for _ in range(30):
        try:
            r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
            await r.ping()
            print(f"[PLC-{PLC_ID}] Redis OK")
            return
        except Exception:
            await asyncio.sleep(2)


async def main():
    print("=" * 60)
    print(" PLC-004 Ventilacion - Allen-Bradley CompactLogix 5380")
    print(" EtherNet/IP TCP+UDP en :44818 | EtherCAT :2222")
    print("=" * 60)
    await asyncio.gather(server_enip(), server_enip_udp(), server_ecat(), sync_redis())


if __name__ == "__main__":
    asyncio.run(main())
