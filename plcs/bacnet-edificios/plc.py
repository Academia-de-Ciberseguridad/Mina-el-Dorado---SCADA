#!/usr/bin/env python3
"""
BMS-006 Edificios Administrativos
Vendor: Honeywell | Modelo: ComfortPoint Open Studio | Firmware: 2.5.1
Protocolo: BACnet/IP en puerto UDP 47808

Responde a Who-Is broadcasts con I-Am, lo que permite que
nmap --script bacnet-info y BACnet scanners (BACnet Discovery
Tool, YABE) descubran el dispositivo.
"""
import asyncio
import os
import struct


class BACnetUDP(asyncio.DatagramProtocol):

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        # BVLL header: type (1), function (1), length (2)
        if len(data) < 4:
            return
        if data[0] != 0x81:  # BVLL type for BACnet/IP
            return

        function = data[1]
        # Function 0x0a = Original-Unicast-NPDU
        # Function 0x0b = Original-Broadcast-NPDU (Who-Is suele venir asi)
        if function not in (0x0a, 0x0b):
            return

        # NPDU + APDU follow at offset 4
        npdu = data[4:]
        if len(npdu) < 2:
            return

        # APDU: si es Unconfirmed-Request (0x10) y service Who-Is (0x08), respondemos I-Am
        # Buscamos pattern: 0x10 ... 0x08 (Who-Is)
        if 0x10 in npdu and 0x08 in npdu:
            # Construir I-Am response
            # NPDU: version 0x01, control 0x00 (no response expected)
            npdu_resp = bytes([0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF])  # broadcast NPDU header
            # APDU Unconfirmed-Request I-Am (service 0x00)
            # I-Am params: device id (1234), max APDU (480), segmentation (3=no), vendor (17=Honeywell)
            apdu = bytes([
                0x10, 0x00,                          # Unconfirmed-Request, I-Am
                0xC4, 0x02, 0x00, 0x04, 0xD2,       # Tag: Object ID device:1234
                0x22, 0x01, 0xE0,                   # Tag: Max APDU = 480
                0x91, 0x03,                         # Tag: Segmentation = no
                0x21, 0x11,                         # Tag: Vendor ID = 17 (Honeywell)
            ])
            bvll = bytes([0x81, 0x0b]) + struct.pack(">H", 4 + len(npdu_resp) + len(apdu))
            response = bvll + npdu_resp + apdu
            try:
                self.transport.sendto(response, addr)
                print(f"[BACNET] Who-Is recibido de {addr}, enviado I-Am")
            except Exception as e:
                print(f"[BACNET err] {e}")


async def main():
    print("=" * 60)
    print(" BMS-006 Edificios - Honeywell ComfortPoint Open Studio")
    print(" BACnet/IP UDP en :47808 (vendor=17, device=1234)")
    print("=" * 60)
    loop = asyncio.get_event_loop()
    transport, _ = await loop.create_datagram_endpoint(
        BACnetUDP, local_addr=("0.0.0.0", 47808), allow_broadcast=True
    )
    try:
        await asyncio.Future()  # forever
    finally:
        transport.close()


if __name__ == "__main__":
    asyncio.run(main())
