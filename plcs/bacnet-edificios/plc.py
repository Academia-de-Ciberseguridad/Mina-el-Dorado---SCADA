#!/usr/bin/env python3
"""
BMS-006 Edificios Administrativos
Vendor: Honeywell | Modelo: ComfortPoint Open Studio | Firmware: 2.5.1
Protocolo: BACnet/IP en puerto UDP 47808

Responde a:
  * Who-Is broadcast → I-Am
  * ReadProperty (servicio 0x0c) sobre device:1234 para los property-id que
    consulta `nmap --script bacnet-info` (vendor, modelo, firmware, location,
    description, object-name, application-software-version, object-identifier).

Esto permite que nmap, BACnet Discovery Tool y YABE muestren un banner
reconocible.
"""
import asyncio
import os
import struct

DEVICE_INSTANCE = 1234
VENDOR_ID = 17  # Honeywell

# Tag de aplicacion: character string (tag 7) con codificacion UTF-8 (extended-tag = 0x75)
def _char_string(s: str) -> bytes:
    raw = b"\x00" + s.encode("utf-8")  # 0x00 = encoding ANSI X3.4 / UTF-8
    if len(raw) < 5:
        return bytes([0x70 | len(raw)]) + raw       # tag 7, len <= 4
    if len(raw) < 254:
        return bytes([0x75, len(raw)]) + raw         # tag 7, extended length
    return bytes([0x75, 0xFE]) + struct.pack(">H", len(raw)) + raw

def _unsigned(value: int) -> bytes:
    if value < 0x100:
        return bytes([0x21, value])
    if value < 0x10000:
        return bytes([0x22]) + struct.pack(">H", value)
    return bytes([0x24]) + struct.pack(">I", value)

def _object_id(obj_type: int, instance: int) -> bytes:
    # Tag 12 (object id), longitud 4
    raw = struct.pack(">I", ((obj_type & 0x3FF) << 22) | (instance & 0x3FFFFF))
    return b"\xC4" + raw

PROPIEDADES = {
    0x4B: _object_id(8, DEVICE_INSTANCE),                          # object-identifier (device:1234)
    0x4D: _char_string("BMS-BLDG-06"),                             # object-name
    0x46: _char_string("ComfortPoint Open Studio CPO-PC-XPC-3"),   # model-name
    0x2C: _char_string("2.5.1"),                                   # firmware-revision
    0x0C: _char_string("CPO-Studio v3.10.0 build 4521"),           # application-software-version
    0x1C: _char_string("BMS Edificios Administrativos - Mina El Dorado"),
    0x3A: _char_string("Aguascalientes, Mexico - Edificio Admin Sala B"),
    0x79: _char_string("Honeywell Inc."),                          # vendor-name
    0x78: _unsigned(VENDOR_ID),                                    # vendor-identifier
}


def parse_query(data: bytes):
    """Devuelve (invoke_id, property_id) si data es un ReadProperty contra
    device:DEVICE_INSTANCE o device:4194303 (broadcast). En otro caso, None."""
    if len(data) < 17 or data[0] != 0x81:
        return None
    function = data[1]
    if function not in (0x0a, 0x0b):
        return None
    apdu = data[6:]
    # Confirmed-Request (0x00) ... ReadProperty (0x0c)
    if len(apdu) < 11 or apdu[0] != 0x00:
        return None
    invoke_id = apdu[2]
    if apdu[3] != 0x0c:  # Service Choice = readProperty
        return None
    # Context-tag 0: object-identifier (4 bytes packed)
    if apdu[4] != 0x0c:
        return None
    obj_raw = struct.unpack(">I", apdu[5:9])[0]
    obj_type = (obj_raw >> 22) & 0x3FF
    obj_inst = obj_raw & 0x3FFFFF
    if obj_type != 8:  # device
        return None
    if obj_inst != DEVICE_INSTANCE and obj_inst != 0x3FFFFF:
        return None
    # Context-tag 1: property identifier (1 byte)
    if apdu[9] != 0x19:
        return None
    prop_id = apdu[10]
    return invoke_id, prop_id


def build_read_property_ack(invoke_id: int, prop_id: int, value: bytes) -> bytes:
    # APDU: ComplexACK (0x30), invoke_id, ReadProperty (0x0c)
    apdu = bytes([0x30, invoke_id, 0x0c])
    apdu += b"\x0c" + struct.pack(">I", (8 << 22) | DEVICE_INSTANCE)  # object-identifier
    apdu += bytes([0x19, prop_id])                                     # property identifier
    apdu += b"\x3e" + value + b"\x3f"                                  # opening/closing tag 3
    # NPDU: version 1, control 0
    npdu = bytes([0x01, 0x00])
    bvll = bytes([0x81, 0x0a]) + struct.pack(">H", 4 + len(npdu) + len(apdu))
    return bvll + npdu + apdu


def build_i_am() -> bytes:
    apdu = bytes([
        0x10, 0x00,                                # Unconfirmed-Request, I-Am
    ]) + _object_id(8, DEVICE_INSTANCE) + bytes([
        0x22, 0x01, 0xE0,                           # Max APDU = 480
        0x91, 0x03,                                 # Segmentation = no
    ]) + _unsigned(VENDOR_ID)
    npdu = bytes([0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF])
    bvll = bytes([0x81, 0x0b]) + struct.pack(">H", 4 + len(npdu) + len(apdu))
    return bvll + npdu + apdu


class BACnetUDP(asyncio.DatagramProtocol):

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            # ReadProperty primero (protocolo educativo: nmap manda ReadProperty
            # directamente sin Who-Is previo)
            parsed = parse_query(data)
            if parsed is not None:
                invoke_id, prop_id = parsed
                value = PROPIEDADES.get(prop_id)
                if value is not None:
                    response = build_read_property_ack(invoke_id, prop_id, value)
                    self.transport.sendto(response, addr)
                    print(f"[BACNET] ReadProperty {prop_id:#x} de {addr} → respondido")
                else:
                    print(f"[BACNET] ReadProperty {prop_id:#x} desconocido")
                return

            # Who-Is (Unconfirmed-Request 0x10 + service 0x08)
            if len(data) >= 8 and data[0] == 0x81 and data[1] in (0x0a, 0x0b):
                npdu = data[4:]
                if len(npdu) >= 4 and 0x10 in npdu and 0x08 in npdu:
                    self.transport.sendto(build_i_am(), addr)
                    print(f"[BACNET] Who-Is recibido de {addr} → enviado I-Am")
        except Exception as e:
            print(f"[BACNET err] {e}")


async def main():
    print("=" * 60)
    print(" BMS-006 Edificios - Honeywell ComfortPoint Open Studio")
    print(f" BACnet/IP UDP en :47808 (vendor=17, device={DEVICE_INSTANCE})")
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
