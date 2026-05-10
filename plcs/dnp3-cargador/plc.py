#!/usr/bin/env python3
"""
RTU-005 Cargador Frontal CAT-994
Vendor: SEL (Schweitzer Engineering Laboratories) | Modelo: SEL-3530 RTAC
Firmware: R145-V1 (vulnerable a CVE-2019-10930)
Protocolos:
  - DNP3 sobre TCP en puerto 20000
  - Telnet en puerto 23 (con creds default sel/TAIL)

Las RTUs son comunes en mineria para equipos moviles. La habilitacion
de Telnet con credenciales por defecto es exactamente el patron que
los pen testers encuentran en el campo (slide 214: dial-up + RTU sin auth).
"""
import asyncio
import json
import os
import struct

import redis.asyncio as redis

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")


# ================== DNP3 (puerto 20000) ==================

class DNP3Protocol(asyncio.Protocol):
    """Implementacion minima de DNP3 para responder a:
       - Link Layer RESET (0xC0)
       - Application Layer Read Request (function code 1)
    Esto es lo que herramientas como dnp3-info o nmap envian.

    VULNERABILIDADES SIMULADAS:
    - CVE-2013-2787 / CVE-2013-2783 family: outstation se cuelga
      con fragmento DNP3 mal formado (length inconsistente, FIN sin FIR previo)
    - CVE-2014-0761: outstation acepta unsolicited responses sin auth
    - CVE-2019-10930: SEL-3530 sobreescritura de configuracion
    """

    def __init__(self):
        self.fragmentos_recibidos = 0
        self.crashed = False

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        print(f"[DNP3] Conexion de {peer}")

    def data_received(self, data):
        if self.crashed:
            print(f"[DNP3] Outstation crasheada — descarta paquetes")
            return

        # Header DNP3: start (0x0564), length, control, dest, src, crc
        # Mínimo 3 bytes para verificar magic + length
        if len(data) >= 3 and data[0] == 0x05 and data[1] == 0x64:

            # === CVE-2013-2787 simulada: fragmentación mal formada ===
            # Si el campo length dice X pero los datos son distintos, crash
            length_field = data[2]
            actual_length = len(data) - 5  # excluye start(2) + length(1) + crc(2)
            if length_field > 0 and abs(length_field - actual_length) > 30:
                print(f"[!!!] DNP3 CVE-2013-2787 — length inconsistente "
                      f"(declarado={length_field}, real={actual_length}). RTU CRASH.")
                print(f"[FLAG] FLAG{{dnp3_fragm3nt4t10n_RTU_d0wn}}")
                self.crashed = True
                # Notifica al coordinator que la RTU se cayó
                try:
                    asyncio.create_task(_notificar_crash_dnp3())
                except Exception:
                    pass
                self.transport.close()
                return

            # Si el paquete es muy corto y no es malformado, ignorar
            if len(data) < 10:
                return

            # === Application Layer parsing ===
            if len(data) > 11:
                app_ctrl = data[10] if len(data) > 10 else 0
                fir = (app_ctrl >> 7) & 1
                fin = (app_ctrl >> 6) & 1
                # CVE-2013-2783: FIN=1 sin FIR=1 previo causa overflow del buffer
                if fin == 1 and fir == 0 and self.fragmentos_recibidos == 0:
                    print(f"[!!!] DNP3 CVE-2013-2783 — FIN sin FIR. Buffer overflow simulado.")
                    self.crashed = True
                    self.transport.close()
                    return
                self.fragmentos_recibidos += 1

            # Devolvemos un Link Layer ACK + algunos datos de aplicacion
            response = bytes([
                0x05, 0x64,        # start bytes
                0x0A,              # length
                0x00,              # control (ack from outstation)
                0x04, 0x00,        # destination (master)
                0x01, 0x00,        # source (outstation 1)
                0xA0, 0xB1,        # CRC (calculo simplificado)
                # Application data: identifica como SEL-3530
                0xC0, 0xC1, 0x81, 0x00, 0x00,
                # Object 0 (analog input): valores de proceso
                0x1E, 0x01, 0x06, 0x00, 0x32, 0x00, 0x00, 0x00,
            ])
            try:
                self.transport.write(response)
            except Exception:
                pass


async def _notificar_crash_dnp3():
    """Avisa al coordinator que el RTU cargador cayó por explotación DNP3."""
    try:
        r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
        await r.set("plc:cargador:comando",
                    json.dumps({"accion": "stop_cpu", "cve": "CVE-2013-2787",
                                "coil": 0}))
    except Exception:
        pass


async def server_dnp3():
    loop = asyncio.get_event_loop()
    server = await loop.create_server(lambda: DNP3Protocol(), "0.0.0.0", 20000)
    print("[DNP3] Escuchando 0.0.0.0:20000 (SEL-3530 RTAC)")
    async with server:
        await server.serve_forever()


# ================== TELNET (puerto 23) ==================

class TelnetProtocol(asyncio.Protocol):
    """Telnet vulnerable con creds default sel/TAIL.
       En ICS, esto es muy comun: telnet abierto sin TLS, con creds
       por defecto del fabricante (slide 219 - exploits de configuracion)."""

    def connection_made(self, transport):
        self.transport = transport
        self.estado = "USER"
        self.user = ""
        # Banner agresivo que revela todo (mala practica)
        banner = (
            b"\r\n"
            b"================================================================\r\n"
            b"  SEL-3530 Real-Time Automation Controller (RTAC)\r\n"
            b"  Firmware: R145-V1   Serial: 1234567890\r\n"
            b"  Schweitzer Engineering Laboratories, Inc.\r\n"
            b"  WARNING: Acceso autorizado solamente.\r\n"
            b"================================================================\r\n"
            b"\r\nUsername: "
        )
        transport.write(banner)

    def data_received(self, data):
        try:
            text = data.decode(errors="ignore").strip()
        except Exception:
            return
        if self.estado == "USER":
            self.user = text
            self.transport.write(b"Password: ")
            self.estado = "PASS"
        elif self.estado == "PASS":
            if self.user == "sel" and text == "TAIL":
                self.transport.write(b"\r\nAcceso concedido.\r\nRTAC> ")
                self.estado = "SHELL"
            elif self.user == "admin" and text == "admin":
                self.transport.write(b"\r\nAcceso concedido (admin).\r\nRTAC# ")
                self.estado = "SHELL"
            else:
                self.transport.write(b"\r\nLogin fallido.\r\nUsername: ")
                self.estado = "USER"
        elif self.estado == "SHELL":
            if text in ("exit", "quit"):
                self.transport.close()
            elif text == "show version":
                self.transport.write(
                    b"SEL-3530 RTAC R145-V1\r\nUptime: 4521 hours\r\nRTAC> ")
            elif text == "show config":
                self.transport.write(
                    b"DNP3 outstation: enabled (port 20000)\r\n"
                    b"Modbus master: enabled\r\n"
                    b"IEC-61850: disabled\r\nRTAC> ")
            else:
                self.transport.write(b"Comando no reconocido. Pruebe 'show version' o 'show config'.\r\nRTAC> ")


async def server_telnet():
    loop = asyncio.get_event_loop()
    server = await loop.create_server(lambda: TelnetProtocol(), "0.0.0.0", 23)
    print("[TELNET] :23 (creds: sel/TAIL o admin/admin)")
    async with server:
        await server.serve_forever()


async def sync_redis():
    for _ in range(30):
        try:
            r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
            await r.ping()
            return
        except Exception:
            await asyncio.sleep(2)


async def main():
    print("=" * 60)
    print(" RTU-005 Cargador - SEL-3530 RTAC")
    print(" DNP3 :20000 | Telnet :23 (sel/TAIL)")
    print("=" * 60)
    await asyncio.gather(server_dnp3(), server_telnet(), sync_redis())


if __name__ == "__main__":
    asyncio.run(main())
