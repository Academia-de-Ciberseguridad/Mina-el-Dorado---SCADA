"""
IEC 60870-5-104 Slave/Outstation - Subestación Eléctrica Mina El Dorado
Simula RTU ABB RTU560 / Siemens SICAM A8000

Vulnerabilidades intencionales:
- Sin autenticación (estándar IEC-104, vulnerabilidad de diseño del protocolo)
- CVE-2019-13533 family: acepta comandos C_SC_NA_1 (single command) sin validación
- CVE-2022-2003: STARTDT/STOPDT sin verificación de origen
- CVE-2017-12088: ASDU types personalizados leakean info
- Common Address (CA): 1 (default, jamás cambiado por el integrador)

Puerto: 2404/TCP
Detectable con:
  - nmap -p2404 --script iec-identify <IP>
  - tools104 / IEC104-Toolkit
"""

import asyncio
import logging
import random
import struct
import time

logging.basicConfig(level=logging.INFO, format='[%(asctime)s] [IEC-104] %(message)s')
log = logging.getLogger(__name__)

START_BYTE = 0x68
COMMON_ADDRESS = 1
ORIGINATOR_ADDRESS = 0

ASDU_M_SP_NA_1 = 1
ASDU_M_ME_NC_1 = 13
ASDU_C_SC_NA_1 = 45
ASDU_C_IC_NA_1 = 100

COT_PERIODIC = 1
COT_SPONTANEOUS = 3
COT_INIT = 4
COT_ACTIVATION = 6
COT_ACTIVATION_CON = 7
COT_INTERROGATED_BY_STATION = 20

PUNTOS = {
    100: {"nombre": "INTERRUPTOR_ALIM_TRITURADORA", "tipo": "single", "valor": True},
    101: {"nombre": "INTERRUPTOR_ALIM_BANDA",       "tipo": "single", "valor": True},
    102: {"nombre": "INTERRUPTOR_ALIM_BOMBAS",      "tipo": "single", "valor": True},
    103: {"nombre": "INTERRUPTOR_ALIM_VENTILACION", "tipo": "single", "valor": True},
    104: {"nombre": "INTERRUPTOR_ALIM_HMI",         "tipo": "single", "valor": True},
    105: {"nombre": "INTERRUPTOR_GENERAL_MINA",     "tipo": "single", "valor": True},
    200: {"nombre": "VOLTAJE_BARRA_A_kV",           "tipo": "float",  "valor": 13.8},
    201: {"nombre": "VOLTAJE_BARRA_B_kV",           "tipo": "float",  "valor": 13.8},
    202: {"nombre": "CORRIENTE_TOTAL_A",            "tipo": "float",  "valor": 1850.0},
    203: {"nombre": "POTENCIA_ACTIVA_MW",           "tipo": "float",  "valor": 22.4},
    204: {"nombre": "FRECUENCIA_HZ",                "tipo": "float",  "valor": 60.01},
    205: {"nombre": "FACTOR_POTENCIA",              "tipo": "float",  "valor": 0.92},
}


class IEC104Session:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.peer = writer.get_extra_info('peername')
        self.tx = 0
        self.rx = 0
        self.connected = False
        self.dt_started = False

    async def handle(self):
        log.info(f"Nueva conexión IEC-104 desde {self.peer}")
        self.connected = True
        try:
            while self.connected:
                hdr = await self.reader.readexactly(2)
                if hdr[0] != START_BYTE:
                    log.warning(f"Frame inválido (no 0x68): {hdr.hex()}")
                    break
                length = hdr[1]
                rest = await self.reader.readexactly(length)
                await self._procesar_apdu(rest)
        except asyncio.IncompleteReadError:
            log.info(f"Conexión cerrada por {self.peer}")
        except Exception as e:
            log.error(f"Error en sesión {self.peer}: {e}")
        finally:
            self.connected = False
            self.writer.close()

    async def _procesar_apdu(self, body: bytes):
        if len(body) < 4:
            return
        c1, c2, c3, c4 = body[0], body[1], body[2], body[3]

        # Format detection (IEC-104 spec):
        #   I-format: bit 0 = 0  (data transfer)
        #   S-format: bit 0 = 1, bit 1 = 0  (supervisory)
        #   U-format: bit 0 = 1, bit 1 = 1  (unnumbered control)

        if (c1 & 0x01) == 0:
            # I-format: bit 0 = 0, resto de c1+c2 es tx, c3+c4 es rx
            tx_recv = (c1 >> 1) | (c2 << 7)
            rx_recv = (c3 >> 1) | (c4 << 7)
            self.rx = tx_recv + 1
            asdu = body[4:]
            await self._procesar_asdu(asdu)

        elif (c1 & 0x03) == 0x01:
            # S-format
            rx_recv = (c3 >> 1) | (c4 << 7)
            log.debug(f"S-format: RX={rx_recv}")

        elif (c1 & 0x03) == 0x03:
            # U-format
            ftype = c1 & 0xFC
            if ftype == 0x04:
                log.info(f"STARTDT act recibido de {self.peer} (sin auth, IEC-104 weakness)")
                await self._enviar_u(0x08)
                self.dt_started = True
            elif ftype == 0x10:
                log.info(f"STOPDT act recibido")
                await self._enviar_u(0x20)
                self.dt_started = False
            elif ftype == 0x40:
                log.debug("TESTFR act")
                await self._enviar_u(0x80)

    async def _procesar_asdu(self, asdu: bytes):
        if len(asdu) < 6:
            return
        type_id = asdu[0]
        vsq = asdu[1]
        cot = asdu[2] | (asdu[3] << 8)
        ca = asdu[4] | (asdu[5] << 8)

        log.info(f"ASDU recibido: type={type_id} cot={cot} CA={ca}")

        if type_id == ASDU_C_IC_NA_1:
            log.warning(f"Interrogation general (C_IC_NA_1) — enviando todos los puntos")
            await self._responder_interrogation()

        elif type_id == ASDU_C_SC_NA_1:
            ioa = asdu[6] | (asdu[7] << 8) | (asdu[8] << 16)
            sco = asdu[9] if len(asdu) > 9 else 0
            cmd_value = sco & 0x01
            log.warning(
                f"COMANDO RECIBIDO sin auth: C_SC_NA_1 IOA={ioa} valor={cmd_value} "
                f"(IEC-104 no tiene autenticación nativa)"
            )
            if ioa in PUNTOS and PUNTOS[ioa]["tipo"] == "single":
                PUNTOS[ioa]["valor"] = bool(cmd_value)
                log.warning(f"  → {PUNTOS[ioa]['nombre']} ahora = {PUNTOS[ioa]['valor']}")
                await self._enviar_confirmacion_comando(ioa, cmd_value)
                if ioa == 105 and cmd_value == 0:
                    log.critical("¡INTERRUPTOR GENERAL ABIERTO! BLACKOUT en mina")
                    log.critical("[FLAG] FLAG{1ec104_blackout_general}")

    async def _responder_interrogation(self):
        for ioa, punto in PUNTOS.items():
            if punto["tipo"] == "single":
                await self._enviar_single_point(ioa, punto["valor"])
            else:
                await self._enviar_measured_value(ioa, punto["valor"])

    async def _enviar_single_point(self, ioa: int, valor: bool):
        asdu = bytearray()
        asdu.append(ASDU_M_SP_NA_1)
        asdu.append(0x01)
        asdu.append(COT_INTERROGATED_BY_STATION)
        asdu.append(0)
        asdu.append(COMMON_ADDRESS & 0xFF)
        asdu.append((COMMON_ADDRESS >> 8) & 0xFF)
        asdu.append(ioa & 0xFF)
        asdu.append((ioa >> 8) & 0xFF)
        asdu.append((ioa >> 16) & 0xFF)
        asdu.append(0x01 if valor else 0x00)
        await self._enviar_i_format(asdu)

    async def _enviar_measured_value(self, ioa: int, valor: float):
        asdu = bytearray()
        asdu.append(ASDU_M_ME_NC_1)
        asdu.append(0x01)
        asdu.append(COT_INTERROGATED_BY_STATION)
        asdu.append(0)
        asdu.append(COMMON_ADDRESS & 0xFF)
        asdu.append((COMMON_ADDRESS >> 8) & 0xFF)
        asdu.append(ioa & 0xFF)
        asdu.append((ioa >> 8) & 0xFF)
        asdu.append((ioa >> 16) & 0xFF)
        asdu.extend(struct.pack('<f', valor))
        asdu.append(0x00)
        await self._enviar_i_format(asdu)

    async def _enviar_confirmacion_comando(self, ioa: int, valor: int):
        asdu = bytearray()
        asdu.append(ASDU_C_SC_NA_1)
        asdu.append(0x01)
        asdu.append(COT_ACTIVATION_CON)
        asdu.append(0)
        asdu.append(COMMON_ADDRESS & 0xFF)
        asdu.append((COMMON_ADDRESS >> 8) & 0xFF)
        asdu.append(ioa & 0xFF)
        asdu.append((ioa >> 8) & 0xFF)
        asdu.append((ioa >> 16) & 0xFF)
        asdu.append(valor & 0x01)
        await self._enviar_i_format(asdu)

    async def _enviar_i_format(self, asdu: bytes):
        c1 = (self.tx << 1) & 0xFF
        c2 = (self.tx >> 7) & 0xFF
        c3 = (self.rx << 1) & 0xFF
        c4 = (self.rx >> 7) & 0xFF
        body = bytes([c1, c2, c3, c4]) + bytes(asdu)
        frame = bytes([START_BYTE, len(body)]) + body
        self.writer.write(frame)
        await self.writer.drain()
        self.tx += 1

    async def _enviar_u(self, function: int):
        body = bytes([0x03 | function, 0, 0, 0])
        frame = bytes([START_BYTE, 4]) + body
        self.writer.write(frame)
        await self.writer.drain()


async def handle_client(reader, writer):
    session = IEC104Session(reader, writer)
    await session.handle()


async def actualizar_mediciones():
    while True:
        await asyncio.sleep(5.0)
        PUNTOS[200]["valor"] = 13.8 + 0.3 * (random.random() - 0.5)
        PUNTOS[201]["valor"] = 13.8 + 0.3 * (random.random() - 0.5)
        PUNTOS[202]["valor"] = 1850.0 + 100 * (random.random() - 0.5)
        PUNTOS[203]["valor"] = 22.4 + 2.0 * (random.random() - 0.5)
        PUNTOS[204]["valor"] = 60.0 + 0.05 * (random.random() - 0.5)
        PUNTOS[205]["valor"] = 0.92 + 0.04 * (random.random() - 0.5)


async def main():
    log.info("=" * 70)
    log.info("IEC 60870-5-104 Subestación Eléctrica Mina El Dorado")
    log.info("Identidad: ABB RTU560 simulado / Common Address: 1")
    log.info("Puerto: 2404/TCP — SIN AUTENTICACIÓN (debilidad de diseño)")
    log.info("=" * 70)

    asyncio.create_task(actualizar_mediciones())
    server = await asyncio.start_server(handle_client, '0.0.0.0', 2404)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
