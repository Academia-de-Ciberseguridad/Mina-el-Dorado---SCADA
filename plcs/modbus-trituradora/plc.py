#!/usr/bin/env python3
"""
PLC-001 Trituradora Primaria
Vendor: Schneider Electric | Modelo: Modicon M340 | Firmware: 2.70 (vulnerable)
Protocolo: Modbus TCP en puerto 502
SIN autenticacion (como en la vida real - slide 219, 226)

MAPA DE REGISTROS:
  Coils (Function Code 1/5/15) - Salidas digitales:
    0  = Trituradora ON/OFF (escribir 0 la apaga -> CRASH produccion)
    1  = Bypass de seguridad
    2  = Modo manual
    3  = Lubricacion forzada

  Discrete Inputs (FC 2) - Entradas digitales (read-only):
    0  = Sensor de proximidad (1=OK)
    1  = Sensor sobrecarga (0=OK, 1=ALARMA)
    2  = Vibracion excesiva
    3  = Temperatura alta

  Holding Registers (FC 3/6/16) - Setpoints y comandos:
    0  = RPM setpoint (rango seguro: 800-900, fuera = STUXNET-LIKE)
    1  = Amperaje maximo permitido
    2  = Temperatura limite (C * 10, ej. 750 = 75.0 C)
    3  = Throughput target (TPH)

  Input Registers (FC 4) - Lecturas en vivo (read-only):
    0  = RPM actual
    1  = Amperaje actual (A)
    2  = Temperatura (C * 10)
    3  = Vibracion (mm/s * 100)
    4  = Throughput (TPH)
    5  = Horas operacion
"""
import asyncio
import json
import os
import time

import redis.asyncio as redis
from pymodbus.datastore import ModbusSlaveContext, ModbusServerContext, ModbusSequentialDataBlock
from pymodbus.device import ModbusDeviceIdentification
from pymodbus.server import StartAsyncTcpServer

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")
PLC_ID = "trituradora"


class PLCTrituradora:
    def __init__(self):
        # Slave context con los 4 datablocks Modbus (300 registros cada uno
        # para soportar magic registers en HR 100 [CVE-2018-7842] y HR 200
        # [CVE-2017-7903])
        self.coils = ModbusSequentialDataBlock(0, [True, False, False, True] + [False] * 296)
        self.discretes = ModbusSequentialDataBlock(0, [True, False, False, False] + [False] * 296)
        self.holding = ModbusSequentialDataBlock(0, [850, 350, 750, 1200] + [0] * 296)
        self.input_regs = ModbusSequentialDataBlock(0, [850, 320, 685, 420, 1200, 4521] + [0] * 294)
        self.slave = ModbusSlaveContext(
            di=self.discretes, co=self.coils, hr=self.holding, ir=self.input_regs,
            zero_mode=True
        )
        self.context = ModbusServerContext(slaves=self.slave, single=True)
        self.r = None
        self.estado_local = "RUNNING"
        # Para detectar cambios escritos por el atacante
        self.coils_anterior = self.coils.getValues(0, 4)
        self.holding_anterior = self.holding.getValues(0, 4)

    async def conectar_redis(self):
        for _ in range(30):
            try:
                self.r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
                await self.r.ping()
                print(f"[PLC-{PLC_ID}] Conectado a Redis")
                return
            except Exception:
                await asyncio.sleep(2)
        raise RuntimeError("Sin Redis")

    async def loop_sincronizacion(self):
        """Lee estado desde Redis y publica registros vivos. Detecta escrituras maliciosas."""
        while True:
            try:
                # Leer estado actual del coordinator
                raw = await self.r.get("mina:estado")
                if raw:
                    estado = json.loads(raw)
                    eq = estado["equipos"][PLC_ID]
                    self.estado_local = eq["estado"]

                    # === Actualizar input registers con valores vivos del proceso ===
                    self.input_regs.setValues(0, [
                        int(eq["rpm"]),
                        int(eq["amperaje"]),
                        int(eq["temperatura"] * 10),
                        int(eq["vibracion"] * 100),
                        int(eq["throughput_tph"]),
                        int(4521 + (time.time() % 10000) / 100),
                    ])

                    # Coil 0 refleja si esta encendido
                    coil_estado = self.estado_local == "RUNNING"
                    self.coils.setValues(0, [coil_estado])

                # === Detectar escrituras del atacante ===
                coils_actual = self.coils.getValues(0, 4)
                holding_actual = self.holding.getValues(0, 4)

                # Si el atacante apago el coil 0 (FC 5 write coil)
                if self.coils_anterior[0] and not coils_actual[0]:
                    print(f"[!!!] {PLC_ID}: Atacante apago coil 0 (PLC OFF). Notificando coordinator.")
                    await self.r.set(f"plc:{PLC_ID}:comando",
                                     json.dumps({"accion": "stop", "coil": 0}))
                elif not self.coils_anterior[0] and coils_actual[0]:
                    await self.r.set(f"plc:{PLC_ID}:comando",
                                     json.dumps({"accion": "start", "coil": 0}))

                # Si modificaron el setpoint de RPM fuera de rango seguro -> STUXNET-LIKE
                if holding_actual[0] != self.holding_anterior[0]:
                    nuevo_rpm = holding_actual[0]
                    if nuevo_rpm < 700 or nuevo_rpm > 1000:
                        print(f"[!!!] {PLC_ID}: STUXNET-LIKE - RPM setpoint = {nuevo_rpm} (fuera de rango)")
                        print(f"[FLAG] FLAG{{stuxn3t_l1k3_RPM_atta3k}}")
                        await self.r.set(f"plc:{PLC_ID}:comando",
                                         json.dumps({"accion": "stuxnet", "valor": nuevo_rpm, "coil": 0}))
                    else:
                        await self.r.set(f"plc:{PLC_ID}:comando",
                                         json.dumps({"accion": "set_register", "valor": nuevo_rpm, "coil": 0}))

                # CVE-2018-7842 / CVE-2020-7475 — UMAS protocol abuse simulado
                # Escribir valor mágico 0xDEAD (57005) en HR 100 = "Stop CPU" (DoS al PLC)
                magic_hr100 = self.holding.getValues(100, 1)[0]
                if magic_hr100 == 0xDEAD:
                    print(f"[!!!] {PLC_ID}: CVE-2018-7842 detected — STOP CPU command via magic register")
                    print(f"[FLAG] FLAG{{0xDEAD_st0p_cpu_schn31d3r}}")
                    self.holding.setValues(100, [0])
                    await self.r.set(f"plc:{PLC_ID}:comando",
                                     json.dumps({"accion": "stop_cpu", "cve": "CVE-2018-7842", "coil": 0}))

                # CVE-2017-7903 — Project file overwrite simulado: HR 200 = 0xCAFE = factory reset
                magic_hr200 = self.holding.getValues(200, 1)[0]
                if magic_hr200 == 0xCAFE:
                    print(f"[!!!] {PLC_ID}: CVE-2017-7903 — factory reset via magic register")
                    self.holding.setValues(200, [0])
                    await self.r.set(f"plc:{PLC_ID}:comando",
                                     json.dumps({"accion": "factory_reset", "cve": "CVE-2017-7903", "coil": 0}))

                self.coils_anterior = coils_actual
                self.holding_anterior = holding_actual

                await asyncio.sleep(0.5)
            except Exception as e:
                print(f"[ERR sync] {e}")
                await asyncio.sleep(1)


async def main():
    plc = PLCTrituradora()
    await plc.conectar_redis()

    # Identidad del dispositivo (esto lo lee nmap --script modbus-discover)
    # FC 0x2B/14 — Read Device Identification (MEI Type 14)
    identity = ModbusDeviceIdentification()
    identity.VendorName = "Schneider Electric"
    identity.ProductCode = "BMX-P34-2020"
    identity.VendorUrl = "http://www.schneider-electric.com"
    identity.ProductName = "Modicon M340 BMXP342020 (vulnerable - CVE-2018-7842, CVE-2020-7475)"
    identity.ModelName = "BMXP342020"
    identity.MajorMinorRevision = "2.70"
    # Objetos MEI extendidos (basic + regular + extended)
    identity[0x80] = "Modicon"
    identity[0x81] = "M340 Series"
    identity[0x82] = "Build 2018-03-14"
    identity[0x83] = "Serial: M340-7842-PROD-2019"
    identity[0x84] = "Project: MinaEldorado_v3.stu"

    print(f"=" * 60)
    print(f" PLC-001 Trituradora - Schneider Modicon M340")
    print(f" Modbus TCP escuchando en 0.0.0.0:502")
    print(f" SIN autenticacion (como en la realidad - slide 226)")
    print(f"=" * 60)

    # Lanzar loop de sincronizacion en background
    asyncio.create_task(plc.loop_sincronizacion())

    # Iniciar servidor Modbus TCP
    await StartAsyncTcpServer(
        context=plc.context,
        identity=identity,
        address=("0.0.0.0", 502),
    )


if __name__ == "__main__":
    asyncio.run(main())
