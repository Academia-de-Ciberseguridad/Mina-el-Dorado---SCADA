#!/usr/bin/env python3
"""
PLC-002 Banda Transportadora B-200
Vendor: Allen-Bradley | Modelo: ControlLogix 1756-L73 | Firmware: 32.011
Protocolo: Modbus TCP en puerto 502 (ademas de EtherNet/IP en otros puertos)

MAPA DE REGISTROS:
  Coils:
    0  = Banda ON/OFF (apagar = paro produccion)
    1  = Direccion (0=adelante, 1=reversa)
    2  = Sistema de freno
    3  = Modo emergencia

  Holding Registers:
    0  = Velocidad setpoint (m/s * 100)
    1  = Carga maxima (kg/m)
    2  = Tension nominal (N)

  Input Registers:
    0  = Velocidad actual (m/s * 100)
    1  = Carga actual (kg/m)
    2  = Tension actual (N)
    3  = Longitud (m)
    4  = Toneladas/hora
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
PLC_ID = "banda"


class PLCBanda:
    def __init__(self):
        self.coils = ModbusSequentialDataBlock(0, [True, False, True, False] + [False] * 296)
        self.discretes = ModbusSequentialDataBlock(0, [True, True, True, False] + [False] * 296)
        self.holding = ModbusSequentialDataBlock(0, [250, 500, 13000] + [0] * 297)
        self.input_regs = ModbusSequentialDataBlock(0, [250, 480, 12500, 850, 1200] + [0] * 295)
        self.slave = ModbusSlaveContext(di=self.discretes, co=self.coils, hr=self.holding, ir=self.input_regs, zero_mode=True)
        self.context = ModbusServerContext(slaves=self.slave, single=True)
        self.r = None
        self.coils_anterior = self.coils.getValues(0, 4)

    async def conectar_redis(self):
        for _ in range(30):
            try:
                self.r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
                await self.r.ping()
                print(f"[PLC-{PLC_ID}] Redis OK")
                return
            except Exception:
                await asyncio.sleep(2)

    async def loop_sincronizacion(self):
        while True:
            try:
                raw = await self.r.get("mina:estado")
                if raw:
                    estado = json.loads(raw)
                    eq = estado["equipos"][PLC_ID]

                    self.input_regs.setValues(0, [
                        int(eq["velocidad_mps"] * 100),
                        int(eq["carga_kg_m"]),
                        int(eq["tension_n"]),
                        int(eq["longitud_m"]),
                        int(eq["velocidad_mps"] * eq["carga_kg_m"] * 3.6),
                    ])
                    self.coils.setValues(0, [eq["estado"] == "RUNNING"])

                # Detectar escrituras
                coils_actual = self.coils.getValues(0, 4)
                if self.coils_anterior[0] and not coils_actual[0]:
                    await self.r.set(f"plc:{PLC_ID}:comando",
                                     json.dumps({"accion": "stop", "coil": 0}))
                elif not self.coils_anterior[0] and coils_actual[0]:
                    await self.r.set(f"plc:{PLC_ID}:comando",
                                     json.dumps({"accion": "start", "coil": 0}))
                self.coils_anterior = coils_actual

                await asyncio.sleep(0.5)
            except Exception as e:
                print(f"[ERR] {e}")
                await asyncio.sleep(1)


async def main():
    plc = PLCBanda()
    await plc.conectar_redis()
    identity = ModbusDeviceIdentification()
    identity.VendorName = "Allen-Bradley"
    identity.ProductCode = "1756-L73"
    identity.VendorUrl = "http://www.rockwellautomation.com"
    identity.ProductName = "ControlLogix"
    identity.ModelName = "1756-L73 ControlLogix 5570"
    identity.MajorMinorRevision = "32.011"

    print("=" * 60)
    print(" PLC-002 Banda B-200 - Allen-Bradley ControlLogix 1756-L73")
    print(" Modbus TCP en 0.0.0.0:502")
    print("=" * 60)

    asyncio.create_task(plc.loop_sincronizacion())
    await StartAsyncTcpServer(context=plc.context, identity=identity, address=("0.0.0.0", 502))


if __name__ == "__main__":
    asyncio.run(main())
