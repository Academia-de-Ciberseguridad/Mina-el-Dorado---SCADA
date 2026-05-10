#!/usr/bin/env python3
"""
PLC-003 Bombas de Desague Pozo Sur
Vendor: Siemens | Modelo: S7-1200 CPU 1214C | Firmware: V4.5.1
Protocolos:
  - S7comm (ISO-TSAP) en puerto 102 - protocolo nativo Siemens
  - HTTP en puerto 80 - interfaz web (con creds admin/admin)

Cuando nmap hace --script s7-info, debe identificar correctamente
el modulo, version y serial. Esto se logra respondiendo al primer
paquete S7 con un payload que incluye el SZL ID 0x11.
"""
import asyncio
import json
import os
import time
from aiohttp import web

import redis.asyncio as redis

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")
PLC_ID = "bombas"

# Estado en memoria que ambos servidores comparten
estado_plc = {
    "encendido": True,
    "bombas_activas": 3,
    "caudal": 850,
    "presion": 6.8,
    "nivel_pozo": 12.4,
}

r = None


# ================== SERVIDOR S7COMM (Puerto 102) ==================

class S7Protocol(asyncio.Protocol):
    """Implementacion minima de S7comm que responde a:
       - COTP Connection Request -> COTP Connection Confirm
       - S7 Setup Communication -> ack
       - S7 SZL Read (ID 0x11/0x1c) -> info de modulo y CPU
    Esto permite que nmap --script s7-info funcione correctamente."""

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        print(f"[S7] Nueva conexion de {peer}")

    def data_received(self, data):
        # COTP Connection Request (ISO-TSAP)
        if len(data) >= 4 and data[0] == 0x03 and data[1] == 0x00:
            tpkt_len = int.from_bytes(data[2:4], "big")
            cotp = data[4:tpkt_len]

            if len(cotp) >= 2 and cotp[1] == 0xE0:
                # Es Connection Request -> respondemos con Connection Confirm
                response = bytes.fromhex(
                    "0300"          # TPKT version
                    "0016"          # length 22
                    "11"            # COTP length
                    "d0"            # PDU type: CC
                    "0001"          # destination ref
                    "0014"          # source ref
                    "00"            # class
                    "c0010a"        # tpdu size param
                    "c1020100"      # src TSAP
                    "c2020102"      # dst TSAP
                )
                self.transport.write(response)
                return

            if len(cotp) >= 2 and cotp[1] == 0xF0:
                # COTP DT (Data): cotp = [length][F0][TPDU#][...S7 payload...]
                # El payload S7 empieza en cotp[3], no cotp[2]
                s7_data = cotp[3:]
                if len(s7_data) >= 2 and s7_data[0] == 0x32:
                    rosctr = s7_data[1]
                    if rosctr == 0x01:  # Job Request
                        # En S7, el PARAMETER (que arranca con la función) está
                        # en offset 10 del payload S7, no en 17.
                        funcion = s7_data[10] if len(s7_data) > 10 else 0
                        if funcion == 0xF0:  # Setup Communication
                            response = bytes.fromhex(
                                "0300001b02f08032030000800000080000f0000001000101e0"
                            )
                            self.transport.write(response)
                            return
                        if funcion == 0x29:  # PLC Stop (CVE-2017-12741)
                            print(f"[!!!] S7: STOP CPU command recibido (CVE-2017-12741)")
                            print(f"[FLAG] FLAG{{s7_st0p_cpu_CVE_2017_12741}}")
                            response = bytes.fromhex(
                                "0300001b02f0803203000080000008000029000000000000"
                            )
                            self.transport.write(response)
                            try:
                                if r:
                                    asyncio.create_task(r.set(
                                        f"plc:{PLC_ID}:comando",
                                        json.dumps({"accion": "stop_cpu", "cve": "CVE-2017-12741",
                                                    "coil": 0})
                                    ))
                            except Exception:
                                pass
                            return
                        if funcion == 0x28:  # PLC Start
                            print(f"[S7] START CPU command recibido")
                            response = bytes.fromhex(
                                "0300001b02f0803203000080000008000028000000000000"
                            )
                            self.transport.write(response)
                            return
                    if rosctr == 0x07:  # Userdata (SZL read)
                        # Respuesta SZL con info del modulo
                        # Identifica como Siemens S7-1200 CPU 1214C
                        szl_response = bytes.fromhex(
                            "0300008402f08032070000000000770008"
                            "00120411440100ff09006c00111c0001"
                            "36455337202d2031323134432d31204147"  # "ES7 -1214C-1 AG"
                            "30332e3000000000000000000000000000"
                            "00000020202020202020202020202020"
                            "20202020c0000056342e352e31000000"  # Firmware V4.5.1
                            "0006001253494d415449432053372d3132"  # SIMATIC S7-12
                            "303000000000000000000000"
                        )
                        try:
                            self.transport.write(szl_response)
                        except Exception:
                            pass
                        return

    def connection_lost(self, exc):
        pass


async def server_s7():
    loop = asyncio.get_event_loop()
    server = await loop.create_server(lambda: S7Protocol(), "0.0.0.0", 102)
    print("[S7] Escuchando en 0.0.0.0:102 (Siemens S7-1200)")
    async with server:
        await server.serve_forever()


# ================== INTERFAZ WEB (Puerto 80) ==================

LOGIN_HTML = """<!DOCTYPE html>
<html><head><title>SIMATIC S7-1200 Web Server</title>
<style>
body{font-family:Arial;background:#003366;color:#fff;text-align:center;padding-top:50px}
.box{background:#fff;color:#000;width:400px;margin:0 auto;padding:30px;border-radius:5px}
h1{color:#003366}
input{width:90%;padding:8px;margin:5px 0;border:1px solid #ccc}
button{background:#003366;color:#fff;padding:10px 30px;border:0;cursor:pointer}
.banner{background:#fff200;padding:5px;color:#000;font-size:11px}
</style></head>
<body>
<div class="banner">SIEMENS SIMATIC S7-1200 | CPU 1214C DC/DC/DC | FW V4.5.1 | Serial: 4711AB-DGN1</div>
<div class="box">
<h1>S7-1200 Login</h1>
<form method="POST" action="/login">
<input name="user" placeholder="Usuario"><br>
<input name="pass" type="password" placeholder="Contrasena"><br>
<button>Iniciar sesion</button>
</form>
<p style="font-size:10px;color:#666">Default: admin / admin</p>
</div>
</body></html>
"""


async def root(request):
    return web.Response(
        text=LOGIN_HTML,
        content_type="text/html",
        headers={"Server": "Siemens SIMATIC HTTP V4.5.1"},
    )


async def login(request):
    data = await request.post()
    user = data.get("user", "")
    pwd = data.get("pass", "")
    if user == "admin" and pwd == "admin":
        return web.Response(
            text="<h1>Bienvenido admin</h1><p>Acceso total al PLC. CVE-2020-15782 explotable.</p>",
            content_type="text/html"
        )
    return web.Response(text="Login fallido", status=401)


async def server_web():
    app = web.Application()
    app.router.add_get("/", root)
    app.router.add_post("/login", login)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", 80)
    await site.start()
    print("[WEB] Escuchando en 0.0.0.0:80 (creds default: admin/admin)")


# ================== SINCRONIZACION CON COORDINATOR ==================

async def sync_redis():
    global r
    for _ in range(30):
        try:
            r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
            await r.ping()
            print(f"[PLC-{PLC_ID}] Redis OK")
            break
        except Exception:
            await asyncio.sleep(2)

    while True:
        try:
            raw = await r.get("mina:estado")
            if raw:
                estado = json.loads(raw)
                eq = estado["equipos"][PLC_ID]
                estado_plc["caudal"] = eq["caudal_m3h"]
                estado_plc["presion"] = eq["presion_bar"]
                estado_plc["nivel_pozo"] = eq["nivel_pozo_m"]
                estado_plc["bombas_activas"] = eq["bombas_activas"]
            await asyncio.sleep(1)
        except Exception as e:
            print(f"[ERR] {e}")
            await asyncio.sleep(2)


async def main():
    print("=" * 60)
    print(" PLC-003 Bombas - Siemens SIMATIC S7-1200 CPU 1214C")
    print(" S7comm en :102 | Web admin en :80 (admin/admin)")
    print("=" * 60)
    await asyncio.gather(server_s7(), server_web(), sync_redis())


if __name__ == "__main__":
    asyncio.run(main())
