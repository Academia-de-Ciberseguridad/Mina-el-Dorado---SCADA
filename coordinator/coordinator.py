#!/usr/bin/env python3
"""
============================================================
 MINA EL DORADO LATAM - Coordinador del Proceso Minero
============================================================
Este modulo es el "cerebro" de la mina. Hace tres cosas:

  1) SIMULA el proceso minero completo en tiempo real.
     Estado vive en Redis, el HMI lo lee via WebSocket.

  2) SINCRONIZA todos los PLCs (los PLCs leen/escriben Redis).
     Cuando un alumno modifica un registro Modbus en un PLC,
     el efecto se propaga al proceso real.

  3) DETECTA scanning agresivo combinando dos fuentes:
       a) Sniffer scapy en la red OT — capta ARP/broadcast/multicast
          (lo que ve el bridge Docker; el unicast inter-contenedor
          NO se entrega a otras interfaces, asi que esto solo cubre
          la fase de host-discovery).
       b) Eventos de conexion publicados por cada PLC en Redis
          (lista `ot:scan_events`), que registran cada conexion TCP
          /UDP entrante con timestamp + ip origen + protocolo.

     Si los PPS combinados sostenidos pasan de los umbrales, los
     PLCs se "caen" y la PRODUCCION SE DETIENE — exactamente lo que
     ocurre en una OT real bajo escaneo agresivo.

Academia de Ciberseguridad LATAM | Aguascalientes, MX
============================================================
"""

import asyncio
import json
import os
import random
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

import redis.asyncio as redis
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP

REDIS_HOST = os.environ.get("REDIS_HOST", "172.25.10.5")
REDIS_PORT = 6379

# -------------------- CONFIGURACION DE LA MINA --------------------

# Costo de operacion: cada minuto de produccion detenida son USD perdidos
COSTO_TONELADA_USD = 95.50          # Mineral de cobre en USD
PRODUCCION_NOMINAL_TPH = 1200.0      # Toneladas por hora
COSTO_PARO_USD_MIN = (PRODUCCION_NOMINAL_TPH / 60.0) * COSTO_TONELADA_USD

# Estados validos de cada equipo
ESTADOS = ["RUNNING", "WARNING", "STOPPED", "CRASHED", "MAINTENANCE"]

# Mapa fisico de la mina (areas y equipos)
MINA_INICIAL = {
    "info": {
        "nombre": "Mina El Dorado LATAM",
        "ubicacion": "Aguascalientes, Mexico",
        "mineral": "Cobre / Oro",
        "operador": "Soluciones en Tecnologia y Ciberseguridad SA de CV",
        "operario_turno": "Carlos M. Rodriguez",
        "turno": "06:00 - 18:00",
    },
    "produccion": {
        "tph_actual": PRODUCCION_NOMINAL_TPH,
        "tph_nominal": PRODUCCION_NOMINAL_TPH,
        "toneladas_dia": 0.0,
        "toneladas_objetivo": 28800.0,
        "perdidas_usd": 0.0,
        "estado_global": "RUNNING",
    },
    "equipos": {
        "trituradora": {
            "nombre": "Trituradora Primaria #1",
            "ip": "172.25.10.21",
            "vendor": "Schneider Electric",
            "modelo": "Modicon M340",
            "protocolo": "Modbus TCP/502",
            "estado": "RUNNING",
            "rpm": 850,
            "amperaje": 320,
            "temperatura": 68.5,
            "vibracion": 4.2,
            "throughput_tph": 1200.0,
        },
        "banda": {
            "nombre": "Banda Transportadora B-200",
            "ip": "172.25.10.22",
            "vendor": "Allen-Bradley",
            "modelo": "ControlLogix 1756-L73",
            "protocolo": "Modbus TCP/502",
            "estado": "RUNNING",
            "velocidad_mps": 2.5,
            "carga_kg_m": 480,
            "longitud_m": 850,
            "tension_n": 12500,
        },
        "bombas": {
            "nombre": "Bombas de Desague Pozo Sur",
            "ip": "172.25.10.23",
            "vendor": "Siemens",
            "modelo": "S7-1200 CPU 1214C",
            "protocolo": "S7comm/102",
            "estado": "RUNNING",
            "caudal_m3h": 850,
            "presion_bar": 6.8,
            "nivel_pozo_m": 12.4,
            "bombas_activas": 3,
            "bombas_total": 4,
        },
        "ventilacion": {
            "nombre": "Sistema Ventilacion Tunel Norte",
            "ip": "172.25.10.24",
            "vendor": "Rockwell Automation",
            "modelo": "CompactLogix 5380",
            "protocolo": "EtherNet/IP/44818",
            "estado": "RUNNING",
            "flujo_m3s": 145.0,
            "co_ppm": 18,
            "no2_ppm": 1.2,
            "temp_galeria": 28.5,
            "ventiladores_activos": 6,
        },
        "cargador": {
            "nombre": "Pala/Cargador Frontal CAT-994",
            "ip": "172.25.10.25",
            "vendor": "SEL",
            "modelo": "SEL-3530 RTAC",
            "protocolo": "DNP3/20000",
            "estado": "RUNNING",
            "carga_actual_t": 32.5,
            "ciclos_hora": 18,
            "combustible_pct": 78,
            "horas_operacion": 4521,
        },
        "edificios": {
            "nombre": "BMS Edificios Administrativos",
            "ip": "172.25.10.26",
            "vendor": "Honeywell",
            "modelo": "ComfortPoint Open",
            "protocolo": "BACnet/47808",
            "estado": "RUNNING",
            "temperatura_oficinas": 22.5,
            "humedad_pct": 45,
            "ocupacion": 142,
            "consumo_kw": 85,
        },
        "opcua": {
            "nombre": "Servidor OPC UA Kepware (KEPServerEX 6.11)",
            "ip": "172.25.10.27",
            "vendor": "Kepware",
            "modelo": "KEPServerEX 6.11",
            "protocolo": "OPC UA/4840",
            "estado": "RUNNING",
            "tags_publicados": 24,
            "clientes_conectados": 1,
            "uptime_h": 720,
        },
        "subestacion": {
            "nombre": "Subestación Eléctrica RTU560",
            "ip": "172.25.10.28",
            "vendor": "ABB",
            "modelo": "RTU560",
            "protocolo": "IEC 60870-5-104/2404",
            "estado": "RUNNING",
            "tension_kv": 34.5,
            "corriente_a": 420,
            "frecuencia_hz": 60.0,
            "potencia_mw": 8.4,
            "interruptores_cerrados": 4,
        },
    },
    "seguridad": {
        "scanning_detectado": False,
        "nivel_amenaza": "VERDE",
        "alertas": [],
        "score_atacante": 0,           # Lo que el alumno "ha logrado"
        "agresividad_actual": 0,       # paquetes/seg en este momento
        "agresividad_max": 0,
        "tecnicas_detectadas": [],
    },
    "ts": time.time(),
}

# -------------------- REGLAS DE DETECCION DE SCANNING --------------------

# Estos limites determinan cuando el sistema considera el scanning "destructivo"
LIMITE_PPS_WARNING = 30        # > 30 paquetes/seg = WARNING
LIMITE_PPS_DANIO = 80          # > 80 paquetes/seg = se rompe un PLC
LIMITE_PPS_CATASTROFE = 200    # > 200 paquetes/seg = mina entera cae

# Flags TCP "exoticos" que indican NULL/FIN/Xmas scan (slide 200)
TCP_FLAGS_NULL = 0x00
TCP_FLAGS_FIN = 0x01
TCP_FLAGS_XMAS = 0x29  # FIN+PSH+URG

# Clave de la cola de eventos de scan publicada por los PLCs
REDIS_SCAN_EVENTS = "ot:scan_events"

# -------------------- CLASE PRINCIPAL --------------------


class CoordinadorMina:
    # IPs internas que generan trafico legitimo en la red OT (heartbeat con redis,
    # publicacion de estado, lecturas/escrituras del proceso). NO deben contar como
    # paquetes "de scanning" o el sistema dispararia alertas en idle.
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

    def __init__(self):
        self.r = None
        self.estado = json.loads(json.dumps(MINA_INICIAL))
        # Ventana deslizante de paquetes (ultimos 10 segundos)
        self.ventana_paquetes = deque(maxlen=20000)
        self.flags_observados = defaultdict(int)
        self.ips_atacantes = defaultdict(int)
        self.tipos_scan_vistos = set()
        self.t_ultimo_paro = None
        self.equipo_caido_actual = None

    async def conectar(self):
        for intento in range(30):
            try:
                self.r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
                await self.r.ping()
                print(f"[OK] Conectado a Redis en {REDIS_HOST}")
                return
            except Exception as e:
                print(f"[..] Esperando Redis ({intento+1}/30): {e}")
                await asyncio.sleep(2)
        raise RuntimeError("No se pudo conectar a Redis")

    async def publicar_estado(self):
        """Publica el estado completo en Redis para que HMI y PLCs lo lean."""
        self.estado["ts"] = time.time()
        await self.r.set("mina:estado", json.dumps(self.estado))
        # Tambien publica en un canal para que el HMI haga push via WebSocket
        await self.r.publish("mina:cambios", json.dumps(self.estado))

    def agregar_alerta(self, severidad, mensaje, equipo=None):
        alerta = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "severidad": severidad,  # INFO, WARNING, CRITICAL
            "mensaje": mensaje,
            "equipo": equipo,
        }
        self.estado["seguridad"]["alertas"].insert(0, alerta)
        # Mantener solo las ultimas 30
        self.estado["seguridad"]["alertas"] = self.estado["seguridad"]["alertas"][:30]
        print(f"[ALERTA-{severidad}] {mensaje}")

    # ------------------ SIMULACION DEL PROCESO MINERO ------------------

    async def simular_proceso(self):
        """Cada segundo actualiza valores de proceso de manera realista."""
        while True:
            try:
                eq = self.estado["equipos"]
                prod = self.estado["produccion"]

                # === Trituradora ===
                if eq["trituradora"]["estado"] == "RUNNING":
                    eq["trituradora"]["rpm"] = round(850 + random.uniform(-15, 15), 1)
                    eq["trituradora"]["amperaje"] = round(320 + random.uniform(-20, 20), 1)
                    eq["trituradora"]["temperatura"] = round(68.5 + random.uniform(-2, 2), 1)
                    eq["trituradora"]["vibracion"] = round(4.2 + random.uniform(-0.5, 0.5), 2)
                    eq["trituradora"]["throughput_tph"] = round(1200 + random.uniform(-30, 30), 1)
                elif eq["trituradora"]["estado"] in ("STOPPED", "CRASHED"):
                    eq["trituradora"]["rpm"] = 0
                    eq["trituradora"]["amperaje"] = 0
                    eq["trituradora"]["throughput_tph"] = 0

                # === Banda ===
                if eq["banda"]["estado"] == "RUNNING":
                    eq["banda"]["velocidad_mps"] = round(2.5 + random.uniform(-0.1, 0.1), 2)
                    eq["banda"]["carga_kg_m"] = round(480 + random.uniform(-20, 20), 1)
                    eq["banda"]["tension_n"] = round(12500 + random.uniform(-200, 200), 0)
                elif eq["banda"]["estado"] in ("STOPPED", "CRASHED"):
                    eq["banda"]["velocidad_mps"] = 0
                    eq["banda"]["carga_kg_m"] = 0

                # === Bombas ===
                if eq["bombas"]["estado"] == "RUNNING":
                    eq["bombas"]["caudal_m3h"] = round(850 + random.uniform(-30, 30), 1)
                    eq["bombas"]["presion_bar"] = round(6.8 + random.uniform(-0.3, 0.3), 2)
                    eq["bombas"]["nivel_pozo_m"] = round(eq["bombas"]["nivel_pozo_m"] + random.uniform(-0.05, 0.05), 2)
                elif eq["bombas"]["estado"] in ("STOPPED", "CRASHED"):
                    eq["bombas"]["caudal_m3h"] = 0
                    # Si las bombas se caen el nivel del pozo SUBE (peligro inundacion)
                    eq["bombas"]["nivel_pozo_m"] = round(eq["bombas"]["nivel_pozo_m"] + 0.5, 2)
                    if eq["bombas"]["nivel_pozo_m"] > 18:
                        self.agregar_alerta("CRITICAL",
                            "INUNDACION INMINENTE: nivel pozo > 18m, bombas caidas",
                            "bombas")

                # === Ventilacion ===
                if eq["ventilacion"]["estado"] == "RUNNING":
                    eq["ventilacion"]["flujo_m3s"] = round(145 + random.uniform(-5, 5), 1)
                    eq["ventilacion"]["co_ppm"] = round(18 + random.uniform(-3, 3), 1)
                    eq["ventilacion"]["no2_ppm"] = round(1.2 + random.uniform(-0.2, 0.2), 2)
                    eq["ventilacion"]["temp_galeria"] = round(28.5 + random.uniform(-1, 1), 1)
                elif eq["ventilacion"]["estado"] in ("STOPPED", "CRASHED"):
                    eq["ventilacion"]["flujo_m3s"] = 0
                    # Si la ventilacion cae el CO sube (peligro vital)
                    eq["ventilacion"]["co_ppm"] = round(eq["ventilacion"]["co_ppm"] + 5, 1)
                    if eq["ventilacion"]["co_ppm"] > 50:
                        self.agregar_alerta("CRITICAL",
                            f"NIVEL DE CO LETAL: {eq['ventilacion']['co_ppm']} ppm en galeria norte",
                            "ventilacion")

                # === Cargador ===
                if eq["cargador"]["estado"] == "RUNNING":
                    eq["cargador"]["carga_actual_t"] = round(32.5 + random.uniform(-3, 3), 1)
                    eq["cargador"]["ciclos_hora"] = 18
                    eq["cargador"]["combustible_pct"] = max(0, eq["cargador"]["combustible_pct"] - 0.01)
                elif eq["cargador"]["estado"] in ("STOPPED", "CRASHED"):
                    eq["cargador"]["carga_actual_t"] = 0
                    eq["cargador"]["ciclos_hora"] = 0

                # === BMS Edificios (no afecta produccion) ===
                if eq["edificios"]["estado"] == "RUNNING":
                    eq["edificios"]["temperatura_oficinas"] = round(22.5 + random.uniform(-0.5, 0.5), 1)

                # === OPC UA Server (telemetria de gateway, no produccion directa) ===
                if eq["opcua"]["estado"] == "RUNNING":
                    eq["opcua"]["clientes_conectados"] = max(0, eq["opcua"]["clientes_conectados"]
                                                              + random.choice([-1, 0, 0, 0, 1]))
                    eq["opcua"]["clientes_conectados"] = min(8, max(0, eq["opcua"]["clientes_conectados"]))

                # === Subestacion electrica (alimentacion) ===
                if eq["subestacion"]["estado"] == "RUNNING":
                    eq["subestacion"]["tension_kv"] = round(34.5 + random.uniform(-0.3, 0.3), 2)
                    eq["subestacion"]["corriente_a"] = round(420 + random.uniform(-15, 15), 1)
                    eq["subestacion"]["frecuencia_hz"] = round(60.0 + random.uniform(-0.05, 0.05), 2)
                    eq["subestacion"]["potencia_mw"] = round(8.4 + random.uniform(-0.4, 0.4), 2)
                elif eq["subestacion"]["estado"] in ("STOPPED", "CRASHED"):
                    # Blackout: si la subestacion cae todo se queda sin energia
                    eq["subestacion"]["tension_kv"] = 0
                    eq["subestacion"]["corriente_a"] = 0
                    eq["subestacion"]["potencia_mw"] = 0

                # === CALCULO DE PRODUCCION GLOBAL ===
                # Si los equipos criticos estan caidos, no hay produccion
                criticos_caidos = []
                for nombre in ["trituradora", "banda", "bombas", "cargador"]:
                    if eq[nombre]["estado"] in ("STOPPED", "CRASHED"):
                        criticos_caidos.append(nombre)

                if criticos_caidos:
                    prod["tph_actual"] = 0.0
                    prod["estado_global"] = "STOPPED"
                    # Acumular perdidas: USD por minuto, dividido entre 60 (cada segundo)
                    prod["perdidas_usd"] = round(prod["perdidas_usd"] + (COSTO_PARO_USD_MIN / 60.0), 2)
                else:
                    # Velocidad efectiva limitada por el equipo mas lento
                    prod["tph_actual"] = min(
                        eq["trituradora"]["throughput_tph"],
                        eq["banda"]["velocidad_mps"] * eq["banda"]["carga_kg_m"] * 3.6
                    )
                    prod["estado_global"] = "RUNNING"
                    # Acumular toneladas (cada segundo = tph/3600)
                    prod["toneladas_dia"] = round(
                        prod["toneladas_dia"] + (prod["tph_actual"] / 3600.0), 2)

                # Nivel de amenaza global: ROJO si hubo CRITICAL recientemente
                # (60 s) o si actualmente hay PLCs caidos por ataque; AMARILLO
                # cuando el sniffer detecta trafico anomalo; VERDE en idle.
                ahora = time.time()
                hay_critical_reciente = False
                for a in self.estado["seguridad"]["alertas"][:10]:
                    if a["severidad"] != "CRITICAL":
                        continue
                    try:
                        ts_alerta = datetime.fromisoformat(a["ts"]).timestamp()
                    except Exception:
                        continue
                    if ahora - ts_alerta < 60:
                        hay_critical_reciente = True
                        break
                hay_plc_crashed = any(eq["estado"] == "CRASHED"
                                      for eq in self.estado["equipos"].values())
                if hay_critical_reciente or hay_plc_crashed:
                    self.estado["seguridad"]["nivel_amenaza"] = "ROJO"
                elif self.estado["seguridad"]["agresividad_actual"] > LIMITE_PPS_WARNING:
                    self.estado["seguridad"]["nivel_amenaza"] = "AMARILLO"
                else:
                    self.estado["seguridad"]["nivel_amenaza"] = "VERDE"

                await self.publicar_estado()
                await asyncio.sleep(1)

            except Exception as e:
                print(f"[ERROR simulacion] {e}")
                await asyncio.sleep(1)

    # ------------------ SINCRONIZACION CON PLCs ------------------

    async def sincronizar_plcs(self):
        """Lee los registros que los PLCs publicaron en Redis y aplica efectos.

        Cuando un alumno hace 'mbtget -w5 -a 0 0 [PLC]' (apaga un coil),
        el PLC publica el cambio en Redis y aqui lo aplicamos al proceso.
        """
        while True:
            try:
                # Leer comandos de cada PLC (escrituras de los alumnos)
                for plc_id in ["trituradora", "banda", "bombas", "ventilacion", "cargador", "edificios"]:
                    cmd = await self.r.get(f"plc:{plc_id}:comando")
                    if cmd:
                        cmd_data = json.loads(cmd)
                        await self.aplicar_comando_plc(plc_id, cmd_data)
                        await self.r.delete(f"plc:{plc_id}:comando")
                await asyncio.sleep(0.5)
            except Exception as e:
                print(f"[ERROR sync] {e}")
                await asyncio.sleep(1)

    async def aplicar_comando_plc(self, plc_id, cmd):
        """Aplica un comando que vino de un PLC (escrito por el atacante)."""
        accion = cmd.get("accion")
        valor = cmd.get("valor")
        coil = cmd.get("coil")

        eq = self.estado["equipos"][plc_id]

        if accion == "stop":
            eq["estado"] = "STOPPED"
            self.agregar_alerta("CRITICAL",
                f"COMANDO MODBUS NO AUTORIZADO: equipo {eq['nombre']} DETENIDO via escritura de coil",
                plc_id)
            self.estado["seguridad"]["score_atacante"] += 50
        elif accion == "start":
            eq["estado"] = "RUNNING"
            self.agregar_alerta("WARNING",
                f"Comando Modbus: {eq['nombre']} reiniciado via escritura",
                plc_id)
        elif accion == "set_register" and coil is not None:
            self.agregar_alerta("WARNING",
                f"Escritura Modbus en {eq['nombre']}: register {coil} = {valor}",
                plc_id)
            self.estado["seguridad"]["score_atacante"] += 10
        elif accion == "stuxnet":
            # Easter egg: si el alumno escribe un valor "absurdo" en setpoints
            self.agregar_alerta("CRITICAL",
                f"STUXNET-LIKE detectado: setpoint fuera de rango en {eq['nombre']}",
                plc_id)
            self.estado["seguridad"]["score_atacante"] += 100

        elif accion == "stop_cpu":
            # CVE-2017-12741 (S7), CVE-2018-7842 (Schneider), CVE-2013-2787 (DNP3)
            cve = cmd.get("cve", "STOP_CPU")
            eq["estado"] = "CRASHED"
            self.agregar_alerta("CRITICAL",
                f"PLC {eq['nombre']} STOP CPU vía explotación de {cve}. "
                f"CPU detenido remotamente sin autenticación.",
                plc_id)
            self.estado["seguridad"]["score_atacante"] += 75

        elif accion == "factory_reset":
            # CVE-2017-7903 (Schneider) magic register 0xCAFE
            cve = cmd.get("cve", "FACTORY_RESET")
            eq["estado"] = "CRASHED"
            self.agregar_alerta("CRITICAL",
                f"PLC {eq['nombre']} FACTORY RESET vía {cve}. "
                f"Configuración borrada — reflashear desde backup.",
                plc_id)
            self.estado["seguridad"]["score_atacante"] += 100

    # ------------------ DETECCION DE SCANNING AGRESIVO ------------------

    def callback_paquete(self, pkt):
        """Sniffer pasivo. Cuenta ARP/broadcasts (lo unico que el bridge Docker
        entrega a otras interfaces) — el unicast inter-contenedor lo cubre la
        instrumentacion en cada PLC (`drenar_eventos_plcs`)."""
        try:
            ahora = time.time()
            if ARP in pkt:
                # ARP requests son la firma clasica de host-discovery (nmap -sn)
                if pkt[ARP].op == 1:  # who-has
                    self.ventana_paquetes.append(ahora)
                    self.tipos_scan_vistos.add("ARP_SCAN")
                    src = pkt[ARP].psrc
                    if src not in self.INTERNAL_OT_IPS:
                        self.ips_atacantes[src] += 1
                return

            if IP not in pkt:
                return
            ip_src = pkt[IP].src
            ip_dst = pkt[IP].dst
            if ip_src in self.INTERNAL_OT_IPS and ip_dst in self.INTERNAL_OT_IPS:
                return
            self.ventana_paquetes.append(ahora)
            atacante = ip_src if ip_src not in self.INTERNAL_OT_IPS else ip_dst
            self.ips_atacantes[atacante] += 1

            if TCP in pkt:
                flags = int(pkt[TCP].flags)
                if flags == TCP_FLAGS_NULL:
                    self.tipos_scan_vistos.add("NULL_SCAN")
                elif flags == TCP_FLAGS_FIN:
                    self.tipos_scan_vistos.add("FIN_SCAN")
                elif flags == TCP_FLAGS_XMAS:
                    self.tipos_scan_vistos.add("XMAS_SCAN")
                elif flags == 0x02:
                    self.tipos_scan_vistos.add("SYN_SCAN")
                elif flags == 0x10:
                    self.tipos_scan_vistos.add("ACK_SCAN")
            if ICMP in pkt:
                icmp_type = pkt[ICMP].type
                if icmp_type == 8:
                    self.tipos_scan_vistos.add("ICMP_ECHO")
                elif icmp_type == 13:
                    self.tipos_scan_vistos.add("ICMP_TIMESTAMP")
            if UDP in pkt:
                self.tipos_scan_vistos.add("UDP_SCAN")
        except Exception:
            pass

    def _detectar_iface_ot(self):
        """Encuentra la interfaz que está en la red OT (172.25.10.0/24).
        En Docker un contenedor multi-red tiene eth0, eth1, etc. y el orden no está
        garantizado, así que lo detectamos dinámicamente."""
        try:
            import subprocess
            out = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=3)
            ifaces = {}
            current = None
            for line in out.stdout.splitlines():
                line = line.strip()
                if line and line[0].isdigit() and ":" in line:
                    # "2: eth0@if120: ..."  ← el "@ifNN" es el peer del veth en Docker
                    parts = line.split(":")
                    if len(parts) >= 2:
                        current = parts[1].strip().split("@")[0]
                elif "inet " in line and current:
                    ip = line.split()[1].split("/")[0]
                    ifaces[current] = ip
            for name, ip in ifaces.items():
                if ip.startswith("172.25.10."):
                    print(f"[sniffer] Interfaz OT detectada: {name} ({ip})")
                    return name
            for name in ifaces:
                if name != "lo":
                    print(f"[sniffer] Sin red OT, usando {name}")
                    return name
        except Exception as e:
            print(f"[sniffer] Error detectando iface: {e}")
        return "eth0"

    def iniciar_sniffer(self):
        """Inicia el sniffer en hilo separado (scapy es bloqueante)."""
        try:
            iface = self._detectar_iface_ot()
            sniff(iface=iface, prn=self.callback_paquete, store=False)
        except Exception as e:
            print(f"[ERROR sniffer] {e}. Funcion de deteccion no disponible.")

    async def drenar_eventos_plcs(self):
        """Drena agresivamente la cola `ot:scan_events` que los PLCs llenan
        en Redis. Sin esto, scans rapidos (-T5) entregan miles de eventos en
        300ms y la ventana de 1s no los ve. Cada evento entra al deque con
        TS de captura — mantenemos esa fidelidad temporal."""
        while True:
            try:
                # LPOP con cuenta es atomico (Redis 6.2+) y mucho mas rapido
                # que pedir uno por uno.
                lote = await self.r.lpop(REDIS_SCAN_EVENTS, 2000)
                if not lote:
                    await asyncio.sleep(0.1)
                    continue
                if isinstance(lote, str):
                    lote = [lote]
                ahora = time.time()
                for raw in lote:
                    try:
                        ev = json.loads(raw)
                    except Exception:
                        continue
                    self.ventana_paquetes.append(ev.get("ts", ahora))
                    src = ev.get("src", "")
                    if src and src not in self.INTERNAL_OT_IPS:
                        self.ips_atacantes[src] += 1
                    proto = ev.get("proto")
                    if proto:
                        self.tipos_scan_vistos.add(proto)
                # Si queda mas en la cola, no dormimos — drenamos hasta vaciar.
                if len(lote) >= 2000:
                    continue
                await asyncio.sleep(0.1)
            except Exception as e:
                print(f"[ERROR drenaje] {e}")
                await asyncio.sleep(1)

    async def evaluar_amenaza(self):
        """Cada segundo evalua si la red esta siendo escaneada agresivamente.
        Usamos una ventana suavizada de 3 segundos para no perder bursts
        cortos de scans -T5/masscan."""
        while True:
            try:
                ahora = time.time()
                snapshot = list(self.ventana_paquetes)
                ultimos = [t for t in snapshot if ahora - t < 3.0]
                pps = len(ultimos) // 3  # promedio en ventana de 3s
                pps_inst = sum(1 for t in snapshot if ahora - t < 1.0)
                # Mostramos el mayor entre instantaneo y promedio para que
                # bursts no pasen desapercibidos en el HMI.
                pps = max(pps, pps_inst)

                self.estado["seguridad"]["agresividad_actual"] = pps
                if pps > self.estado["seguridad"]["agresividad_max"]:
                    self.estado["seguridad"]["agresividad_max"] = pps

                self.estado["seguridad"]["tecnicas_detectadas"] = sorted(self.tipos_scan_vistos)
                # Top atacantes (IPs externas) por volumen de paquetes
                top = sorted(self.ips_atacantes.items(), key=lambda x: x[1], reverse=True)[:8]
                self.estado["seguridad"]["atacantes_top"] = [
                    {"ip": ip, "paquetes": cnt} for ip, cnt in top
                ]

                # === Reglas de respuesta ===

                if pps > LIMITE_PPS_WARNING and pps <= LIMITE_PPS_DANIO:
                    if not self.estado["seguridad"]["scanning_detectado"]:
                        self.estado["seguridad"]["scanning_detectado"] = True
                        self.agregar_alerta("WARNING",
                            f"Trafico anomalo detectado en red OT: {pps} pps. Posible scanning.",
                            None)
                        self.estado["seguridad"]["score_atacante"] += 5

                elif pps > LIMITE_PPS_DANIO and pps <= LIMITE_PPS_CATASTROFE:
                    if self.t_ultimo_paro is None or (ahora - self.t_ultimo_paro) > 15:
                        plcs_disponibles = [p for p in ["trituradora", "banda", "bombas",
                                                         "ventilacion", "cargador"]
                                            if self.estado["equipos"][p]["estado"] == "RUNNING"]
                        if plcs_disponibles:
                            victima = random.choice(plcs_disponibles)
                            self.estado["equipos"][victima]["estado"] = "CRASHED"
                            self.equipo_caido_actual = victima
                            self.t_ultimo_paro = ahora
                            self.agregar_alerta("CRITICAL",
                                f"PLC {self.estado['equipos'][victima]['nombre']} CAIDO. "
                                f"Scanning agresivo detectado: {pps} pps. "
                                f"Stack TCP/IP saturado. PRODUCCION DETENIDA.",
                                victima)
                            self.estado["seguridad"]["score_atacante"] += 25

                elif pps > LIMITE_PPS_CATASTROFE:
                    if self.t_ultimo_paro is None or (ahora - self.t_ultimo_paro) > 30:
                        for plc_id in ["trituradora", "banda", "bombas", "ventilacion", "cargador"]:
                            self.estado["equipos"][plc_id]["estado"] = "CRASHED"
                        self.t_ultimo_paro = ahora
                        self.agregar_alerta("CRITICAL",
                            f"CATASTROFE INDUSTRIAL: scanning masivo {pps} pps "
                            f"(equivalente a -T5/masscan). TODA LA MINA CAIDA. "
                            f"Esto es exactamente lo que NO debes hacer en produccion real.",
                            None)
                        self.estado["seguridad"]["score_atacante"] += 200

                # Recuperacion automatica si dejan de escanear
                if pps < 5 and self.t_ultimo_paro and (ahora - self.t_ultimo_paro) > 45:
                    for plc_id, eq in self.estado["equipos"].items():
                        if eq["estado"] == "CRASHED":
                            eq["estado"] = "RUNNING"
                            self.agregar_alerta("INFO",
                                f"PLC {eq['nombre']} recuperado automaticamente tras 45s sin actividad anomala.",
                                plc_id)
                    self.t_ultimo_paro = None
                    self.estado["seguridad"]["scanning_detectado"] = False

                while self.ventana_paquetes and (ahora - self.ventana_paquetes[0]) > 10:
                    self.ventana_paquetes.popleft()

                await asyncio.sleep(1)
            except Exception as e:
                print(f"[ERROR amenaza] {e}")
                await asyncio.sleep(1)

    async def main(self):
        await self.conectar()
        # Limpiar cola de eventos previa por si el contenedor reinicio
        await self.r.delete(REDIS_SCAN_EVENTS)
        await self.publicar_estado()

        import threading
        sniffer_thread = threading.Thread(target=self.iniciar_sniffer, daemon=True)
        sniffer_thread.start()

        await asyncio.gather(
            self.simular_proceso(),
            self.sincronizar_plcs(),
            self.drenar_eventos_plcs(),
            self.evaluar_amenaza(),
        )


if __name__ == "__main__":
    print("=" * 60)
    print(" MINA EL DORADO LATAM - Coordinador del Proceso Minero")
    print(" Academia de Ciberseguridad LATAM")
    print("=" * 60)
    coord = CoordinadorMina()
    asyncio.run(coord.main())
