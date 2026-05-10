# Mina El Dorado LATAM — Laboratorio SCADA para Pentesting ICS · v2.0

> Entorno docker-compose realista de una mina aurífera mexicana para enseñar
> **escaneo, reconocimiento y explotación de redes ICS/SCADA** (Módulo 3,
> diapositivas 191–238 + extensión profesional v2).
>
> Académia de Ciberseguridad LATAM · Cohorte #22–24

---

## 1. Qué es esto

Una infraestructura industrial **simulada pero técnicamente fiel** que vive
en 15 contenedores. Reproduce **9 protocolos industriales reales**
(Modbus TCP, S7comm, EtherNet/IP, DNP3, BACnet, OPC UA, IEC 60870-5-104,
SNMP, DCOM/RPC) hablando con un proceso de mineral simulado en tiempo real.

El **HMI web visual** muestra la mina operando, y los alumnos atacan desde
el contenedor Kali ya incluido en el lab. Si escanean con criterio (`-T2`,
`-sS` con rate limit, NSE específicos) descubren todo. **Si escanean como
vándalos (`-T5`, `-sN`, masscan a 10000 pps), la producción se cae
visiblemente** y empiezan a perder dólares de mineral por minuto en la
pantalla del HMI.

Ese es el punto pedagógico: en OT no se escanea como en IT.

### Novedades v2.0

- **OPC UA Server** (Kepware KEPServerEX simulado) — anonymous login + creds hardcoded
- **IEC 60870-5-104** (subestación eléctrica ABB RTU560) — sin auth, blackout exploitable
- **DCOM/RPC endpoint mapper** (puerto 135) — superficie OPC Classic
- **Vulnerabilidades web mejoradas** — LFI, command injection, SQLi, Log4Shell-like
- **Catálogo explícito de 35+ CVEs reales** mapeados a cada equipo
- **Stop CPU implementado** en S7 (CVE-2017-12741) y Modbus (CVE-2018-7842)
- **DNP3 fragmentation DoS** (CVE-2013-2787) implementado
- **Contenedor atacante Kali** ya con todas las herramientas ICS preinstaladas
- **Reglas Suricata/Snort** estilo Quickdraw para análisis defensivo
- **Modo CTF** con 15 flags escondidos y sistema de scoring
- **Cheatsheet completo** por protocolo con todas las herramientas

---

## 2. Arquitectura

```
                ┌────────────────────────────────────────────┐
                │  KALI ATACANTE (incluido) 172.25.20.99     │
                │  pre-cargado: nmap, mbtget, snap7,         │
                │  asyncua, plcscan, smod, IEC104-Toolkit,   │
                │  metasploit, hydra, sqlmap, suricata       │
                └─────────────────────┬──────────────────────┘
                                      │
    ┌─────────────────────────────────┴─────────────────────────────────┐
    │                          IT NETWORK                                │
    │                       172.25.20.0/24                               │
    │   ┌──────────────────┐   ┌─────────────────────┐                  │
    │   │  HMI Web :8080   │   │ Engineering WS      │                  │
    │   │  172.25.20.10    │   │ 172.25.20.40        │                  │
    │   │  (visualizador)  │   │ SSH/FTP/SMB/HTTP    │                  │
    │   │                  │   │ + DCOM/RPC :135     │                  │
    │   └────────┬─────────┘   └──────────┬──────────┘                  │
    └────────────┼────────────────────────┼─────────────────────────────┘
                 │                        │
                 │   ┌────────────────────┼─────────────────────────────┐
                 │   │       DMZ NETWORK  │  172.25.30.0/24             │
                 │   │  ┌─────────────────┴───────┐                     │
                 │   │  │ Historian (MariaDB)     │                     │
                 │   │  │ 172.25.30.50            │                     │
                 │   │  │ sa/Pa55w0rd2019!        │                     │
                 │   │  └─────────────────────────┘                     │
                 │   └──────────────────────────────────────────────────┘
                 │
    ┌────────────┴──────────────────────────────────────────────────────┐
    │                          OT NETWORK                                │
    │                       172.25.10.0/24                               │
    │                                                                    │
    │  ┌──────────────┐  ┌────────────────────┐  ┌────────────────────┐ │
    │  │ Redis        │  │ Coordinator        │  │ SNMP Switch        │ │
    │  │ .5 (state)   │  │ .6 proceso+sniffer │  │ .30 public/private │ │
    │  └──────────────┘  └────────────────────┘  └────────────────────┘ │
    │                                                                    │
    │  ┌─────────────────────┐  ┌─────────────────────┐                 │
    │  │ Trituradora .21     │  │ Banda .22           │                 │
    │  │ Schneider M340      │  │ Allen-Bradley L73   │                 │
    │  │ Modbus :502         │  │ Modbus :502         │                 │
    │  │ CVE-2018-7842       │  │ CVE-2017-7898       │                 │
    │  └─────────────────────┘  └─────────────────────┘                 │
    │  ┌─────────────────────┐  ┌─────────────────────┐                 │
    │  │ Bombas .23          │  │ Ventilación .24     │                 │
    │  │ Siemens S7-1214C    │  │ CompactLogix 5380   │                 │
    │  │ S7 :102 + Web :80   │  │ EtherNet/IP :44818  │                 │
    │  │ CVE-2017-12741      │  │ CVE-2021-22681      │                 │
    │  └─────────────────────┘  └─────────────────────┘                 │
    │  ┌─────────────────────┐  ┌─────────────────────┐                 │
    │  │ Cargador RTU .25    │  │ BMS Edificios .26   │                 │
    │  │ SEL-3530 RTAC       │  │ Honeywell           │                 │
    │  │ DNP3 :20000+Telnet  │  │ BACnet :47808/UDP   │                 │
    │  │ CVE-2013-2787       │  │ CVE-2019-13551      │                 │
    │  └─────────────────────┘  └─────────────────────┘                 │
    │  ┌─────────────────────┐  ┌─────────────────────┐                 │
    │  │ OPC UA Server .27   │  │ Subestación .28     │                 │
    │  │ Kepware KEPServerEX │  │ ABB RTU560          │                 │
    │  │ OPC UA :4840        │  │ IEC-104 :2404       │                 │
    │  │ CVE-2018-8865       │  │ CVE-2019-13533      │                 │
    │  └─────────────────────┘  └─────────────────────┘                 │
    └────────────────────────────────────────────────────────────────────┘
```

---

## 3. Equipos simulados (15 contenedores, 9 protocolos ICS)

| Equipo | IP | Puertos | Vendor (banner) | Vulnerabilidad principal |
|---|---|---|---|---|
| Trituradora primaria | 172.25.10.21 | 502 | Schneider Modicon M340 | Coil 0=OFF, magic 0xDEAD=Stop CPU (CVE-2018-7842) |
| Banda transportadora | 172.25.10.22 | 502 | Allen-Bradley 1756-L73 | Modbus sin auth |
| Bombas de achique | 172.25.10.23 | 102, 80 | Siemens S7-1214C-1 | Stop CPU CVE-2017-12741, web admin/admin |
| Ventilación profunda | 172.25.10.24 | 44818 | Rockwell CompactLogix 5380 | List Identity sin auth |
| RTU Cargador frontal | 172.25.10.25 | 20000, 23 | SEL-3530 RTAC | DNP3 fragmentation CVE-2013-2787, telnet sel/TAIL |
| BMS edificios | 172.25.10.26 | 47808 UDP | Honeywell ComfortPoint | BACnet sin auth |
| **OPC UA Server** | **172.25.10.27** | **4840** | **Kepware KEPServerEX 6.11** | **Anonymous + creds hardcoded** |
| **Subestación eléctrica** | **172.25.10.28** | **2404** | **ABB RTU560** | **IEC-104 sin auth, comando blackout** |
| Switch industrial | 172.25.10.30 | 161 UDP | Hirschmann RSP35 | community public/private |
| Engineering WS | 172.25.20.40 | 22, 21, 80, **135**, 445 | Ubuntu + TIA Portal V16 | LFI, SQLi, cmd-inj, **Log4Shell-like**, **DCOM/RPC** |
| Historian | 172.25.30.50 | 3306 | MariaDB simulando MS SQL 2019 | sa/Pa55w0rd2019! + MD5 hashes |
| HMI Web | 172.25.20.10 | 8080 | Visualizador Express+WS | (interfaz pedagógica) |
| **Kali atacante** | **172.25.20.99** | (cliente) | **Kali Rolling** | **toolkit ICS preinstalado** |

Negrita = nuevo en v2.

---

## 4. Cómo levantarlo

### Requisitos

- Docker Engine 24+ y docker compose v2
- 6 GB RAM libres (15 contenedores, +Kali pesa ~2 GB)
- Linux (Ubuntu 22.04 recomendado) — en Mac/Win funciona pero el sniffer del coordinator necesita `--privileged` en lugar de `cap_add`
- Puertos del host libres: **8080** (HMI)

### Arranque

```bash
cd mina-eldorado-scada
docker compose build      # ~10-15 min la primera vez (Kali baja ~2 GB)
docker compose up -d
docker compose ps         # confirma 15 contenedores Up

# Abre el HMI:
xdg-open http://localhost:8080

# Entrar al Kali atacante:
docker exec -it kali_attacker bash
[KALI-ATTACKER] /root$ mina            # cheatsheet
[KALI-ATTACKER] /root$ tools           # lista de herramientas
```

### Verificación rápida

Desde el contenedor Kali ya incluido:

```bash
# Modbus
nmap -p502 -sV --script modbus-discover 172.25.10.21
mbtget -r3 -a 0 -n 10 172.25.10.21

# S7
nmap -p102 --script s7-info 172.25.10.23

# OPC UA (anonymous)
python3 -c "
from asyncua.sync import Client
c = Client('opc.tcp://172.25.10.27:4840/MinaEldorado')
c.connect()
print('Endpoints:', c.get_endpoints()[:1])
c.disconnect()
"

# IEC-104
nmap -p2404 --script iec-identify 172.25.10.28

# SNMP
snmpwalk -v2c -c public 172.25.10.30 1.3.6.1.2.1.1
```

### Apagado

```bash
docker compose down -v    # -v borra volumen de Redis (resetea estado)
```

---

## 5. La mecánica de "rompe la mina"

El contenedor `coordinator` corre tres cosas en paralelo:

1. **Simulador de proceso**: cada segundo recalcula RPM de trituradora, carga
   de banda, nivel del pozo de bombas, CO en galería, temperatura de
   cojinetes, etc. Hay efectos cascada — si las bombas paran, el pozo se
   inunda; si la ventilación para, el CO sube y dispara alerta tóxica.

2. **Sniffer pasivo en la interfaz OT** (scapy): capta ARP/broadcast
   (host‑discovery `nmap -sn`, `arp-scan`) — esto es lo único que el
   bridge Docker reparte a otras interfaces.

3. **Drenaje de eventos de cada PLC**: cada PLC corre un mini‑sniffer
   raw‑socket en su propio namespace y publica a Redis (`ot:scan_events`)
   cada paquete entrante con TS, IP origen, puerto destino y tipo
   (NULL/FIN/Xmas/SYN/UDP/ICMP/TCP_CONNECT). El coordinator consume la
   cola y agrega para calcular pps reales — esto sí ve los SYN escaneo
   contra puertos cerrados, que el kernel responde con RST.

Tres umbrales:

| PPS sostenidos | Qué pasa | Visible en HMI |
|---|---|---|
| > 30 | Alerta amarilla | Badge `AMARILLO` |
| > 80 | **1 PLC random crashea** 15 s | Equipo en gris+rojo, líneas detenidas |
| > 200 | **TODOS los PLCs caen** 30 s | Banner rojo "PRODUCCIÓN DETENIDA" + barber-pole |

Recuperación automática tras 45 s de tráfico bajo (< 15 pps). El contador de
**pérdidas en USD** acumula desde el momento del primer crash:
1200 TPH × $95.50/ton = $114,600/h en mineral no producido.

Las técnicas de escaneo detectadas se muestran en el panel lateral del HMI
con badges. Las "peligrosas" (NULL/FIN/Xmas) salen marcadas en rojo. Esto es
deliberado: **el alumno ve que su escaneo es ruidoso desde la perspectiva
del defensor.**

---

## 6. Estructura del repositorio

```
mina-eldorado-scada/
├── README.md                    ← este archivo (v2)
├── docker-compose.yml           ← 15 servicios
├── coordinator/                 ← cerebro del proceso + sniffer scapy
├── plcs/
│   ├── modbus-trituradora/      ← Schneider M340 + magic 0xDEAD/0xCAFE
│   ├── modbus-banda/            ← Allen-Bradley ControlLogix
│   ├── s7-bombas/               ← Siemens S7 + Stop CPU CVE-2017-12741
│   ├── enip-ventilacion/        ← CompactLogix 5380
│   ├── dnp3-cargador/           ← SEL-3530 + frag DoS CVE-2013-2787
│   ├── bacnet-edificios/        ← Honeywell BMS
│   ├── opcua-scada/             ← v2: Kepware KEPServerEX
│   └── iec104-electrica/        ← v2: ABB RTU560 (IEC 60870-5-104)
├── snmp-router/                 ← switch Hirschmann
├── engineering-ws/              ← Ubuntu + TIA Portal + DCOM/RPC :135
├── historian/                   ← MariaDB simulando MS SQL
├── hmi/                         ← dashboard web
├── attacker-toolkit/            ← v2: contenedor Kali pre-cargado
├── ids-rules/                   ← v2: reglas Suricata/Snort estilo Quickdraw
├── captures/                    ← v2: volumen para pcaps
└── docs/
    ├── INSTRUCTOR.md            ← guía del docente con rúbrica
    ├── ESTUDIANTE.md            ← guía del alumno (5 ejercicios + capstone)
    ├── CVE-CATALOG.md           ← v2: 35+ CVEs por equipo
    ├── CHEATSHEET.md            ← v2: comandos por protocolo
    └── CTF-FLAGS.md             ← v2: 15 flags escondidos (instructor)
```

---

## 7. Mapeo a las diapositivas del Módulo 3

| Diapositiva | Tema | Cómo se trabaja en el lab |
|---|---|---|
| 191–195 | Descubrimiento de hosts | `nmap -sn 172.25.10.0/24` encuentra los 11 dispositivos |
| 197–202 | Tipos de escaneo (SYN/Connect/UDP/NULL/FIN/Xmas) | El HMI los detecta y muestra cuáles disparan alarma |
| 203 | NSE para ICS | `--script modbus-discover/s7-info/enip-info/bacnet-info/dnp3-info/iec-identify` |
| 205 | SNMP enumeración | Switch Hirschmann con community `public` y `private` |
| 207 | OPC Classic / DCOM | Eng-WS expone puerto 135 con ep_lookup respondible |
| 211–213 | Arquitectura dos firewalls + DMZ | Las 3 redes implementan el modelo Purdue resumido |
| 215 | Vectores de acceso | Engineering WS expone SSH/FTP/SMB/DCOM como vector |
| 219 | Default credentials | admin/admin, sel/TAIL, sa/Pa55w0rd2019!, Kepware2019 |
| 222 | Caso Stuxnet | Escribir RPM fuera de 700–1000 dispara alerta + flag CTF |
| 223–227 | 5 ejercicios prácticos | Documentados en `docs/ESTUDIANTE.md` |
| 226 | Modbus sin auth | Coil 0 detiene producción, magic register Stop CPU |
| 230 | DNP3 fragmentation | CVE-2013-2787 implementado y explotable |
| 232 | S7 sin auth | Stop CPU vía función 0x29 (CVE-2017-12741) |
| 234 | OPC UA superficie moderna | Server Kepware con anonymous login |
| 238 | Capstone pen test | Ejercicio final integrador, rúbrica en `docs/INSTRUCTOR.md` |

---

## 8. Documentación complementaria (v2)

- 📋 **[docs/CVE-CATALOG.md](docs/CVE-CATALOG.md)** — 35+ CVEs reales mapeados a cada equipo
- 📖 **[docs/CHEATSHEET.md](docs/CHEATSHEET.md)** — Comandos por protocolo, todas las herramientas
- 🚩 **[docs/CTF-FLAGS.md](docs/CTF-FLAGS.md)** — Modo CTF de 15 flags (uso del instructor)
- 🛡️ **[ids-rules/README.md](ids-rules/README.md)** — Reglas Suricata/Snort
- 🎓 **[docs/ESTUDIANTE.md](docs/ESTUDIANTE.md)** — Guía del alumno
- 👨‍🏫 **[docs/INSTRUCTOR.md](docs/INSTRUCTOR.md)** — Rúbrica del docente

---

## 9. Troubleshooting

| Síntoma | Causa | Solución |
|---|---|---|
| `coordinator` reinicia en loop | scapy no puede sniffear | Verificar `cap_add: NET_ADMIN, NET_RAW` (ya en compose) |
| `coordinator` arranca pero no detecta scans | Bridge Docker no entrega unicast a otras interfaces — la detección real corre en cada PLC y publica a `ot:scan_events` en Redis | `docker exec mina_redis redis-cli LLEN ot:scan_events` debe crecer durante un scan |
| HMI carga pero no se actualiza | WebSocket bloqueado | Revisar que el puerto 8080 no esté detrás de proxy |
| `nmap` no ve los PLCs | Atacas desde el host fuera de las redes Docker | Usa el contenedor `kali_attacker` (multi-homed: `eth2`=OT, `eth1`=IT, `eth0`=DMZ) |
| `kali_attacker` falla en build | red lenta para clonar repos / pip | reintentar `docker compose build attacker` |
| Producción siempre en "DETENIDA" | Los PLCs no arrancaron antes que el coordinator | `docker compose restart coordinator` |
| `mbtget` da timeout | El PLC está crasheado por escaneo previo | Espera 45 s o `docker compose restart plc-trituradora` |
| `mbtget: command not found` en Kali | Build viejo (mbtget no estaba en apt) | `docker compose build attacker && docker compose up -d --force-recreate attacker` |
| `mariadb` da `SSL is required` | Cliente moderno fuerza TLS | usar `mariadb --ssl=0 -h ...` |
| `nmap --script dnp3-info` no existe | Script removido del paquete oficial | usar `dnp3-client 172.25.10.25` (incluido en Kali) |
| OPC UA da `BadSecurityChecksFailed` | versión asyncua incompatible | El lab usa asyncua 1.1.5; rebuild si modificaste |
| Performance lenta en Mac/Win | Docker Desktop usa VM | Subir RAM asignada a 8 GB |

---

## 10. Aviso

Este laboratorio reproduce vulnerabilidades **deliberadamente** para fines
educativos. **Nunca** lo expongas a Internet. Las credenciales débiles, el
SNMP con community `public`, el FTP anónimo, el OPC UA con anonymous y el
HMI con XSS/SQLi son **intencionales**.

Las identidades de vendor (Schneider, Allen-Bradley, Siemens, Rockwell, SEL,
Honeywell, Hirschmann, Kepware, ABB) son simuladas para que las herramientas
de fingerprinting respondan correctamente. Ningún código propietario está
incluido. Los CVEs listados son reales pero las implementaciones son
reproducciones didácticas, no exploits funcionales contra equipos en
producción.

---

**Académia de Ciberseguridad LATAM** · Director: Jose Angel Alamillo Diaz de León
Soluciones en Tecnología y Ciberseguridad S.A. de C.V. · v2.0 (2026)
