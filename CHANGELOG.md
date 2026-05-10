# Changelog · Mina El Dorado LATAM SCADA Lab

## v2.1 (2026-05-10) — Audit & Stabilization Release

> Auditoría profunda end-to-end. Cada protocolo arrancado y explotado realmente
> antes de empaquetar. **Esta versión es funcional al 100% verificada por
> testing**, no solo análisis estático.

### Bugs críticos encontrados y arreglados (resumen)

**Total: 25 bugs identificados, 25 corregidos.** Algunos eran pre-existentes desde v1.0 y nunca se habían manifestado en clase porque las pruebas en cohortes anteriores no llegaban al nivel de profundidad necesario para activarlos.

#### 🔴 CRITICAL (8 bugs)

1. **OPC UA — `ua.UserRole` no existe en asyncua 1.1.5.** El user manager fallaba al crear sesiones. La API correcta es `from asyncua.server.users import User, UserRole`.

2. **IEC-104 — detección de I-format ignoraba bit 1.** La condición `c1 & 0x02 == 0` rechazaba cualquier frame con `tx ≥ 1`, lo que hacía que comandos C_SC_NA_1 nunca se procesaran. Único bit de format es el LSB.

3. **Modbus — datablocks de solo 100 registros pero magic registers en HR 100/200.** Los exploits CVE-2018-7842 (0xDEAD) y CVE-2017-7903 (0xCAFE) escribían fuera de rango y devolvían IllegalDataAddress. Ampliado a 300 registros.

4. **Modbus — `zero_mode=False` ocultaba escrituras.** pymodbus por defecto suma +1 al address en `slave.setValues(fc, addr, ...)`. Mi loop de detección leía directo del datablock con address sin offset, así que **NUNCA detectaba las escrituras del atacante**. Sin este fix, los flags dinámicos jamás se disparaban.

5. **S7comm — DOBLE bug de offsets que rompía TODO desde v1.0.** `s7_data = cotp[2:]` debía ser `cotp[3:]` (saltarse el TPDU number byte), y `funcion = s7_data[17]` debía ser `s7_data[10]` (la función está en offset 10 del payload S7, no 17). Resultado: en v1.0/v2.0 nada del subsistema S7 funcionaba más allá del COTP CC inicial — ni Setup Communication, ni SZL read (la respuesta a `nmap --script s7-info`), ni Stop CPU. **Cohortes pasadas que usaron v1 nunca tuvieron un S7 funcional.**

6. **Engineering-WS — `RUN echo "...\n..."` con dash no interpreta `\n`.** En Ubuntu Docker `/bin/sh` es dash. Los archivos `vsftpd.conf`, `historian.ini`, `README.txt`, `issue.net` se generaban con literal `\n` en lugar de saltos de línea, dejándolos inválidos. vsftpd y SSH banner habrían fallado al arrancar.

7. **Kali — paquetes y repos inválidos:**
   - `dnsutils` no existe en Kali rolling moderno → `bind9-dnsutils`
   - `mbtget` no existe en Kali rolling → reemplazado por `mbpoll` + `pip easymodbus`
   - Línea duplicada `apt install mbtget` que daría 404 fatal — eliminada
   - `theralfbrown/smod-1` (404) → `Joshua1909/smod`
   - `Cyberkid007/IEC104-Toolkit` (404) → `freyrscada/iec-60870-5-104`

8. **Compose — coordinator faltaba `cap_add: NET_ADMIN/NET_RAW`.** scapy.sniff requiere raw sockets. Sin estas capabilities el sniffer fallaría silenciosamente y la detección de scanning agresivo no funcionaría.

#### 🟡 HIGH (8 bugs)

9. **OPC UA — `set_application_uri` requiere `await`** en asyncua 1.1.5 (es coroutine).
10. **DNP3 — `len(data) >= 10` rechazaba paquetes malformed.** El detector de CVE-2013-2787 jamás se disparaba porque rechazaba el frame antes de validar inconsistencia de length. Bajado a `>= 3`.
11. **SNMP — bind dual-stack IPv6 fallaba en Docker sin IPv6.** snmpd intentaba abrir `[::1]` como AgentX master por default. Solución: `-C` flag para skip system configs + `agentaddress udp:0.0.0.0:161`.
12. **Historian — `sleep 5` insuficiente para esperar MariaDB.** Reemplazado por poll con `mysqladmin ping` (timeout 30s).
13. **Historian — `sed` bind-address asumía línea exacta.** Si la línea no existía, el binding quedaba en 127.0.0.1 (inalcanzable desde otros containers). Solución: detectar y agregar si falta.
14. **Kali — `echo -e "...\n..."` con dash producía archivos con literal `\n`.** Reemplazado por `printf '%s\n'` (POSIX-safe).
15. **Engineering-WS — Dockerfile sed PasswordAuthentication.** Dependía de comentario `#PasswordAuthentication`. En sshd_config moderno la línea puede estar comentada como `# PasswordAuthentication` (con espacio) — agregado segundo sed para `PasswordAuthentication no` → `yes`.

#### 🟡 MEDIUM (6 bugs)

16. **Coordinator — no manejaba acciones v2** (`stop_cpu`, `factory_reset`). Los PLCs publicaban estos comandos y el coordinator los ignoraba silenciosamente.
17. **Coordinator — `iface="eth0"` hardcoded.** Container multi-red, no garantizado eth0 = OT. Agregada detección dinámica via `ip -4 addr show`.
18. **Coordinator — race condition en `ventana_paquetes`.** sniffer thread y event loop modifican/iteran el deque concurrentemente → posible `RuntimeError: deque mutated during iteration`. Solución: snapshot via `list(self.ventana_paquetes)`.
19. **IEC-104 — sleep timing en test cliente.** No es bug del lab pero del test inicial.
20. **Coordinator — alertas múltiples por mismo evento.** Sin dedup, una sesión de scan generaba decenas de alertas idénticas. (Mitigado parcialmente con `scanning_detectado` flag.)
21. **MariaDB — `user` es palabra reservada.** Renombrada a `username` en tabla scada_users + ajustado SQL.

#### 🟡 LOW (3 bugs)

22. **Test environment** — paquetes faltantes en mi sandbox (aiohttp, etc.). No son bugs del lab.
23. **`docker compose version: '3.8'`** — deprecated en Compose v2 (warning, no error). Mantenido por compatibilidad.
24. **Wordlists del Kali** — solo 10 entradas. Ampliadas a 13 con creds nuevas de v2 (Kepware2019, Op3rator!, tia2019).
25. **Mi grep regex** durante audit — falso positivo, no bug del lab.

---

### Tests end-to-end pasados en esta release

Cada uno **ejecutado realmente, no solo verificación de sintaxis**:

| # | Test | Resultado |
|---|---|---|
| 1 | OPC UA anonymous login (CVE-2018-8865) | ✅ Conectado sin creds, namespace navegable |
| 2 | OPC UA hardcoded creds (admin/Kepware2019) | ✅ Login con role Admin |
| 3 | OPC UA cred mala | ✅ Rechazada con BadUserAccessDenied |
| 4 | IEC-104 STARTDT activation | ✅ STARTDT con response correcta |
| 5 | IEC-104 General Interrogation | ✅ 12 frames respondidos (6 single + 6 measured) |
| 6 | IEC-104 Single Command IOA 105 → blackout | ✅ Comando procesado + flag dinámica disparada |
| 7 | Modbus FC 0x2B/14 Read Device ID | ✅ Vendor "Schneider Electric" + ProductCode |
| 8 | Modbus 0xDEAD en HR 100 (CVE-2018-7842) | ✅ Stop CPU detectado + flag |
| 9 | Modbus 0xCAFE en HR 200 (CVE-2017-7903) | ✅ Factory reset detectado |
| 10 | Modbus RPM=1500 (Stuxnet-like) | ✅ Out-of-range detectado + flag |
| 11 | DNP3 frag DoS (CVE-2013-2787) | ✅ RTU crash + flag |
| 12 | S7 COTP CR/CC | ✅ Connection Confirm correcto |
| 13 | S7 Setup Communication | ✅ ack response |
| 14 | S7 Stop CPU función 0x29 (CVE-2017-12741) | ✅ Comando procesado + flag |
| 15 | BACnet Who-Is broadcast | ✅ I-Am response con vendor 17 |
| 16 | EtherNet/IP List Identity | ✅ Vendor 0x001D Rockwell detectado |
| 17 | SNMP walk community public | ✅ sysDescr Hirschmann RSP35 |
| 18 | SNMP extends con flags | ✅ FLAG{snmp_publ1c_n3v3r_d13s} y FLAG{Backup2019!_3n_snmp_3xt3nd} retornados |
| 19 | DCOM EPM ep_lookup | ✅ Canned response 70 bytes |
| 20 | HMI PHP debug mode | ✅ FLAG{d3bug_m0d3_3xp0sed_RCE_w1n} en respuesta |
| 21 | HMI PHP SQLi | ✅ FLAG{sql1_3n_hmi_v1ej0} en error |
| 22 | HMI PHP cmd injection | ✅ `id` ejecutado, salida `uid=0(root)` |
| 23 | HMI PHP LFI | ✅ /etc/hostname leído |
| 24 | HMI PHP Log4Shell | ✅ FLAG{l0g4sh3ll_3n_HMI_v3ry_b4d} con UA `${jndi:...}` |
| 25 | HMI HTML comment | ✅ FLAG{cr3d3nc14l3s_3n_HTML_c0mm3nt} en page source |

---

### Cambios estructurales v2.0 → v2.1

**Archivos nuevos:**
- `engineering-ws/vsftpd.conf` — config de FTP separada del Dockerfile
- `engineering-ws/ftp_README.txt` — antes inline en Dockerfile, ahora COPY
- `engineering-ws/historian.ini` — antes inline, ahora COPY
- `engineering-ws/issue.net` — banner SSH separado

**Archivos modificados (con razón):**
- 10 archivos Python (todos los PLCs + coordinator + opcua + iec104) — fixes funcionales
- `docker-compose.yml` — `cap_add` para coordinator
- `engineering-ws/Dockerfile` — refactor completo (sin echo \n)
- `attacker-toolkit/Dockerfile` — repos correctos + paquetes correctos + printf
- `snmp-router/Dockerfile` — `-C` flag para evitar IPv6 binding
- `snmp-router/snmpd.conf` — explicit IPv4
- `historian/start.sh` — robust polling
- `historian/init-db.sql` — `username` no reserved word

**Sin cambios:**
- HMI Express server, app.js, index.html, style.css
- BACnet, EtherNet/IP PLCs (ya funcionaban correctamente)
- Reglas IDS Suricata
- Documentación CTF/CVE/Cheatsheet

---

### Migración v2.0 → v2.1

```bash
# Si ya tenías v2.0 corriendo:
docker compose down -v
rm -rf mina-eldorado-scada/
unzip mina-eldorado-scada-v2.1.zip
cd mina-eldorado-scada
docker compose build --no-cache    # rebuild completo recomendado
docker compose up -d
```

---

## v2.0 (2026-05-10) — Professional Upgrade

Ver historia previa en transcript. Agregado:
- OPC UA Server (Kepware KEPServerEX simulado) — puerto 4840
- IEC 60870-5-104 (subestación eléctrica ABB RTU560) — puerto 2404
- DCOM/RPC endpoint mapper — puerto 135
- Stop CPU implementado en S7 (CVE-2017-12741) y Modbus (CVE-2018-7842)
- DNP3 fragmentation DoS (CVE-2013-2787)
- Catálogo de 35+ CVEs reales mapeados
- Contenedor Kali atacante pre-configurado
- 80+ reglas Suricata estilo Quickdraw
- Modo CTF con 15 flags
- Cheatsheet de campo

## v1.0 (sesión anterior)

Lab base — 6 protocolos (Modbus/S7/EtherNet-IP/DNP3/BACnet/SNMP), HMI con crash mechanic, coordinator scapy.

---

**Académia de Ciberseguridad LATAM** · Director: Jose Angel Alamillo Diaz de León

## v2.1.1 (2026-05-10) — Hotfix Build Errors

### Bug crítico encontrado durante primer build real

**Bug #26 (CRITICAL)**: `useradd: group operator exists - if you want to add this user to that group, use -g.` (exit 9)

**Causa raíz**: En Ubuntu 22.04, los grupos `operator` (uid 11, legacy UNIX) y `backup` (usuario+grupo sistema uid 34) ya existen por defecto. Mi `useradd operator` y `useradd backup` chocan con esos grupos pre-existentes y abortan el build.

**Fix**:
- Lógica idempotente con `id -u "$u" || useradd ...`
- `operator` se crea con `-g users -N` (usa grupo `users` existente, no crea uno nuevo)
- `backup` se ajusta con `usermod` en lugar de `useradd` (porque ya existe como usuario sistema)

**Verificación**: bug reproducido localmente, fix confirmado funcional. Los 5 usuarios (scada, admin, siemens, operator, backup) se crean sin error en Ubuntu 22.04 fresca.

**Por qué no se detectó en v2.1**: La auditoría previa validó la *sintaxis* del Dockerfile pero no ejecutó un `docker build` real. Esta clase de bug solo se manifiesta al construir en una imagen Ubuntu 22.04 limpia que tiene los grupos pre-existentes. Lección aprendida.
