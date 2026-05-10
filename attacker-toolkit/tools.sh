#!/bin/bash
cat <<'EOF'
======== HERRAMIENTAS PRECARGADAS ========

[Reconocimiento]
  arp-scan, netdiscover, nbtscan, nmap, masscan, hping3

[Enumeración]
  enum4linux, snmpwalk, snmpcheck, onesixtyone
  ldapsearch, smbclient, smbmap

[Protocolos ICS]
  nmap NSE: modbus-discover, s7-info, enip-info, bacnet-info, dnp3-info, iec-identify
  mbtget                  - cliente Modbus CLI
  python: pymodbus, snap7, asyncua, opcua, bacpypes, cpppo
  /opt/plcscan            - scan multi-protocolo PLC
  /opt/smod               - framework Modbus exploit
  /opt/iec104-toolkit     - IEC 60870-5-104

[Web / Engineering WS]
  curl, wget, nikto, sqlmap, hydra, medusa
  metasploit-framework

[Captura]
  tcpdump, tshark
  Volumen montado: /captures (persistente fuera del contenedor)

[Bases de datos]
  mariadb-client (mysql)

[Wordlists]
  /opt/wordlists/communities.txt    - SNMP communities
  /opt/wordlists/ics-default-creds.txt - creds default ICS

[IDS rules de referencia]
  /opt/quickdraw-snort  - reglas Quickdraw para Modbus/DNP3

EOF
