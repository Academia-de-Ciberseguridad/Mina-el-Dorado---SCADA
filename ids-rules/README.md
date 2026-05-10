# Reglas IDS para el Lab Mina El Dorado

Estas reglas son compatibles con **Snort 2.9+** y **Suricata 6+**. Se inspiran
en el set [Quickdraw de Digital Bond](https://github.com/digitalbond/Quickdraw-Snort)
pero están adaptadas y simplificadas para el laboratorio.

## Uso desde el contenedor atacante (rol defensivo)

```bash
docker exec -it kali_attacker bash
apt install -y suricata
cp /captures/mina-eldorado.rules /etc/suricata/rules/
suricata -i eth0 -S /etc/suricata/rules/mina-eldorado.rules -l /tmp/suricata
tail -f /tmp/suricata/fast.log
```

## Uso para análisis de pcap (post-mortem)

```bash
suricata -r /captures/sesion_20260510_1430.pcap \
         -S /etc/suricata/rules/mina-eldorado.rules \
         -l /tmp/analysis
cat /tmp/analysis/fast.log
```

## Variables Snort/Suricata necesarias

```
ipvar OT_NETWORK 172.25.10.0/24
ipvar IT_NETWORK 172.25.20.0/24
ipvar DMZ_NETWORK 172.25.30.0/24
```

## Reglas incluidas (resumen)

| SID | Categoría | Detección |
|---|---|---|
| 10001-10005 | Scanning | NULL, FIN, Xmas, SYN flood, Scapy fingerprint |
| 11001-11005 | Modbus | Write coil/register, FC 0x2B recon, magic 0xDEAD |
| 12001-12002 | S7comm | Stop CPU (CVE-2017-12741), Setup Communication |
| 13001 | DNP3 | Length anomaly (CVE-2013-2787) |
| 14001 | EtherNet/IP | List Identity recon |
| 15001 | BACnet | Who-Is broadcast |
| 16001-16002 | IEC-104 | STARTDT, C_SC_NA_1 commands |
| 17001-17002 | SNMP | community public/private |
| 18001 | OPC UA | HEL message |
| 19001 | DCOM/RPC | ep_lookup (OPC Classic) |
| 20001-20002 | Generic | Telnet OT, FTP anonymous |

## Para profundizar

- [Quickdraw original](https://github.com/digitalbond/Quickdraw-Snort) — set completo de Digital Bond
- [Emerging Threats SCADA rules](https://rules.emergingthreats.net/) — feed comercial
- [CISA ICS-CERT advisories](https://www.cisa.gov/uscert/ics) — para escribir reglas nuevas
