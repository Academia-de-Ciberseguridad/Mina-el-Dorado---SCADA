# Capturas de tráfico

Este directorio se monta como volumen en el contenedor `kali_attacker`
en `/captures`. Lo que guardes aquí desde el atacante persistirá en el
host después de `docker compose down`.

## Uso desde el Kali

```bash
docker exec -it kali_attacker bash
cd /captures

# Captura completa de la red OT
sudo tcpdump -i eth0 -w sesion_$(date +%Y%m%d_%H%M).pcap

# Solo Modbus
sudo tcpdump -i eth0 'tcp port 502' -w modbus.pcap

# Análisis offline con Suricata
suricata -r sesion_20260510.pcap \
    -S /home/claude/mina-eldorado-scada/ids-rules/mina-eldorado.rules \
    -l /tmp/analysis
cat /tmp/analysis/fast.log
```

## Pcaps de referencia

Si quieres alimentar a los alumnos pcaps prefabricados de tráfico ICS
legítimo + ataques, puedes generarlos en una primera sesión y dejarlos
aquí como material de análisis para sesiones posteriores.
