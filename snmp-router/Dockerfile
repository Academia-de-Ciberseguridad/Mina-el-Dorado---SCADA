FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    snmpd \
    snmp \
    snmp-mibs-downloader \
    && rm -rf /var/lib/apt/lists/*

# Copiar nuestro conf en una ruta separada y borrar el default Ubuntu
# para evitar que se cargue (el flag -C en snmpd evita los configs del sistema)
COPY snmpd.conf /etc/snmp/mina.conf
RUN rm -f /etc/snmp/snmpd.conf

EXPOSE 161/udp

# -C = no leer configs del sistema (evita master agentx default que falla en Docker sin IPv6)
# -c = leer SOLO nuestro conf
CMD ["/usr/sbin/snmpd", "-C", "-f", "-Lo", "-c", "/etc/snmp/mina.conf", "udp:0.0.0.0:161"]
