FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

# Herramientas core de pentest
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    hping3 \
    netcat-traditional \
    masscan \
    arp-scan \
    netdiscover \
    bind9-dnsutils \
    iputils-ping \
    iproute2 \
    tcpdump \
    tshark \
    snmp \
    snmpcheck \
    onesixtyone \
    enum4linux \
    smbclient \
    ldap-utils \
    ftp \
    telnet \
    curl \
    wget \
    git \
    nikto \
    sqlmap \
    hydra \
    medusa \
    john \
    metasploit-framework \
    python3 \
    python3-pip \
    python3-scapy \
    mariadb-client \
    nbtscan \
    mbpoll \
    libmodbus-dev \
    perl \
    && rm -rf /var/lib/apt/lists/*

# Herramientas específicas de ICS (pip). NO usamos `|| true` porque enmascara errores
# de build que dejan el contenedor sin librerías clave (snap7, asyncua, etc).
# El paquete real en PyPI es `python-snap7`, NO `snap7`.
# bacpypes (clasico) usa `asyncore`, removido en Python 3.12+. La imagen Kali
# rolling viene con 3.13 y el import revienta — para BACnet usamos NSE
# (bacnet-info), que cubre la didactica del modulo.
RUN pip3 install --break-system-packages \
        pymodbus==3.6.4 \
        opcua \
        asyncua==1.1.5 \
        cpppo \
        python-snap7 \
        easymodbus

# === mbtget: cliente Modbus en Perl (clásico para didáctica ICS) ===
# No está en apt; descargamos la release y copiamos el script. Es Perl puro,
# no necesita compilar.
RUN curl -sSL -o /tmp/mbtget.tar.gz \
        https://github.com/sourceperl/mbtget/archive/refs/heads/master.tar.gz && \
    tar -xzf /tmp/mbtget.tar.gz -C /tmp && \
    cp /tmp/mbtget-master/scripts/mbtget /usr/local/bin/mbtget && \
    chmod +x /usr/local/bin/mbtget && \
    rm -rf /tmp/mbtget.tar.gz /tmp/mbtget-master

# === plcscan: detector de PLCs (clásico) ===
RUN git clone https://github.com/yanlinlin82/plcscan.git /opt/plcscan \
    || mkdir -p /opt/plcscan

# === smod: framework de explotación Modbus ===
RUN git clone https://github.com/Joshua1909/smod.git /opt/smod \
    || mkdir -p /opt/smod

# === IEC-60870-5-104 client tools ===
RUN git clone https://github.com/freyrscada/iec-60870-5-104.git /opt/iec104-toolkit \
    || mkdir -p /opt/iec104-toolkit

# === Quickdraw IDS rules ===
RUN git clone https://github.com/digitalbond/Quickdraw-Snort.git /opt/quickdraw-snort \
    || mkdir -p /opt/quickdraw-snort

# === Scripts NSE adicionales para ICS ===
RUN mkdir -p /usr/share/nmap/scripts/ics-extra && \
    printf "Scripts disponibles: modbus-discover, s7-info, enip-info, bacnet-info, dnp3-info, iec-identify\n" \
        > /usr/share/nmap/scripts/ics-extra/README.txt

# === Wordlists comunes (printf en lugar de echo -e para compatibilidad shell) ===
RUN mkdir -p /opt/wordlists && \
    printf '%s\n' public private admin manager secret scada plc operator backup cisco siemens \
        > /opt/wordlists/communities.txt && \
    printf '%s\n' \
        'admin:admin' \
        'admin:1234' \
        'admin:password' \
        'sel:TAIL' \
        'sa:Pa55w0rd2019!' \
        'scada:scada' \
        'siemens:siemens' \
        'operator:operator123' \
        'backup:Backup2019!' \
        'cisco:cisco123' \
        'admin:Kepware2019' \
        'operator:Op3rator!' \
        'engineer:tia2019' \
        > /opt/wordlists/ics-default-creds.txt

# Cheatsheet rápido + clientes IEC-104 / DNP3 simples (en Perl/Python puro,
# no requieren los SDK pesados de IEC104-Toolkit)
COPY cheatsheet.txt /opt/cheatsheet.txt
COPY tools.sh /opt/tools.sh
COPY iec104-client.py /usr/local/bin/iec104-client
COPY dnp3-client.py /usr/local/bin/dnp3-client
RUN chmod +x /opt/tools.sh /usr/local/bin/iec104-client /usr/local/bin/dnp3-client

# Bashrc con prompt útil + alias
RUN echo 'export PS1="\[\e[31m\][KALI-ATTACKER]\[\e[0m\] \w\$ "' >> /root/.bashrc && \
    echo 'alias ll="ls -lah"' >> /root/.bashrc && \
    echo 'alias mina="cat /opt/cheatsheet.txt"' >> /root/.bashrc && \
    echo 'alias tools="cat /opt/tools.sh"' >> /root/.bashrc && \
    echo 'echo "==== KALI ATACANTE — Mina El Dorado LATAM ===="' >> /root/.bashrc && \
    echo 'echo "Comandos útiles: mina (cheatsheet), tools (lista de herramientas)"' >> /root/.bashrc && \
    echo 'echo "Red OT: 172.25.10.0/24  |  Red IT: 172.25.20.0/24"' >> /root/.bashrc

WORKDIR /root

CMD ["/bin/bash"]
