FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    vsftpd \
    samba \
    apache2 \
    php \
    libapache2-mod-php \
    php-mysql \
    netcat-openbsd \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

# Copia el simulador DCOM/RPC endpoint mapper (superficie OPC Classic)
COPY dcom_epm.py /opt/dcom_epm.py
RUN chmod +x /opt/dcom_epm.py

# === Crear usuarios con creds default (clasico de HMI Windows en ICS) ===
# Notas técnicas:
# - 'operator' tiene grupo del mismo nombre pre-existente en Ubuntu (legacy UNIX uid 11)
# - 'backup' es usuario y grupo del sistema (uid/gid 34) en Debian/Ubuntu
# Solución idempotente: id -u → si NO existe, crear; si existe, asegurar shell+pass.
RUN set -e; \
    for u in scada admin siemens; do \
        id -u "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"; \
    done; \
    id -u operator >/dev/null 2>&1 || useradd -m -s /bin/bash -g users -N operator; \
    id -u backup >/dev/null 2>&1 && usermod -s /bin/bash -d /home/backup -m backup 2>/dev/null || \
        useradd -m -s /bin/bash backup; \
    echo "scada:scada"           | chpasswd; \
    echo "admin:admin"           | chpasswd; \
    echo "siemens:siemens"       | chpasswd; \
    echo "operator:operator123"  | chpasswd; \
    echo "backup:Backup2019!"    | chpasswd

# === SSH config: permitir password auth + banner ===
COPY issue.net /etc/issue.net
RUN mkdir -p /var/run/sshd \
 && sed -i 's/#PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
 && sed -i 's|#Banner.*|Banner /etc/issue.net|' /etc/ssh/sshd_config

# === FTP anonymous (vsftpd) ===
COPY vsftpd.conf /etc/vsftpd.conf

# Archivos "olvidados" en FTP (anonymous puede leerlos)
RUN mkdir -p /srv/ftp
COPY ftp_README.txt /srv/ftp/README.txt
COPY historian.ini /srv/ftp/historian.ini
RUN chmod 644 /srv/ftp/README.txt /srv/ftp/historian.ini && \
    chown ftp:ftp /srv/ftp/README.txt /srv/ftp/historian.ini

# === Apache con HMI web vulnerable (XSS, info leak) ===
# COPY hereda los permisos del host (a menudo 0770 sin "other"), por lo que
# www-data devolvía 500. Forzamos lectura para que Apache pueda servir el archivo.
COPY index.php /var/www/html/index.php
RUN rm -f /var/www/html/index.html && \
    chown www-data:www-data /var/www/html/index.php && \
    chmod 644 /var/www/html/index.php

# Banner Apache que revela version (mala practica)
RUN printf "ServerTokens Full\nServerSignature On\n" >> /etc/apache2/conf-enabled/security.conf

EXPOSE 22 21 80 135 445 21100-21110

COPY start.sh /start.sh
RUN chmod +x /start.sh

CMD ["/start.sh"]
