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
RUN useradd -m -s /bin/bash scada && echo "scada:scada" | chpasswd \
 && useradd -m -s /bin/bash admin && echo "admin:admin" | chpasswd \
 && useradd -m -s /bin/bash operator && echo "operator:operator123" | chpasswd \
 && useradd -m -s /bin/bash siemens && echo "siemens:siemens" | chpasswd \
 && useradd -m -s /bin/bash backup && echo "backup:Backup2019!" | chpasswd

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
RUN chmod 644 /srv/ftp/*.txt /srv/ftp/*.ini

# === Apache con HMI web vulnerable (XSS, info leak) ===
COPY index.php /var/www/html/index.php
RUN rm -f /var/www/html/index.html

# Banner Apache que revela version (mala practica)
RUN printf "ServerTokens Full\nServerSignature On\n" >> /etc/apache2/conf-enabled/security.conf

EXPOSE 22 21 80 135 445 21100-21110

COPY start.sh /start.sh
RUN chmod +x /start.sh

CMD ["/start.sh"]
