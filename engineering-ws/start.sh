#!/bin/bash
# Levanta SSH, FTP, Samba, Apache + DCOM endpoint mapper para OPC Classic surface
service ssh start
service vsftpd start
service apache2 start
service smbd start 2>/dev/null || true

# DCOM/RPC endpoint mapper (puerto 135) - superficie OPC Classic
python3 /opt/dcom_epm.py &

echo "================================================================"
echo "  ENG-WKS-01 - Estacion de Ingenieria SCADA"
echo "  SSH:22 | FTP:21 (anon) | HTTP:80 | SMB:445 | DCOM-RPC:135"
echo "  Usuarios: admin/admin, scada/scada, siemens/siemens"
echo "  Software: TIA Portal V16, RSLogix 5000 V32, Wonderware InTouch"
echo "================================================================"

# Mantener el contenedor vivo
tail -f /var/log/apache2/access.log /var/log/auth.log 2>/dev/null &
sleep infinity
