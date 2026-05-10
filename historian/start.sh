#!/bin/bash
set -e

# === Configurar bind-address antes de arrancar ===
# Borrar cualquier bind-address existente y agregar el nuestro
CONFIG=/etc/mysql/mariadb.conf.d/50-server.cnf
if [ -f "$CONFIG" ]; then
    sed -i 's/^bind-address.*$/bind-address = 0.0.0.0/' "$CONFIG"
    if ! grep -q "^bind-address" "$CONFIG"; then
        sed -i '/^\[mysqld\]/a bind-address = 0.0.0.0' "$CONFIG"
    fi
fi

# Arrancar MariaDB
service mariadb start

# Esperar a que MariaDB esté listo (poll con timeout)
echo "[historian] Esperando a que MariaDB esté listo..."
for i in $(seq 1 30); do
    if mysqladmin ping --silent 2>/dev/null; then
        echo "[historian] MariaDB lista (después de ${i}s)"
        break
    fi
    sleep 1
    if [ $i -eq 30 ]; then
        echo "[historian] ERROR: MariaDB no respondió en 30s"
        exit 1
    fi
done

# Permitir conexiones remotas para root (vector adicional para alumnos)
mysql -e "UPDATE mysql.user SET Host='%' WHERE User='root' AND Host='localhost'; FLUSH PRIVILEGES;" 2>/dev/null || true

# Aplicar el script de inicializacion (CREATE USER sa, GRANTS, tablas)
mysql < /docker-entrypoint-initdb.d/init.sql || {
    echo "[historian] Init script falló — datos pueden estar incompletos"
}

# Verificar que sa puede conectar
if mysql -u sa -pPa55w0rd2019! -e "SELECT COUNT(*) FROM scada_historian.scada_users" 2>/dev/null | tail -1; then
    echo "[historian] ✓ Usuario sa funcional ($(mysql -u sa -pPa55w0rd2019! -sN -e 'SELECT COUNT(*) FROM scada_historian.scada_users' 2>/dev/null) usuarios en scada_users)"
else
    echo "[historian] ⚠ Usuario sa NO accesible — revisar init-db.sql"
fi

cat <<'EOF'
================================================================
 HIST-DB-01 - Historian Database Server
 MariaDB :3306 (sa/Pa55w0rd2019! - como SQL Server)
 Database: scada_historian
 Tabla scada_users contiene FLAG{md5_3s_d3b1l_p4ra_2026}
================================================================
EOF

# Mantener vivo y mostrar logs
tail -f /var/log/mysql/error.log 2>/dev/null &
sleep infinity
