FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    mariadb-server \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# === MariaDB con sa/Pa55w0rd2019! como en muchos historians de produccion ===
COPY init-db.sql /docker-entrypoint-initdb.d/init.sql
COPY start.sh /start.sh
RUN chmod +x /start.sh

EXPOSE 3306 1433

CMD ["/start.sh"]
