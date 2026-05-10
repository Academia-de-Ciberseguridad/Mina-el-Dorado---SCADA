FROM python:3.11-slim

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY iec104-electrica/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY iec104-electrica/server.py .
COPY _shared/scan_sniffer.py /opt/scan_sniffer.py
COPY _shared/start-with-sniffer.sh /usr/local/bin/start-with-sniffer
RUN chmod +x /usr/local/bin/start-with-sniffer

EXPOSE 2404/tcp

CMD ["start-with-sniffer", "python", "-u", "server.py"]
