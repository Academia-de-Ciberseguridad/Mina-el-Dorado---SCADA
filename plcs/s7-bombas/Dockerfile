FROM python:3.11-slim
WORKDIR /app

COPY s7-bombas/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY s7-bombas/plc.py .
COPY _shared/scan_sniffer.py /opt/scan_sniffer.py
COPY _shared/start-with-sniffer.sh /usr/local/bin/start-with-sniffer
RUN chmod +x /usr/local/bin/start-with-sniffer

EXPOSE 102 80

CMD ["start-with-sniffer", "python", "-u", "plc.py"]
