FROM python:3.11-slim
WORKDIR /app

COPY modbus-banda/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY modbus-banda/plc.py .
COPY _shared/scan_sniffer.py /opt/scan_sniffer.py
COPY _shared/start-with-sniffer.sh /usr/local/bin/start-with-sniffer
RUN chmod +x /usr/local/bin/start-with-sniffer

EXPOSE 502

CMD ["start-with-sniffer", "python", "-u", "plc.py"]
