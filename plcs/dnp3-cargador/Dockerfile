FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY plc.py .
EXPOSE 20000 23
CMD ["python", "-u", "plc.py"]
