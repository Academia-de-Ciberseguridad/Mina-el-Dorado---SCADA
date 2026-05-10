#!/bin/sh
# Lanza el sniffer raw de scan en background y luego el proceso principal del PLC.
set -e
python3 /opt/scan_sniffer.py &
SNIFFER_PID=$!
trap "kill $SNIFFER_PID 2>/dev/null" EXIT
exec "$@"
