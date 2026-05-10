#!/usr/bin/env python3
"""
DCOM/RPC Endpoint Mapper simulado en puerto 135 (TCP).
Este es el puerto que tradicionalmente expone OPC Classic (basado en DCOM).

No implementamos DCOM real (requiere stack Windows completo), pero respondemos
al ep_lookup inicial que usa nmap --script msrpc-enum o rpcdump.exe, dejando
huella suficiente para que un fingerprinter identifique:
  - Endpoint mapper RPC activo
  - Posible OPC Classic Server detrás
  - CVEs potenciales: CVE-2017-11774, CVE-2018-8174, CVE-2021-26411

En la realidad, los servidores OPC Classic en plantas viejas exponen 135 + 
un rango dinámico (49152-65535) y son una de las superficies más
explotables que existen.
"""
import socket
import threading
import logging

logging.basicConfig(level=logging.INFO, format='[%(asctime)s] [DCOM-EPM] %(message)s')
log = logging.getLogger(__name__)

# Respuesta canned al primer paquete RPC ep_lookup
# Suficiente para que nmap registre "Microsoft Windows RPC" en puerto 135
RESPUESTA_EPM = bytes.fromhex(
    "05000c03100000004400000001000000b810b8100000000004005c"
    "504950455c61746376633000000000004d534950432e4f50432e44"
    "41534552564552010000000000000000"
)


def handle_client(conn, addr):
    log.info(f"Conexión RPC desde {addr[0]}:{addr[1]}")
    try:
        data = conn.recv(4096)
        if data:
            conn.sendall(RESPUESTA_EPM)
            log.info(f"Sent ep_lookup canned response ({len(RESPUESTA_EPM)} bytes)")
    except Exception as e:
        log.warning(f"Error en cliente {addr}: {e}")
    finally:
        conn.close()


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 135))
    sock.listen(20)
    log.info("DCOM RPC Endpoint Mapper escuchando en 0.0.0.0:135")
    log.info("Banner: 'OPC.DASERVER' — superficie OPC Classic detectable")

    while True:
        try:
            conn, addr = sock.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            log.error(f"Accept error: {e}")


if __name__ == "__main__":
    main()
