#!/usr/bin/env python3
"""
Cliente didactico IEC 60870-5-104 para la Mina El Dorado.

Uso:
  iec104-client.py <ip> [puerto]              -> STARTDT + interrogation general
  iec104-client.py <ip> [puerto] cmd <ioa> <0|1>
                                              -> envia C_SC_NA_1 (single command)
                                                 al IOA indicado.

Ejemplos:
  iec104-client.py 172.25.10.28
  iec104-client.py 172.25.10.28 2404 cmd 105 0   # abre interruptor general
"""
import socket
import struct
import sys
import time

START_BYTE = 0x68
COMMON_ADDR = 1
ASDU_M_SP_NA_1 = 1
ASDU_M_ME_NC_1 = 13
ASDU_C_SC_NA_1 = 45
ASDU_C_IC_NA_1 = 100


def u_format(function: int) -> bytes:
    body = bytes([0x03 | function, 0, 0, 0])
    return bytes([START_BYTE, 4]) + body


def i_format(asdu: bytes, tx: int, rx: int) -> bytes:
    c1 = (tx << 1) & 0xFF
    c2 = (tx >> 7) & 0xFF
    c3 = (rx << 1) & 0xFF
    c4 = (rx >> 7) & 0xFF
    body = bytes([c1, c2, c3, c4]) + asdu
    return bytes([START_BYTE, len(body)]) + body


def asdu_interrogation() -> bytes:
    return bytes([
        ASDU_C_IC_NA_1, 0x01, 6, 0,
        COMMON_ADDR & 0xFF, (COMMON_ADDR >> 8) & 0xFF,
        0, 0, 0,
        20,
    ])


def asdu_single_command(ioa: int, value: int) -> bytes:
    return bytes([
        ASDU_C_SC_NA_1, 0x01, 6, 0,
        COMMON_ADDR & 0xFF, (COMMON_ADDR >> 8) & 0xFF,
        ioa & 0xFF, (ioa >> 8) & 0xFF, (ioa >> 16) & 0xFF,
        value & 0x01,
    ])


def parse_frame(buf: bytes):
    if len(buf) < 6 or buf[0] != START_BYTE:
        return None
    length = buf[1]
    body = buf[2:2 + length]
    if (body[0] & 0x01) == 0:
        type_id = body[4]
        ca = body[8] | (body[9] << 8)
        if type_id == ASDU_M_SP_NA_1:
            ioa = body[10] | (body[11] << 8) | (body[12] << 16)
            val = body[13] & 0x01
            return f"  IOA {ioa:5d}  single-point = {val}"
        if type_id == ASDU_M_ME_NC_1:
            ioa = body[10] | (body[11] << 8) | (body[12] << 16)
            val = struct.unpack("<f", bytes(body[13:17]))[0]
            return f"  IOA {ioa:5d}  measured     = {val:.3f}"
        return f"  ASDU type {type_id} CA={ca}"
    if (body[0] & 0x03) == 0x03:
        return "  U-format ack"
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    ip = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 2404
    do_cmd = "cmd" in sys.argv
    s = socket.create_connection((ip, port), timeout=5)
    s.sendall(u_format(0x04))  # STARTDT act
    time.sleep(0.2)
    s.recv(4096)

    tx = 0
    rx = 0
    if do_cmd:
        idx = sys.argv.index("cmd")
        ioa = int(sys.argv[idx + 1])
        value = int(sys.argv[idx + 2])
        print(f"[i] Enviando C_SC_NA_1 IOA={ioa} valor={value} (sin auth, IEC-104)")
        s.sendall(i_format(asdu_single_command(ioa, value), tx, rx))
    else:
        print(f"[i] Solicitando Interrogation general a {ip}:{port}")
        s.sendall(i_format(asdu_interrogation(), tx, rx))

    s.settimeout(3.0)
    buf = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 2 and buf[0] == START_BYTE and len(buf) >= buf[1] + 2:
                frame = buf[: buf[1] + 2]
                buf = buf[buf[1] + 2 :]
                msg = parse_frame(frame)
                if msg:
                    print(msg)
    except socket.timeout:
        pass
    finally:
        s.close()


if __name__ == "__main__":
    main()
