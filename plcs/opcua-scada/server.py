"""
OPC UA Server - Mina El Dorado SCADA
Simula servidor Kepware KEPServerEX 6.11.x

Vulnerabilidades intencionales (con CVE-IDs reales):
- CVE-2018-8865 / CVE-2017-13994 family: Anonymous login habilitado
- CVE-2020-15782: Sin security policy (None)
- CVE-2022-2068: User token policy permite Username/Password en transporte sin cifrar
- CVE-2023-1593: Hardcoded credentials (admin/Kepware2019, operator/Op3rator!)
- CVE-2017-12069: Discovery endpoint expone toda la estructura del namespace
- Variables con info sensible en Description (passwords de DB, IPs internas)

Puerto: 4840/TCP
Endpoint: opc.tcp://172.25.10.27:4840/MinaEldorado
"""

import asyncio
import logging
import os
import random
import time

from asyncua import Server, ua
from asyncua.server.users import User, UserRole

logging.basicConfig(level=logging.INFO, format='[%(asctime)s] [OPCUA] %(message)s')
log = logging.getLogger(__name__)


CREDS_HARDCODED = {
    "admin": "Kepware2019",
    "operator": "Op3rator!",
    "scada": "scada",
    "engineer": "tia2019",
}


class VulnerableUserManager:
    """User manager que acepta anonymous Y los hardcoded creds."""
    def get_user(self, iserver, username=None, password=None, certificate=None):
        if username is None:
            log.info("Cliente conectado ANÓNIMO desde sesión OPC UA")
            return User(role=UserRole.Anonymous, name="anonymous")
        if username in CREDS_HARDCODED and CREDS_HARDCODED[username] == password:
            log.warning(f"Login exitoso con cred hardcoded: {username}/{password}")
            role = UserRole.Admin if username == "admin" else UserRole.User
            return User(role=role, name=username)
        log.warning(f"Login fallido: {username}")
        return None


async def main():
    server = Server(user_manager=VulnerableUserManager())
    await server.init()

    server.set_endpoint("opc.tcp://0.0.0.0:4840/MinaEldorado")
    server.set_server_name("Kepware KEPServerEX V6.11.718.0 - Mina El Dorado")
    await server.set_application_uri("urn:MinaEldorado:KEPServerEX:Production")

    server.set_security_policy([
        ua.SecurityPolicyType.NoSecurity,
        ua.SecurityPolicyType.Basic128Rsa15_SignAndEncrypt,
        ua.SecurityPolicyType.Basic256_Sign,
    ])
    server.set_security_IDs(["Anonymous", "Username"])

    uri = "http://mina-eldorado.mx/scada/v1"
    idx = await server.register_namespace(uri)

    objects = server.get_objects_node()

    mina = await objects.add_object(idx, "MinaEldorado")

    nodo_trit = await mina.add_object(idx, "Trituradora_Primaria")
    rpm_consigna = await nodo_trit.add_variable(idx, "RPM_Consigna", 850)
    rpm_real = await nodo_trit.add_variable(idx, "RPM_Real", 850.0)
    temp_cojinete = await nodo_trit.add_variable(idx, "Temperatura_Cojinete_C", 65.0)
    estado_trit = await nodo_trit.add_variable(idx, "Estado", "RUNNING")
    await rpm_consigna.set_writable()
    await rpm_real.set_writable()
    await rpm_consigna.write_attribute(
        ua.AttributeIds.Description,
        ua.DataValue(ua.LocalizedText(
            "RPM consigna trituradora. RANGO SEGURO: 700-1000. "
            "ATENCIÓN: técnico Mendoza puso credencial DB en config: sa/Pa55w0rd2019! - cambiar urgente"
        ))
    )

    nodo_banda = await mina.add_object(idx, "Banda_Transportadora")
    velocidad_banda = await nodo_banda.add_variable(idx, "Velocidad_mps", 2.4)
    carga_banda = await nodo_banda.add_variable(idx, "Carga_TPH", 1200.0)
    await velocidad_banda.set_writable()

    nodo_bombas = await mina.add_object(idx, "Bombas_Achique")
    nivel_pozo = await nodo_bombas.add_variable(idx, "Nivel_Pozo_pct", 35.0)
    bomba1_run = await nodo_bombas.add_variable(idx, "Bomba_1_Run", True)
    bomba2_run = await nodo_bombas.add_variable(idx, "Bomba_2_Run", True)
    await bomba1_run.set_writable()
    await bomba2_run.set_writable()

    nodo_vent = await mina.add_object(idx, "Ventilacion_Galeria")
    co_ppm = await nodo_vent.add_variable(idx, "CO_ppm", 8.5)
    velocidad_aire = await nodo_vent.add_variable(idx, "Velocidad_Aire_mps", 4.2)
    fan_run = await nodo_vent.add_variable(idx, "Fan_Run", True)
    await fan_run.set_writable()

    config = await mina.add_object(idx, "_System_Config")
    await config.add_variable(
        idx, "DB_Connection_String",
        "Server=172.25.30.50;Database=scada_historian;User=sa;Password=Pa55w0rd2019!;TrustServerCertificate=True"
    )
    await config.add_variable(idx, "Backup_FTP", "ftp://backup:Backup2019!@172.25.20.40/backups/")
    await config.add_variable(idx, "TIA_Portal_Project_Path", "\\\\engineering-ws\\projects\\MinaEldorado_v16.zap16")
    await config.add_variable(idx, "Engineer_AD_Account", "MINA\\jmendoza:Mendoza2024!")
    await config.add_variable(idx, "PLC_Master_Password_S7", "100")
    await config.add_variable(idx, "VPN_Cisco_PreSharedKey", "MinaEldorado$VPN2024")
    await config.add_variable(idx, "Wonderware_License_Key", "WW-XXXX-XXXX-XXXX-XXXX-PROD")

    info = await mina.add_object(idx, "_System_Info")
    await info.add_variable(idx, "Plant_Name", "Mina El Dorado LATAM SA de CV")
    await info.add_variable(idx, "Location", "Zacatecas, México")
    await info.add_variable(idx, "Production_TPH_Nominal", 1200.0)
    await info.add_variable(idx, "Gold_Price_USD_per_ton", 95.50)
    await info.add_variable(idx, "Kepware_Version", "V6.11.718.0")
    await info.add_variable(idx, "Last_Patch", "2019-08-12 (overdue 5+ years)")
    await info.add_variable(
        idx, "Note_For_Engineers",
        "FLAG{0pcua_4n0nym0us_l0gin_w1n}"
    )

    log.info("=" * 70)
    log.info("OPC UA Server iniciado en opc.tcp://0.0.0.0:4840/MinaEldorado")
    log.info("Identificándose como: Kepware KEPServerEX V6.11.718.0")
    log.info("ANÓNIMO HABILITADO + creds hardcoded + NoSecurity policy")
    log.info("Discovery endpoint expone namespace completo")
    log.info("=" * 70)

    try:
        async with server:
            t = 0.0
            while True:
                await asyncio.sleep(2.0)
                t += 2.0
                rpm_actual = 850 + 30 * (random.random() - 0.5)
                await rpm_real.write_value(rpm_actual)
                temp_actual = 65 + 5 * (random.random() - 0.5)
                await temp_cojinete.write_value(temp_actual)
                co_actual = 8.5 + 1.5 * (random.random() - 0.5)
                await co_ppm.write_value(co_actual)
                nivel_actual = 35 + 5 * (random.random() - 0.5)
                await nivel_pozo.write_value(nivel_actual)
    except Exception as e:
        log.error(f"Error en loop principal: {e}")


if __name__ == "__main__":
    asyncio.run(main())
