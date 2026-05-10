-- Inicializa el historian con datos del proceso minero
-- y un usuario "sa" con password debil (clasico de cliente real)

CREATE DATABASE IF NOT EXISTS scada_historian;
USE scada_historian;

-- Usuario sa equivalente a SQL Server con password debil
CREATE USER 'sa'@'%' IDENTIFIED BY 'Pa55w0rd2019!';
GRANT ALL PRIVILEGES ON *.* TO 'sa'@'%' WITH GRANT OPTION;

-- Usuario del historian
CREATE USER 'historian'@'%' IDENTIFIED BY 'historian';
GRANT ALL PRIVILEGES ON scada_historian.* TO 'historian'@'%';

FLUSH PRIVILEGES;

-- Tabla de tags del proceso
CREATE TABLE process_tags (
    id INT AUTO_INCREMENT PRIMARY KEY,
    tag_name VARCHAR(100),
    plc_ip VARCHAR(20),
    register_addr INT,
    description VARCHAR(255),
    last_value FLOAT,
    last_update TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO process_tags (tag_name, plc_ip, register_addr, description, last_value) VALUES
('TRITURADORA_RPM', '172.25.10.21', 0, 'RPM Trituradora primaria', 850),
('TRITURADORA_AMP', '172.25.10.21', 1, 'Amperaje motor', 320),
('BANDA_VEL', '172.25.10.22', 0, 'Velocidad banda B-200', 2.5),
('BOMBAS_CAUDAL', '172.25.10.23', 0, 'Caudal bombas pozo sur', 850),
('VENT_FLUJO', '172.25.10.24', 0, 'Flujo ventilacion tunel norte', 145),
('CARGADOR_CARGA', '172.25.10.25', 0, 'Carga actual pala CAT-994', 32.5);

-- Tabla de usuarios del SCADA (con passwords en MD5 - debil)
CREATE TABLE scada_users (
    username VARCHAR(50) PRIMARY KEY,
    password_md5 VARCHAR(32),
    role VARCHAR(20),
    comments TEXT
);

INSERT INTO scada_users (username, password_md5, role, comments) VALUES
('admin',          '21232f297a57a5a743894a0e4a801fc3', 'admin',    'Cuenta principal - rotar passwords semestralmente'),       -- 'admin'
('scada',          '8a0a4c0e1cb1b32c3e6b3e9a86cf7d1a', 'operator', 'Operario turno A'),
('siemens',        '7b40c8d3a3e16f9c1cd5d4bf8de24c0a', 'engineer', 'Cuenta TIA Portal'),
('vendor_support', '5f4dcc3b5aa765d61d8327deb882cf99', 'support',  'FLAG{md5_3s_d3b1l_p4ra_2026} - hashes MD5 son crackeables, migrar a bcrypt'); -- 'password'

-- Tabla con un comentario "olvidado" que revela info
CREATE TABLE plc_inventory (
    id INT,
    notes TEXT
);

INSERT INTO plc_inventory VALUES
(1, 'PLC trituradora - admin/admin via web port 80'),
(2, 'Banda Allen-Bradley - Modbus puerto 502 sin auth'),
(3, 'Bombas Siemens - S7comm puerto 102, web admin/admin'),
(4, 'Switch core SNMP community public/private'),
(5, 'VPN vendor_support: cisco/cisco123 (cambiar en 2020 - PENDIENTE)');
