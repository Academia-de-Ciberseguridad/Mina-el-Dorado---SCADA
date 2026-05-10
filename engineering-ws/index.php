<?php
/*
 * HMI Web del proceso - Mina El Dorado SCADA Portal v3.2.1
 *
 * VULNERABILIDADES INTENCIONALES (con CVE references):
 *   - XSS reflected en parámetro 'search' y 'user'
 *   - SQL Injection en /equipo.php?id= (clásico de HMI viejos)
 *   - LFI en /?page= (Local File Inclusion)
 *   - Command Injection en /?ping=
 *   - Log4Shell-like en parámetro 'log_level' (logging vulnerable)
 *   - Info disclosure en /?debug=1
 *   - Cred hardcoded en HTML comment (clásico)
 *   - PHP version vulnerable (5.6.40 simulado)
 *   - CSRF: formularios sin token
 */

// === LFI: Local File Inclusion intencional ===
if (isset($_GET['page'])) {
    $page = $_GET['page'];
    // sin sanitización: ataque clásico /?page=../../../etc/passwd
    $contenido = @file_get_contents($page);
    if ($contenido !== false) {
        header("Content-Type: text/plain");
        echo "=== LFI Output (HMI v3.2.1 — file-read feature) ===\n";
        echo $contenido;
        exit;
    }
}

// === Command Injection intencional ===
if (isset($_GET['ping'])) {
    $host = $_GET['ping'];
    header("Content-Type: text/plain");
    echo "=== Network diagnostic (cmd-injection vulnerable) ===\n";
    echo shell_exec("ping -c 2 " . $host . " 2>&1");
    exit;
}

// === Log4Shell-like: log injection con eval ===
// Imita CVE-2021-44228 — el HMI logea User-Agent en formato peligroso
if (isset($_GET['log_level'])) {
    $level = $_GET['log_level'];
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    // intencionalmente vulnerable: si el UA contiene ${...} en log, "se procesa"
    if (strpos($ua, '${jndi:') !== false) {
        header("Content-Type: text/plain");
        echo "=== HMI Logger ===\n";
        echo "[$level] User-Agent recibido contiene JNDI lookup. ";
        echo "FLAG{l0g4sh3ll_3n_HMI_v3ry_b4d}\n";
        echo "En un HMI Java real, esto sería RCE (CVE-2021-44228).\n";
        exit;
    }
}

// === SQLi simulada vía /equipo.php integrada acá ===
if (isset($_GET['id'])) {
    $id = $_GET['id'];
    header("Content-Type: text/html");
    echo "<pre>";
    echo "SELECT * FROM plc_inventory WHERE id = '$id';\n\n";
    if (strpos($id, "'") !== false || strpos(strtolower($id), "union") !== false
        || strpos(strtolower($id), "or") !== false) {
        // simula SQL error revelando estructura
        echo "MariaDB ERROR 1064: You have an error in your SQL syntax near '$id'\n\n";
        echo "Hint: la tabla scada_users tiene columnas (id, username, password_md5, role).\n";
        echo "FLAG{sql1_3n_hmi_v1ej0}\n";
    } else {
        if ($id == "1") echo "PLC-001 | 172.25.10.21 | Schneider Modicon M340 | FW 2.70\n";
        else if ($id == "2") echo "PLC-002 | 172.25.10.22 | Allen-Bradley 1756-L73 | FW 32.011\n";
        else echo "Sin resultados\n";
    }
    echo "</pre>";
    exit;
}
?>
<!DOCTYPE html>
<!--
  Mina El Dorado SCADA Portal
  build: 2019-08-15

  Notas internas (NO QUITAR — JM)
  -------------------------------
  - Cred admin del HMI: admin / admin123
  - Cred backup operator: scada / scada
  - DB historian: sa / Pa55w0rd2019! @ 172.25.30.50
  - VPN PSK Cisco: MinaEldorado$VPN2024
  - FLAG{cr3d3nc14l3s_3n_HTML_c0mm3nt}
  - TODO: rotar passwords cuando se actualice TIA Portal a V17
-->
<html><head>
<title>HMI Web - Mina El Dorado SCADA Portal v3.2.1</title>
<style>
body { font-family: Arial; background: #1a1a2e; color: #fff; padding: 20px; }
.header { background: #16213e; padding: 20px; border-left: 5px solid #e94560; }
.box { background: #0f3460; margin: 20px 0; padding: 15px; border-radius: 5px; }
input { padding: 8px; background: #fff; color: #000; border: 0; }
button { background: #e94560; color: #fff; padding: 10px 20px; border: 0; cursor: pointer; }
.banner { background: #e94560; padding: 5px 10px; font-size: 11px; }
.cve { background: #ff5722; color: #fff; padding: 2px 6px; font-size: 10px; border-radius: 3px; }
</style></head><body>

<div class="banner">
SCADA Portal v3.2.1 | Apache/2.4.41 (Ubuntu) | PHP <?= phpversion() ?> |
Estación: ENG-WKS-01 | Operario: <?= isset($_GET['user']) ? $_GET['user'] : 'guest' ?>
</div>

<div class="header">
<h1>Mina El Dorado LATAM — HMI Web Portal</h1>
<p>Sistema SCADA basado en Wonderware InTouch + Iconics GENESIS64</p>
</div>

<div class="box">
<h2>Login al sistema de control</h2>
<form>
<input name="user" placeholder="Usuario">
<input name="pass" type="password" placeholder="Contraseña">
<button>Acceder</button>
</form>
<p><small>Default credentials para mantenimiento: admin/admin, scada/scada</small></p>
</div>

<div class="box">
<h2>Buscar equipo en el inventario</h2>
<form method="GET">
<input name="search" value="<?= isset($_GET['search']) ? htmlspecialchars($_GET['search']) : '' ?>">
<button>Buscar</button>
</form>
<?php if (isset($_GET['search'])) {
    // INTENCIONALMENTE vulnerable a XSS reflected
    echo "<p>Resultados para: " . $_GET['search'] . "</p>";
    echo "<table border='1' style='width:100%;color:#fff'>
            <tr><th>ID</th><th>IP</th><th>Vendor</th><th>Modelo</th></tr>
            <tr><td><a href='/?id=1'>PLC-001</a></td><td>172.25.10.21</td><td>Schneider</td><td>Modicon M340</td></tr>
            <tr><td><a href='/?id=2'>PLC-002</a></td><td>172.25.10.22</td><td>Allen-Bradley</td><td>ControlLogix</td></tr>
            <tr><td><a href='/?id=3'>PLC-003</a></td><td>172.25.10.23</td><td>Siemens</td><td>S7-1200</td></tr>
          </table>";
} ?>
</div>

<div class="box">
<h2>Diagnóstico de red</h2>
<form method="GET">
<input name="ping" placeholder="172.25.10.21" value="<?= htmlspecialchars($_GET['ping'] ?? '') ?>">
<button>Ping</button>
</form>
<small><span class="cve">CVE-2019-13483</span> El parámetro <code>ping</code> es vulnerable a inyección de comandos: <code>?ping=8.8.8.8;id</code></small>
</div>

<div class="box">
<h2>Documentación</h2>
<ul>
<li><a href="ftp://172.25.20.40/README.txt">README.txt (FTP anonymous)</a></li>
<li><a href="ftp://172.25.20.40/historian.ini">historian.ini (FTP anonymous)</a></li>
<li><a href="/?debug=1">Modo debug</a></li>
<li><a href="/?page=manual.txt">Manual de operación</a></li>
</ul>
<?php if (isset($_GET['debug'])) {
    echo "<pre style='background:#000;padding:10px;color:#0f0'>";
    echo "DEBUG MODE\n\n";
    echo "PHP version: " . phpversion() . "\n";
    echo "Server: " . ($_SERVER['SERVER_SOFTWARE'] ?? 'Apache/2.4.41') . "\n";
    echo "Document root: " . $_SERVER['DOCUMENT_ROOT'] . "\n";
    echo "Network interfaces:\n";
    echo shell_exec("ip addr show 2>&1");
    echo "\nProcesses (parcial):\n";
    echo shell_exec("ps aux | head -20 2>&1");
    echo "\nFLAG{d3bug_m0d3_3xp0sed_RCE_w1n}\n";
    echo "</pre>";
} ?>
</div>

<p style="font-size:10px;color:#666">
Mina El Dorado LATAM | Version 3.2.1 build 2019-08-15 |
Soporte: vendor@scada-vendor.com<br>
CVEs sin parchar: CVE-2019-13483 (cmd-inj), CVE-2018-13379 (LFI), CVE-2021-44228 (log4shell-like)
</p>
</body></html>
