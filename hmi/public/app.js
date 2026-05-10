// ============================================================
//  MINA EL DORADO HMI - Frontend
//  Recibe estado por WebSocket y actualiza la vista en vivo
// ============================================================

const fmt = (n, decimals = 0) => {
  if (n === undefined || n === null || isNaN(n)) return '--';
  return Number(n).toLocaleString('es-MX', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals
  });
};

const fmtUSD = (n) => {
  if (n === undefined || n === null) return '$0.00';
  return '$' + Number(n).toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2
  });
};

const $ = id => document.getElementById(id);

// ----------- Reloj -----------
function actualizarReloj() {
  const now = new Date();
  $('fecha').textContent = now.toLocaleString('es-MX', {
    weekday: 'short', day: '2-digit', month: 'short',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
  });
}
setInterval(actualizarReloj, 1000);
actualizarReloj();

// ----------- WebSocket -----------
let ws = null;
let reintentos = 0;

function conectar() {
  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${protocol}//${location.host}`;
  console.log('[HMI] Conectando WebSocket a', url);
  ws = new WebSocket(url);

  ws.onopen = () => {
    console.log('[HMI] WebSocket conectado');
    $('conexion-estado').textContent = '● CONECTADO';
    $('conexion-estado').className = 'conectado';
    reintentos = 0;
  };

  ws.onmessage = (ev) => {
    try {
      const estado = JSON.parse(ev.data);
      actualizar(estado);
    } catch (e) {
      console.error('[HMI] Parse error', e);
    }
  };

  ws.onclose = () => {
    $('conexion-estado').textContent = '● RECONECTANDO...';
    $('conexion-estado').className = 'desconectado';
    reintentos++;
    setTimeout(conectar, Math.min(5000, 500 * reintentos));
  };

  ws.onerror = (e) => console.error('[HMI] WS error', e);
}

conectar();

// Tambien hacer fetch inicial por REST por si el WS tarda
fetch('/api/estado').then(r => r.json()).then(actualizar).catch(() => {});

// ----------- Renderizado -----------
function actualizar(estado) {
  if (!estado || !estado.produccion) return;

  // === Info operario ===
  if (estado.info?.operario_turno) $('operario').textContent = estado.info.operario_turno;

  // === Stats principales ===
  const prod = estado.produccion;
  $('tph').textContent = fmt(prod.tph_actual, 0);
  $('ton-dia').textContent = fmt(prod.toneladas_dia, 1);
  $('ton-objetivo').textContent = fmt(prod.toneladas_objetivo, 0);
  $('perdidas').textContent = fmtUSD(prod.perdidas_usd);

  const tphPct = Math.min(100, (prod.tph_actual / prod.tph_nominal) * 100);
  $('tph-bar').style.width = tphPct + '%';
  $('tph-bar').style.background = tphPct < 30 ? '#e74c3c' : tphPct < 70 ? '#f39c12' : '#27ae60';

  const tonPct = Math.min(100, (prod.toneladas_dia / prod.toneladas_objetivo) * 100);
  $('ton-bar').style.width = tonPct + '%';

  // === Seguridad ===
  const seg = estado.seguridad;
  $('score').textContent = fmt(seg.score_atacante, 0);
  $('pps').textContent = fmt(seg.agresividad_actual, 0);
  $('pps-max').textContent = fmt(seg.agresividad_max, 0);

  // Nivel de amenaza
  const nivel = seg.nivel_amenaza || 'VERDE';
  $('nivel-amenaza').textContent = nivel;
  $('nivel-amenaza').className = 'value badge ' + nivel;

  // === Banner de alerta cuando hay produccion detenida ===
  const banner = $('alerta-banner');
  if (prod.estado_global === 'STOPPED') {
    banner.classList.remove('oculto');
    $('alerta-texto').textContent = '⛔ PRODUCCION DETENIDA - REVISAR PLCs CAIDOS';
    $('alerta-detalle').textContent = `Perdidas: ${fmtUSD(prod.perdidas_usd)}`;
  } else {
    banner.classList.add('oculto');
  }

  // === Equipos: actualizar SVG y tabla ===
  const tbody = $('tabla-equipos').querySelector('tbody');
  tbody.innerHTML = '';

  Object.entries(estado.equipos).forEach(([id, eq]) => {
    // SVG: aplicar clase de estado al grupo
    const g = document.getElementById('g-' + id);
    if (g) {
      g.classList.remove('RUNNING', 'STOPPED', 'CRASHED', 'WARNING', 'MAINTENANCE');
      g.classList.add(eq.estado);
    }

    // Tabla
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td title="${eq.vendor} ${eq.modelo}">${eq.nombre}</td>
      <td><code>${eq.ip}</code></td>
      <td>${eq.protocolo}</td>
      <td><span class="estado-${eq.estado}">${eq.estado}</span></td>
    `;
    tbody.appendChild(tr);
  });

  // === Tecnicas detectadas ===
  const tecnicasDiv = $('tecnicas-list');
  if (seg.tecnicas_detectadas && seg.tecnicas_detectadas.length > 0) {
    tecnicasDiv.innerHTML = '';
    seg.tecnicas_detectadas.forEach(t => {
      const span = document.createElement('span');
      span.className = 'tecnica';
      // Las "exoticas" son peligrosas
      if (['NULL_SCAN', 'XMAS_SCAN', 'FIN_SCAN'].includes(t)) {
        span.classList.add('peligrosa');
      }
      span.textContent = t.replace(/_/g, ' ');
      tecnicasDiv.appendChild(span);
    });
  } else {
    tecnicasDiv.innerHTML = '<p class="sin-datos">Esperando trafico de scanning...</p>';
  }

  // === Alertas ===
  const alertasDiv = $('alertas-list');
  if (seg.alertas && seg.alertas.length > 0) {
    alertasDiv.innerHTML = '';
    seg.alertas.slice(0, 12).forEach(a => {
      const div = document.createElement('div');
      div.className = 'alerta alerta-' + a.severidad;
      const ts = new Date(a.ts).toLocaleTimeString('es-MX', { hour12: false });
      div.innerHTML = `
        <span class="alerta-ts">${ts} · ${a.severidad}</span>
        <span class="alerta-msg">${a.mensaje}</span>
      `;
      alertasDiv.appendChild(div);
    });
  } else {
    alertasDiv.innerHTML = '<p class="sin-datos">Sin alertas activas</p>';
  }
}
