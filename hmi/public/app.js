// ============================================================
//  MINA EL DORADO HMI · War Room Edition
//  WebSocket + gauges SVG + sparklines + render dinámico
// ============================================================

const $ = id => document.getElementById(id);
const fmt = (n, d = 0) => (n === null || n === undefined || isNaN(n)) ? '--' :
  Number(n).toLocaleString('es-MX', { minimumFractionDigits: d, maximumFractionDigits: d });
const fmtUSD = n => '$' + Number(n || 0).toLocaleString('en-US',
  { minimumFractionDigits: 2, maximumFractionDigits: 2 });

// Reloj UTC-6 (Mexico Centro)
function tickReloj() {
  const d = new Date();
  $('reloj').textContent = d.toLocaleTimeString('es-MX',
    { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}
setInterval(tickReloj, 1000); tickReloj();

// Uptime sesión HMI
const T_START = Date.now();
function tickUptime() {
  const s = Math.floor((Date.now() - T_START) / 1000);
  const h = String(Math.floor(s / 3600)).padStart(2, '0');
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  $('footer-uptime').textContent = `uptime ${h}:${m}:${ss}`;
}
setInterval(tickUptime, 1000); tickUptime();

// ============================================================
//  Historia circular en cliente para sparklines
// ============================================================
const HIST_LEN = 60; // 60 puntos = ~60s
function ringPush(arr, v) { arr.push(v); if (arr.length > HIST_LEN) arr.shift(); }

const hist = {
  pps: [],
  // Por cada equipo, un mapa de métrica -> serie
  eq: {},
};

function ensureEqHist(equipoId, metricKey) {
  if (!hist.eq[equipoId]) hist.eq[equipoId] = {};
  if (!hist.eq[equipoId][metricKey]) hist.eq[equipoId][metricKey] = [];
  return hist.eq[equipoId][metricKey];
}

// ============================================================
//  Gauge circular SVG (270° de barrido, rango configurable)
// ============================================================
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 48; // r=48
const GAUGE_SWEEP_RATIO = 0.75; // 270° = 75% del círculo

function setGauge(fillId, value, rangeMin, rangeMax, opts = {}) {
  const el = document.getElementById(fillId);
  if (!el) return;
  const v = Math.max(rangeMin, Math.min(rangeMax, Number(value) || 0));
  const pct = (v - rangeMin) / (rangeMax - rangeMin);
  const arc = pct * GAUGE_SWEEP_RATIO * GAUGE_CIRCUMFERENCE;
  el.style.strokeDasharray = `${arc} ${GAUGE_CIRCUMFERENCE}`;

  // Color según severidad: si invertir, rojo arriba; sino, verde arriba.
  const invert = opts.invert === true;
  let color = 'var(--good)';
  if (invert) {
    if (pct > 0.85) color = 'var(--bad)';
    else if (pct > 0.6) color = 'var(--warn)';
    else color = 'var(--good)';
  } else {
    if (pct < 0.15) color = 'var(--bad)';
    else if (pct < 0.45) color = 'var(--warn)';
    else color = 'var(--good)';
  }
  el.style.stroke = color;
}

// ============================================================
//  Sparkline polyline (puntos normalizados al alto del SVG)
// ============================================================
function setSparkline(lineId, fillId, series, opts = {}) {
  const w = opts.w || 200;
  const h = opts.h || 60;
  const pad = opts.pad || 2;
  if (series.length < 2) {
    document.getElementById(lineId).setAttribute('points', '');
    if (fillId) document.getElementById(fillId).setAttribute('points', '');
    return;
  }
  const min = opts.min !== undefined ? opts.min : Math.min(...series);
  const max = opts.max !== undefined ? opts.max : Math.max(...series);
  const range = (max - min) || 1;
  const stepX = (w - 2 * pad) / (HIST_LEN - 1);
  const offX = w - (series.length - 1) * stepX - pad;
  const pts = series.map((v, i) => {
    const x = offX + i * stepX;
    const y = h - pad - ((v - min) / range) * (h - 2 * pad);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  document.getElementById(lineId).setAttribute('points', pts.join(' '));
  if (fillId) {
    const last = pts[pts.length - 1].split(',')[0];
    const first = pts[0].split(',')[0];
    document.getElementById(fillId).setAttribute('points',
      `${first},${h} ` + pts.join(' ') + ` ${last},${h}`);
  }
}

// ============================================================
//  WebSocket
// ============================================================
let ws = null;
let reintentos = 0;
function conectar() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(`${proto}//${location.host}`);
  ws.onopen = () => {
    $('conexion-estado').textContent = '● ONLINE';
    $('conexion-estado').className = 'meta-value conn-state conectado';
    reintentos = 0;
  };
  ws.onmessage = ev => {
    try { actualizar(JSON.parse(ev.data)); } catch (e) { console.error(e); }
  };
  ws.onclose = () => {
    $('conexion-estado').textContent = '● OFFLINE';
    $('conexion-estado').className = 'meta-value conn-state desconectado';
    reintentos++;
    setTimeout(conectar, Math.min(5000, 500 * reintentos));
  };
  ws.onerror = e => console.error('WS error', e);
}
conectar();
fetch('/api/estado').then(r => r.json()).then(actualizar).catch(() => {});

// ============================================================
//  Definición de telemetría por equipo (label, unidad, decimales,
//  rango opcional para resaltado, métrica clave para sparkline)
// ============================================================
const EQUIPOS_DEF = {
  trituradora: {
    metricas: [
      { k: 'rpm',             label: 'RPM',          unit: 'rpm',   dec: 0, range: [700, 1000] },
      { k: 'amperaje',        label: 'Amperaje',     unit: 'A',     dec: 0, range: [200, 400] },
      { k: 'temperatura',     label: 'Temp. cojin.', unit: '°C',    dec: 1, range: [40, 80], invert: true },
      { k: 'vibracion',       label: 'Vibración',    unit: 'mm/s',  dec: 2, range: [0, 6],   invert: true },
    ],
    spark: { k: 'rpm', label: 'RPM últimos 60s' },
  },
  banda: {
    metricas: [
      { k: 'velocidad_mps',   label: 'Velocidad',    unit: 'm/s',   dec: 2 },
      { k: 'carga_kg_m',      label: 'Carga lineal', unit: 'kg/m',  dec: 0 },
      { k: 'tension_n',       label: 'Tensión',      unit: 'N',     dec: 0 },
      { k: 'longitud_m',      label: 'Longitud',     unit: 'm',     dec: 0 },
    ],
    spark: { k: 'carga_kg_m', label: 'Carga últimos 60s' },
  },
  bombas: {
    metricas: [
      { k: 'caudal_m3h',      label: 'Caudal',       unit: 'm³/h',  dec: 0 },
      { k: 'presion_bar',     label: 'Presión',      unit: 'bar',   dec: 2 },
      { k: 'nivel_pozo_m',    label: 'Nivel pozo',   unit: 'm',     dec: 2, range: [0, 18], invert: true },
      { k: 'bombas_activas',  label: 'Bombas ON',    unit: '/4',    dec: 0 },
    ],
    spark: { k: 'caudal_m3h', label: 'Caudal últimos 60s' },
  },
  ventilacion: {
    metricas: [
      { k: 'flujo_m3s',       label: 'Flujo aire',   unit: 'm³/s',  dec: 1 },
      { k: 'co_ppm',          label: 'CO galería',   unit: 'ppm',   dec: 1, range: [0, 50], invert: true },
      { k: 'no2_ppm',         label: 'NO₂ galería',  unit: 'ppm',   dec: 2, range: [0, 5],  invert: true },
      { k: 'temp_galeria',    label: 'Temp. galería',unit: '°C',    dec: 1 },
    ],
    spark: { k: 'co_ppm', label: 'CO últimos 60s' },
  },
  cargador: {
    metricas: [
      { k: 'carga_actual_t',  label: 'Carga',        unit: 't',     dec: 1 },
      { k: 'ciclos_hora',     label: 'Ciclos/h',     unit: '',      dec: 0 },
      { k: 'combustible_pct', label: 'Combust.',     unit: '%',     dec: 0, range: [10, 100] },
      { k: 'horas_operacion', label: 'Horas op.',    unit: 'h',     dec: 0 },
    ],
    spark: { k: 'carga_actual_t', label: 'Carga últimos 60s' },
  },
  edificios: {
    metricas: [
      { k: 'temperatura_oficinas', label: 'Temp. ofic.',unit: '°C',  dec: 1 },
      { k: 'humedad_pct',     label: 'Humedad',      unit: '%',     dec: 0 },
      { k: 'ocupacion',       label: 'Ocupación',    unit: 'pers.', dec: 0 },
      { k: 'consumo_kw',      label: 'Consumo',      unit: 'kW',    dec: 0 },
    ],
    spark: { k: 'temperatura_oficinas', label: 'Temp. últimos 60s' },
  },
  opcua: {
    metricas: [
      { k: 'tags_publicados', label: 'Tags pub.',    unit: '',      dec: 0 },
      { k: 'clientes_conectados', label: 'Clientes',  unit: '',     dec: 0 },
      { k: 'uptime_h',        label: 'Uptime',       unit: 'h',     dec: 0 },
    ],
    spark: { k: 'clientes_conectados', label: 'Clientes últimos 60s' },
  },
  subestacion: {
    metricas: [
      { k: 'tension_kv',      label: 'Tensión',      unit: 'kV',    dec: 2 },
      { k: 'corriente_a',     label: 'Corriente',    unit: 'A',     dec: 0 },
      { k: 'frecuencia_hz',   label: 'Frecuencia',   unit: 'Hz',    dec: 2, range: [59.5, 60.5] },
      { k: 'potencia_mw',     label: 'Potencia',     unit: 'MW',    dec: 2 },
    ],
    spark: { k: 'potencia_mw', label: 'MW últimos 60s' },
  },
};

// ============================================================
//  Render
// ============================================================
function actualizar(estado) {
  if (!estado || !estado.produccion) return;

  // ---- TopBar ----
  if (estado.info?.operario_turno) $('operario').textContent = estado.info.operario_turno;
  if (estado.info?.turno) $('turno').textContent = estado.info.turno;
  const nivel = estado.seguridad?.nivel_amenaza || 'VERDE';
  $('badge-amenaza').className = 'meta-value badge-amenaza ' + nivel;
  $('badge-amenaza-text').textContent = nivel;

  // ---- KPI Gauges ----
  const prod = estado.produccion;
  const eqs = estado.equipos || {};

  // 1. Producción TPH
  $('g-tph-val').textContent = fmt(prod.tph_actual, 0);
  $('g-tph-nominal').textContent = fmt(prod.tph_nominal, 0);
  setGauge('g-tph-fill', prod.tph_actual, 0, prod.tph_nominal * 1.1);

  $('ton-dia').textContent = fmt(prod.toneladas_dia, 0);
  $('ton-objetivo').textContent = fmt(prod.toneladas_objetivo, 0);

  // 2. Presión bombas
  if (eqs.bombas) {
    $('g-bar-val').textContent = fmt(eqs.bombas.presion_bar, 2);
    setGauge('g-bar-fill', eqs.bombas.presion_bar, 0, 10);
    $('g-pozo').textContent = fmt(eqs.bombas.nivel_pozo_m, 2);
  }

  // 3. CO galería
  if (eqs.ventilacion) {
    $('g-co-val').textContent = fmt(eqs.ventilacion.co_ppm, 1);
    setGauge('g-co-fill', eqs.ventilacion.co_ppm, 0, 60, { invert: true });
    $('g-tempgal').textContent = fmt(eqs.ventilacion.temp_galeria, 1);
  }

  // 4. Subestación kV
  if (eqs.subestacion) {
    $('g-kv-val').textContent = fmt(eqs.subestacion.tension_kv, 2);
    setGauge('g-kv-fill', eqs.subestacion.tension_kv, 0, 40);
    $('g-mw').textContent = fmt(eqs.subestacion.potencia_mw, 2);
  }

  // 5. Pérdidas
  $('usd-val').textContent = fmtUSD(prod.perdidas_usd);
  $('score').textContent = fmt(estado.seguridad?.score_atacante, 0) + ' pts';

  // ---- Banner emergencia ----
  const banner = $('alerta-banner');
  if (prod.estado_global === 'STOPPED') {
    banner.classList.remove('oculto');
    $('alerta-detalle').textContent = `Pérdidas acumuladas: ${fmtUSD(prod.perdidas_usd)}`;
  } else {
    banner.classList.add('oculto');
  }

  // ---- Estado producción tag ----
  $('prod-status-tag').textContent = prod.estado_global;
  $('prod-status-tag').style.color = prod.estado_global === 'RUNNING' ? 'var(--good)' :
                                     prod.estado_global === 'STOPPED' ? 'var(--bad)' : 'var(--warn)';

  // ---- Esquema SVG: clases de estado ----
  Object.entries(eqs).forEach(([id, eq]) => {
    const g = document.getElementById('g-' + id);
    if (g) {
      g.classList.remove('RUNNING', 'STOPPED', 'CRASHED', 'WARNING', 'MAINTENANCE');
      g.classList.add(eq.estado);
    }
  });

  // ---- Tráfico OT ----
  const seg = estado.seguridad || {};
  const ppsNow = seg.agresividad_actual || 0;
  ringPush(hist.pps, ppsNow);
  $('pps-now').textContent = fmt(ppsNow, 0);
  $('pps-peak').textContent = fmt(Math.max(0, ...hist.pps), 0);
  $('pps-max').textContent = fmt(seg.agresividad_max || 0, 0);
  setSparkline('spark-pps-line', 'spark-pps-fill', hist.pps,
    { w: 200, h: 60, min: 0, max: Math.max(40, ...hist.pps) });

  // ---- Técnicas detectadas ----
  const tecDiv = $('tecnicas-list');
  if (seg.tecnicas_detectadas?.length) {
    tecDiv.innerHTML = '';
    seg.tecnicas_detectadas.forEach(t => {
      const span = document.createElement('span');
      span.className = 'tecnica';
      if (['NULL_SCAN', 'XMAS_SCAN', 'FIN_SCAN'].includes(t)) span.classList.add('peligrosa');
      span.textContent = t.replace(/_/g, ' ');
      tecDiv.appendChild(span);
    });
  } else {
    tecDiv.innerHTML = '<span class="sin-datos">Esperando tráfico...</span>';
  }

  // ---- Atacantes ----
  const atacUL = $('atacantes-list');
  const atacantes = seg.atacantes_top || [];
  if (atacantes.length) {
    atacUL.innerHTML = '';
    atacantes.forEach(a => {
      const li = document.createElement('li');
      li.innerHTML = `<span class="atacante-ip">${a.ip}</span>
                      <span class="atacante-pk mono">${fmt(a.paquetes, 0)} pk</span>`;
      atacUL.appendChild(li);
    });
  } else {
    atacUL.innerHTML = '<li class="sin-datos">Sin actividad anómala</li>';
  }

  // ---- Grid equipos con telemetría + sparkline ----
  renderGridEquipos(eqs);

  // ---- Alertas timeline ----
  const alertas = seg.alertas || [];
  $('alertas-count').textContent = `${alertas.length} ${alertas.length === 1 ? 'evento' : 'eventos'}`;
  const alDiv = $('alertas-timeline');
  if (alertas.length) {
    alDiv.innerHTML = '';
    alertas.slice(0, 30).forEach(a => {
      const row = document.createElement('div');
      row.className = 'alerta-row ' + a.severidad;
      const ts = new Date(a.ts).toLocaleTimeString('es-MX',
        { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
      row.innerHTML = `
        <span class="alerta-time">${ts}</span>
        <span class="alerta-tag ${a.severidad}">${a.severidad}</span>
        <span class="alerta-msg">${escapeHtml(a.mensaje)}</span>
      `;
      alDiv.appendChild(row);
    });
  } else {
    alDiv.innerHTML = '<p class="sin-datos">Sin alertas. Sistema operando con normalidad.</p>';
  }
}

function renderGridEquipos(eqs) {
  const grid = $('grid-equipos');
  // En primera carga creamos las cards; en updates parchamos solo valores.
  if (!grid.dataset.built) {
    grid.innerHTML = '';
    Object.entries(EQUIPOS_DEF).forEach(([id, def]) => {
      const eq = eqs[id];
      if (!eq) return;
      const card = document.createElement('div');
      card.className = 'eq-card ' + (eq.estado || 'RUNNING');
      card.id = 'eqcard-' + id;
      card.innerHTML = `
        <div class="eq-head">
          <div>
            <div class="eq-name">${escapeHtml(eq.nombre)}</div>
            <div class="eq-vendor">${escapeHtml(eq.vendor)} · ${escapeHtml(eq.modelo)}</div>
          </div>
          <span class="eq-state ${eq.estado}" data-id="${id}-estado">${eq.estado}</span>
        </div>
        <div class="eq-meta">
          <code>${eq.ip}</code>
          <span>${eq.protocolo}</span>
        </div>
        <div class="eq-grid" data-id="${id}-grid">
          ${def.metricas.map(m => `
            <div class="eq-metric" data-key="${id}-${m.k}">
              <span class="eq-metric-label">${m.label}</span>
              <span class="eq-metric-val">--<span class="eq-metric-unit">${m.unit}</span></span>
            </div>`).join('')}
        </div>
        ${def.spark ? `
        <svg class="eq-spark" viewBox="0 0 200 28" preserveAspectRatio="none">
          <polyline class="eq-spark-fill" id="spk-fill-${id}" points=""/>
          <polyline class="eq-spark-line" id="spk-line-${id}" points=""/>
        </svg>
        <span class="eq-spark-label">${def.spark.label}</span>` : ''}
      `;
      grid.appendChild(card);
    });
    grid.dataset.built = '1';
  }

  // Update values
  Object.entries(EQUIPOS_DEF).forEach(([id, def]) => {
    const eq = eqs[id];
    if (!eq) return;
    const card = document.getElementById('eqcard-' + id);
    if (!card) return;
    card.classList.remove('RUNNING', 'STOPPED', 'CRASHED', 'WARNING', 'MAINTENANCE');
    card.classList.add(eq.estado);
    const stateEl = card.querySelector(`[data-id="${id}-estado"]`);
    stateEl.textContent = eq.estado;
    stateEl.className = 'eq-state ' + eq.estado;

    def.metricas.forEach(m => {
      const cell = card.querySelector(`[data-key="${id}-${m.k}"]`);
      if (!cell) return;
      const v = eq[m.k];
      const valEl = cell.querySelector('.eq-metric-val');
      valEl.innerHTML = (v === undefined || v === null ? '--' : fmt(v, m.dec))
        + `<span class="eq-metric-unit">${m.unit}</span>`;
      cell.classList.remove('tel-rojo');
      if (m.range && typeof v === 'number') {
        const [lo, hi] = m.range;
        if (v < lo || v > hi) cell.classList.add('tel-rojo');
      }
    });

    if (def.spark) {
      const v = eq[def.spark.k];
      const series = ensureEqHist(id, def.spark.k);
      if (typeof v === 'number') ringPush(series, v);
      setSparkline(`spk-line-${id}`, `spk-fill-${id}`, series,
        { w: 200, h: 28, pad: 2 });
    }
  });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
