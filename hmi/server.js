// ============================================================
//  MINA EL DORADO LATAM - HMI Web Backend
//  Sirve el dashboard visual y empuja estado en vivo via WebSocket
// ============================================================

const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const path = require('path');
const redis = require('redis');

const PORT = process.env.PORT || 8080;
const REDIS_HOST = process.env.REDIS_HOST || '172.25.10.5';

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

// Servir archivos estaticos del HMI
app.use(express.static(path.join(__dirname, 'public')));

// Endpoint REST para obtener el estado completo
let estadoActual = null;

app.get('/api/estado', (req, res) => {
  res.json(estadoActual || {});
});

// Conexion a Redis
const subscriber = redis.createClient({ socket: { host: REDIS_HOST, port: 6379 } });
const reader = redis.createClient({ socket: { host: REDIS_HOST, port: 6379 } });

(async () => {
  let reintentos = 0;
  while (reintentos < 30) {
    try {
      await subscriber.connect();
      await reader.connect();
      console.log('[HMI] Conectado a Redis');
      break;
    } catch (e) {
      reintentos++;
      console.log(`[HMI] Esperando Redis (${reintentos}/30): ${e.message}`);
      await new Promise(r => setTimeout(r, 2000));
    }
  }

  // Leer estado inicial
  const inicial = await reader.get('mina:estado');
  if (inicial) estadoActual = JSON.parse(inicial);

  // Suscribirse al canal de cambios
  await subscriber.subscribe('mina:cambios', (mensaje) => {
    try {
      estadoActual = JSON.parse(mensaje);
      // Broadcast a todos los clientes WebSocket conectados
      wss.clients.forEach(client => {
        if (client.readyState === WebSocket.OPEN) {
          client.send(mensaje);
        }
      });
    } catch (e) { console.error('[HMI] Parse error:', e.message); }
  });

  // Tambien hacer poll cada segundo por si el pubsub falla
  setInterval(async () => {
    try {
      const raw = await reader.get('mina:estado');
      if (raw) {
        estadoActual = JSON.parse(raw);
      }
    } catch (e) {}
  }, 1000);
})();

wss.on('connection', (ws, req) => {
  const ip = req.socket.remoteAddress;
  console.log(`[HMI-WS] Cliente conectado desde ${ip}`);
  // Enviar estado actual inmediatamente
  if (estadoActual) {
    ws.send(JSON.stringify(estadoActual));
  }
  ws.on('close', () => console.log(`[HMI-WS] Cliente desconectado: ${ip}`));
});

server.listen(PORT, () => {
  console.log('================================================================');
  console.log(' HMI Web - Mina El Dorado LATAM');
  console.log(` Escuchando en http://0.0.0.0:${PORT}`);
  console.log(' WebSocket: ws://<host>:' + PORT);
  console.log('================================================================');
});
