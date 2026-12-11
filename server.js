const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const app = express();
const server = http.createServer(app);

// --- Hesap sistemi (1.4.1): mevcut Socket.IO oda/yarış/geçiş olaylarına dokunmaz. ---
app.use(express.json({ limit: '10kb' }));

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: false },
      max: 5,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000
    })
  : null;

let authSchemaReady = null;
function ensureAuthSchema() {
  if (!pool) throw new Error('DATABASE_URL_MISSING');
  if (!authSchemaReady) {
    authSchemaReady = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS game_users (
          id BIGSERIAL PRIMARY KEY,
          username TEXT NOT NULL,
          username_key TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS game_sessions (
          token_hash TEXT PRIMARY KEY,
          user_id BIGINT NOT NULL REFERENCES game_users(id) ON DELETE CASCADE,
          expires_at TIMESTAMPTZ NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS game_sessions_user_id_idx ON game_sessions(user_id);
      `);
    })().catch(err => {
      authSchemaReady = null;
      throw err;
    });
  }
  return authSchemaReady;
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
function makeSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}
function publicUser(row) {
  return { id: String(row.id), username: row.username };
}
function validUsername(value) {
  return typeof value === 'string' &&
    value.length >= 3 && value.length <= 20 &&
    /^[\p{L}\p{N}_]+$/u.test(value);
}
function validPassword(value) {
  return typeof value === 'string' && value.length >= 8 && value.length <= 72;
}
async function createSession(userId) {
  const token = makeSessionToken();
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  await pool.query(
    'INSERT INTO game_sessions(token_hash, user_id, expires_at) VALUES($1, $2, $3)',
    [hashToken(token), userId, expiresAt]
  );
  return token;
}
async function authenticatedUser(req) {
  const header = String(req.headers.authorization || '');
  const match = header.match(/^Bearer\s+([a-f0-9]{64})$/i);
  if (!match) return null;
  const result = await pool.query(
    `SELECT u.id, u.username
       FROM game_sessions s
       JOIN game_users u ON u.id = s.user_id
      WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
    [hashToken(match[1])]
  );
  return result.rows[0] || null;
}
function authUnavailable(res, err) {
  console.error('Hesap sistemi veritabanı hatası:', err);
  const missing = err && err.message === 'DATABASE_URL_MISSING';
  return res.status(503).json({
    ok: false,
    error: missing ? 'database_not_configured' : 'database_unavailable',
    message: missing
      ? 'Render ortam değişkenlerine DATABASE_URL eklenmeli.'
      : 'Hesap veritabanına şu anda ulaşılamıyor.'
  });
}

app.post('/api/auth/register', async (req, res) => {
  try {
    await ensureAuthSchema();
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = req.body?.password;
    if (!validUsername(username)) {
      return res.status(400).json({ ok: false, error: 'invalid_username', message: 'Kullanıcı adı 3-20 karakter olmalı; harf, rakam ve alt çizgi kullanılabilir.' });
    }
    if (!validPassword(password)) {
      return res.status(400).json({ ok: false, error: 'invalid_password', message: 'Şifre en az 8 karakter olmalı.' });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    let inserted;
    try {
      inserted = await pool.query(
        'INSERT INTO game_users(username, username_key, password_hash) VALUES($1, $2, $3) RETURNING id, username',
        [username, username.toLocaleLowerCase('en-US'), passwordHash]
      );
    } catch (err) {
      if (err && err.code === '23505') {
        return res.status(409).json({ ok: false, error: 'username_taken', message: 'Bu kullanıcı adı zaten alınmış.' });
      }
      throw err;
    }
    const token = await createSession(inserted.rows[0].id);
    return res.status(201).json({ ok: true, user: publicUser(inserted.rows[0]), token });
  } catch (err) {
    return authUnavailable(res, err);
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    await ensureAuthSchema();
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = req.body?.password;
    if (!username || typeof password !== 'string') {
      return res.status(400).json({ ok: false, error: 'missing_credentials', message: 'Kullanıcı adı ve şifre gerekli.' });
    }
    const found = await pool.query(
      'SELECT id, username, password_hash FROM game_users WHERE username_key = $1',
      [username.toLocaleLowerCase('en-US')]
    );
    if (!found.rows.length || !(await bcrypt.compare(password, found.rows[0].password_hash))) {
      return res.status(401).json({ ok: false, error: 'invalid_credentials', message: 'Kullanıcı adı veya şifre hatalı.' });
    }
    const token = await createSession(found.rows[0].id);
    return res.json({ ok: true, user: publicUser(found.rows[0]), token });
  } catch (err) {
    return authUnavailable(res, err);
  }
});

app.get('/api/auth/me', async (req, res) => {
  try {
    await ensureAuthSchema();
    const user = await authenticatedUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'unauthorized' });
    return res.json({ ok: true, user: publicUser(user) });
  } catch (err) {
    return authUnavailable(res, err);
  }
});

app.post('/api/auth/logout', async (req, res) => {
  try {
    await ensureAuthSchema();
    const header = String(req.headers.authorization || '');
    const match = header.match(/^Bearer\s+([a-f0-9]{64})$/i);
    if (match) await pool.query('DELETE FROM game_sessions WHERE token_hash = $1', [hashToken(match[1])]);
    return res.json({ ok: true });
  } catch (err) {
    return authUnavailable(res, err);
  }
});
// --- Hesap sistemi sonu ---


const io = new Server(server, {
  cors: {
    origin: true,
    methods: ['GET', 'POST']
  }
});

// Bugatti modeli GitHub deposunun ana klasöründe duruyor,
// ancak index.html dosyası /models/bugatti-chiron.glb yolunu istiyor.
// Bu rota, mevcut dosyayı oyunun beklediği adresten sunar.
app.get('/models/bugatti-chiron.glb', (req, res) => {
  const bugattiPath = path.join(__dirname, 'bugatti-chiron.glb');

  if (!fs.existsSync(bugattiPath)) {
    console.error('Bugatti GLB dosyası bulunamadı:', bugattiPath);
    return res.status(404).send('Bugatti 3D model dosyası sunucuda bulunamadı.');
  }

  res.type('model/gltf-binary');
  res.sendFile(bugattiPath, err => {
    if (err) {
      console.error('Bugatti GLB gönderilemedi:', err);
      if (!res.headersSent) res.status(500).send('Bugatti modeli gönderilemedi.');
    }
  });
});

// Ana klasördeki dosyaları yayınla
app.use(express.static(__dirname));

// Varsa public klasörünü de yayınla
app.use(express.static(path.join(__dirname, 'public')));

// Ana sayfa
app.get('/', (req, res) => {
  const indexPath = path.join(__dirname, 'index.html');

  if (!fs.existsSync(indexPath)) {
    console.error('index.html bulunamadı:', indexPath);
    return res.status(404).send('index.html dosyası bulunamadı.');
  }

  res.sendFile(indexPath);
});

// Index dosyasına doğrudan erişim
app.get('/index.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Sağlık kontrolü
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    service: 'yigit-sehir-surusu'
  });
});

const rooms = new Map();
const raceWinners = new Map();
// Her oda için aynı anda yalnızca bir ortak geçiş oylaması tutulur.
const pendingRoomTravels = new Map();

function makeCode() {
  let c;

  do {
    c = String(
      Math.floor(100000 + Math.random() * 900000)
    );
  } while (rooms.has(c));

  return c;
}

io.on('connection', socket => {

  // Oda oluştur
  socket.on('create-room', () => {
    const code = makeCode();
    rooms.set(code, new Map([
      [socket.id, {
        id: socket.id,
        x: 0,
        y: 0.55,
        z: 0,
        rot: 0,
        vehicle: 'Standart',
        name: 'Oyuncu'
      }]
    ]));

    socket.join(code);
    socket.data.room = code;

    socket.emit('room-created', {
      code,
      id: socket.id
    });
  });

  // Odaya katıl
  socket.on('join-room', raw => {
    const code = String(raw || '').replace(/\D/g, '');
    if (!/^\d{6}$/.test(code)) {
      socket.emit('room-error', 'Oda kodu 6 rakam olmalı.');
      return;
    }

    const room = rooms.get(code);

    if (!room) {
      socket.emit('room-error', 'Bu kodla açık bir oda bulunamadı.');
      return;
    }

    if (room.size >= 8) {
      socket.emit('room-error', 'Oda dolu (en fazla 8 oyuncu).');
      return;
    }

    const players = [...room.values()];
    const player = {
      id: socket.id,
      x: 0,
      y: 0.55,
      z: 0,
      rot: 0,
      vehicle: 'Standart',
      name: 'Oyuncu'
    };

    room.set(socket.id, player);

    socket.join(code);
    socket.data.room = code;

    socket.emit('room-joined', {
      code,
      id: socket.id,
      players
    });

    socket.to(code).emit('player-joined', player);
  });

  // Yarışı başlat
  socket.on('race-start', () => {
    const code = socket.data.room;

    if (!code || !rooms.has(code)) return;
    raceWinners.delete(code);
    io.to(code).emit('race-start');
  });

  // Yarışı bitir
  socket.on('race-finish', data => {
    const code = socket.data.room;

    if (!code || !rooms.has(code)) return;
    if (raceWinners.has(code)) return;

    raceWinners.set(code, socket.id);

    io.to(code).emit('race-winner', {
      id: socket.id,
      name: String(data?.name || 'Bir oyuncu').slice(0, 32),
      reward: 500
    });
  });

  // Çevrim içi odada ortak bölge geçişi isteği
  socket.on('request-room-travel', (data, acknowledge) => {
    const reply = typeof acknowledge === 'function' ? acknowledge : () => {};
    const code = socket.data.room;
    const room = code && rooms.get(code);
    const allowedDestinations = new Set(['backrooms', 'city', 'race', 'parking']);

    if (!room || !room.has(socket.id)) {
      reply({ ok: false, error: 'not-in-room' });
      return;
    }

    const destination = String(data?.destination || '');
    const requestId = String(data?.id || '').slice(0, 100);
    if (!allowedDestinations.has(destination) || !requestId) {
      reply({ ok: false, error: 'invalid-request' });
      return;
    }

    if (pendingRoomTravels.has(code)) {
      reply({ ok: false, error: 'vote-already-active' });
      return;
    }

    const request = {
      id: requestId,
      destination,
      from: socket.id,
      name: String(data?.name || 'Bir oyuncu').slice(0, 32),
      votes: new Map([[socket.id, true]]),
      timer: null,
      check: null
    };

    pendingRoomTravels.set(code, request);
    reply({ ok: true, requestId });

    const approveIfEveryoneAccepted = () => {
      const currentRoom = rooms.get(code);
      if (!currentRoom || pendingRoomTravels.get(code) !== request) return;

      const yes = [...request.votes.values()].filter(Boolean).length;
      const no = [...request.votes.values()].filter(value => value === false).length;
      io.to(code).emit('room-travel-vote-update', {
        requestId: request.id, yes, no, total: currentRoom.size
      });

      if (no > 0) {
        clearTimeout(request.timer);
        pendingRoomTravels.delete(code);
        io.to(code).emit('room-travel-rejected', { requestId: request.id });
        return;
      }

      if (yes === currentRoom.size) {
        clearTimeout(request.timer);
        pendingRoomTravels.delete(code);
        io.to(code).emit('room-travel-approved', {
          requestId: request.id,
          destination: request.destination
        });
      }
    };

    request.check = approveIfEveryoneAccepted;

    if (room.size === 1) {
      approveIfEveryoneAccepted();
      return;
    }

    socket.to(code).emit('room-travel-request', {
      id: request.id,
      destination: request.destination,
      name: request.name,
      from: socket.id
    });

    request.timer = setTimeout(() => {
      if (pendingRoomTravels.get(code) !== request) return;
      pendingRoomTravels.delete(code);
      io.to(code).emit('room-travel-rejected', {
        requestId: request.id, reason: 'timeout'
      });
    }, 30000);
  });

  // Davet alan oyuncunun EVET / HAYIR oyu
  socket.on('vote-room-travel', data => {
    const code = socket.data.room;
    const room = code && rooms.get(code);
    const request = code && pendingRoomTravels.get(code);

    if (!room || !request || request.id !== String(data?.requestId || '')) return;
    if (!room.has(socket.id) || socket.id === request.from) return;

    request.votes.set(socket.id, data?.yes === true);
    if (request.check) request.check();
  });

  // Sosyal profil: ad yalnızca güvenli metin olarak tutulur.
  socket.on('profile-update', data => {
    const code = socket.data.room;
    const room = code && rooms.get(code);
    const player = room && room.get(socket.id);
    if (!player) return;
    const name = String(data?.name || 'Oyuncu').replace(/[<>\\]/g, '').trim().slice(0, 18) || 'Oyuncu';
    player.name = name;
    io.to(code).emit('profile-update', { id: socket.id, name });
    socket.to(code).emit('state', player);
  });

  // Oda sohbeti: oda üyeleriyle sınırlı, kısa ve hız sınırlandırmalı.
  socket.data.lastChatAt = 0;
  socket.on('room-chat', data => {
    const code = socket.data.room;
    const room = code && rooms.get(code);
    const player = room && room.get(socket.id);
    if (!player) return;
    const now = Date.now();
    if (now - socket.data.lastChatAt < 700) return;
    socket.data.lastChatAt = now;
    const message = String(data?.message || '').replace(/[<>]/g, '').trim().slice(0, 180);
    if (!message) return;
    io.to(code).emit('room-chat', { id: socket.id, name: player.name || 'Oyuncu', message, at: now });
  });

  // Araç hareket bilgileri
  socket.on('drive-state', state => {
    const code = socket.data.room;

    if (!code || !rooms.has(code)) return;

    const room = rooms.get(code);
    const player = room.get(socket.id);

    if (!player) return;

    for (const key of ['x', 'y', 'z', 'rot']) {
      const number = Number(state?.[key]);

      if (Number.isFinite(number)) {
        player[key] = Math.max(
          -10000,
          Math.min(10000, number)
        );
      }
    }

    if (typeof state?.vehicle === 'string') {
      player.vehicle = state.vehicle.slice(0, 40);
    }
    if (typeof state?.name === 'string') {
      player.name = state.name.replace(/[<>\\]/g, '').trim().slice(0, 18) || 'Oyuncu';
    }

    socket.to(code).emit('state', player);
  });

  // Oyuncu ayrıldı
  socket.on('disconnect', () => {
    const code = socket.data.room;

    if (!code || !rooms.has(code)) return;

    const room = rooms.get(code);
    const travel = pendingRoomTravels.get(code);

    room.delete(socket.id);

    if (travel) {
      if (travel.from === socket.id) {
        clearTimeout(travel.timer);
        pendingRoomTravels.delete(code);
        io.to(code).emit('room-travel-rejected', {
          requestId: travel.id, reason: 'requester-left'
        });
      } else if (travel.check) {
        travel.votes.delete(socket.id);
        travel.check();
      }
    }

    socket.to(code).emit('player-left', socket.id);

    if (room.size === 0) {
      if (travel) clearTimeout(travel.timer);
      pendingRoomTravels.delete(code);
      rooms.delete(code);
      raceWinners.delete(code);
    }
  });
});

const port = process.env.PORT || 3000;

server.listen(port, '0.0.0.0', () => {
  console.log('Server listening on ' + port);
});
