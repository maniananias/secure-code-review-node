'use strict';

const { randomBytes } = require('node:crypto');

/** Lê o corpo da requisição como JSON (limite de 10 KB). */
function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 10_000) {
        reject(Object.assign(new Error('Corpo muito grande'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('JSON inválido'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function send(res, status, body, headers = {}) {
  const isString = typeof body === 'string';
  res.writeHead(status, {
    'Content-Type': isString ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8',
    ...headers,
  });
  res.end(isString ? body : JSON.stringify(body));
}

/** Sessões em memória: token aleatório → id do usuário. */
function createSessions() {
  const sessions = new Map();
  return {
    create(userId) {
      const token = randomBytes(24).toString('hex');
      sessions.set(token, userId);
      return token;
    },
    userIdFrom(req) {
      const auth = req.headers.authorization ?? '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      return sessions.get(token) ?? null;
    },
  };
}

module.exports = { readJson, send, createSessions };
