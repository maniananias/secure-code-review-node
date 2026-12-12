'use strict';

/**
 * Versão corrigida da API. Cada correção referencia o ID da falha
 * equivalente em src/vulnerable/app.js.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, scryptSync, timingSafeEqual } = require('node:crypto');
const { createDb } = require('../shared/db');
const { readJson, send, createSessions } = require('../shared/http');

const FILES_DIR = path.join(__dirname, '..', '..', 'files');
const MAX_LOGIN_ATTEMPTS = 5;

// Cabeçalhos aplicados a todas as respostas (defesa em profundidade)
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; style-src 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

// CORREÇÃO VULN-05: scrypt (lento por design) com salt aleatório por usuário
function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, stored) {
  const [scheme, salt, hash] = stored.split('$');
  if (scheme !== 'scrypt' || !salt || !hash) return false;
  const candidate = scryptSync(password, salt, 64);
  // Comparação em tempo constante, para não vazar informação por tempo de resposta
  return timingSafeEqual(candidate, Buffer.from(hash, 'hex'));
}

// CORREÇÃO VULN-04: escape dos caracteres especiais do HTML
const escapeHtml = (s) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const USERNAME_RE = /^[a-z0-9_]{3,30}$/i;
const FILENAME_RE = /^[\w-]+\.txt$/;

function createApp() {
  const db = createDb(hashPassword);
  const sessions = createSessions();
  const failedLogins = new Map();

  const reply = (res, status, body) => send(res, status, body, SECURITY_HEADERS);

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const route = `${req.method} ${url.pathname}`;

    try {
      if (route === 'POST /register') {
        const { username, password } = await readJson(req);
        // CORREÇÃO VULN-05: validação de entrada e política mínima de senha
        if (typeof username !== 'string' || !USERNAME_RE.test(username)) {
          return reply(res, 400, { error: 'Usuário inválido (3 a 30 letras, números ou _)' });
        }
        if (typeof password !== 'string' || password.length < 10) {
          return reply(res, 400, { error: 'A senha precisa ter pelo menos 10 caracteres' });
        }
        const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
        if (exists) return reply(res, 409, { error: 'Usuário já existe' });
        db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, hashPassword(password));
        return reply(res, 201, { message: 'Usuário criado' });
      }

      if (route === 'POST /login') {
        const { username, password } = await readJson(req);
        if (typeof username !== 'string' || typeof password !== 'string') {
          return reply(res, 400, { error: 'Informe usuário e senha' });
        }
        // CORREÇÃO VULN-07: bloqueio após tentativas seguidas sem sucesso
        if ((failedLogins.get(username) ?? 0) >= MAX_LOGIN_ATTEMPTS) {
          return reply(res, 429, { error: 'Muitas tentativas. Tente novamente mais tarde.' });
        }
        // CORREÇÃO VULN-01: consulta parametrizada; a entrada nunca vira SQL
        const user = db.prepare('SELECT id, username, role, password_hash FROM users WHERE username = ?').get(username);
        if (!user || !verifyPassword(password, user.password_hash)) {
          failedLogins.set(username, (failedLogins.get(username) ?? 0) + 1);
          // Mensagem genérica: não revela se o usuário existe
          return reply(res, 401, { error: 'Usuário ou senha inválidos' });
        }
        failedLogins.delete(username);
        return reply(res, 200, {
          token: sessions.create(user.id),
          user: { id: user.id, username: user.username, role: user.role },
        });
      }

      const noteMatch = url.pathname.match(/^\/notes\/(\d+)$/);
      if (req.method === 'GET' && noteMatch) {
        const userId = sessions.userIdFrom(req);
        if (!userId) return reply(res, 401, { error: 'Não autenticado' });
        // CORREÇÃO VULN-03: o dono da nota faz parte da consulta.
        // Resposta 404 (e não 403) para não confirmar que a nota existe.
        const note = db
          .prepare('SELECT id, title, body, is_public FROM notes WHERE id = ? AND owner_id = ?')
          .get(Number(noteMatch[1]), userId);
        if (!note) return reply(res, 404, { error: 'Nota não encontrada' });
        return reply(res, 200, note);
      }

      if (route === 'GET /search') {
        const q = (url.searchParams.get('q') ?? '').slice(0, 100);
        // CORREÇÃO VULN-02: parâmetro vinculado (bind), inclusive no LIKE
        const rows = db
          .prepare("SELECT id, title FROM notes WHERE is_public = 1 AND title LIKE '%' || ? || '%'")
          .all(q);
        return reply(res, 200, rows);
      }

      if (route === 'GET /greet') {
        const name = url.searchParams.get('name') ?? 'visitante';
        return reply(res, 200, `<!doctype html><h1>Olá, ${escapeHtml(name)}!</h1>`);
      }

      if (route === 'GET /files') {
        const name = url.searchParams.get('name') ?? '';
        // CORREÇÃO VULN-06: lista de nomes permitidos + verificação do caminho final
        if (!FILENAME_RE.test(name)) return reply(res, 400, { error: 'Nome de arquivo inválido' });
        const fullPath = path.resolve(FILES_DIR, name);
        if (!fullPath.startsWith(FILES_DIR + path.sep) || !fs.existsSync(fullPath)) {
          return reply(res, 404, { error: 'Arquivo não encontrado' });
        }
        return reply(res, 200, { name, content: fs.readFileSync(fullPath, 'utf8') });
      }

      return reply(res, 404, { error: 'Rota não encontrada' });
    } catch (err) {
      // CORREÇÃO VULN-08: detalhe fica no log do servidor; o cliente recebe mensagem genérica
      if (!err.status) console.error(err);
      const status = err.status ?? 500;
      return reply(res, status, { error: status === 500 ? 'Erro interno' : err.message });
    }
  });
}

module.exports = { createApp, hashPassword, verifyPassword, escapeHtml };
