'use strict';

/**
 * ⚠️ VERSÃO PROPOSITALMENTE VULNERÁVEL — apenas para estudo.
 * Cada falha está marcada com o ID usado no README e nos testes.
 * Nunca use este código em produção.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { createDb } = require('../shared/db');
const { readJson, send, createSessions } = require('../shared/http');

const FILES_DIR = path.join(__dirname, '..', '..', 'files');

// VULN-05: MD5 sem salt — rápido de calcular e fácil de quebrar com dicionário
const md5 = (s) => createHash('md5').update(s).digest('hex');

function createApp() {
  const db = createDb(md5);
  const sessions = createSessions();

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const route = `${req.method} ${url.pathname}`;

    try {
      if (route === 'POST /register') {
        const { username, password } = await readJson(req);
        // VULN-05: sem política de senha e com hash fraco
        db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, md5(password));
        return send(res, 201, { message: 'Usuário criado' });
      }

      if (route === 'POST /login') {
        const { username = '', password = '' } = await readJson(req);
        // VULN-01: SQL Injection — entrada do usuário concatenada na consulta
        const sql = `SELECT id, username, role FROM users
                     WHERE username = '${username}' AND password_hash = '${md5(password)}'`;
        const user = db.prepare(sql).get();
        // VULN-07: sem limite de tentativas (força bruta liberada)
        if (!user) return send(res, 401, { error: `Senha incorreta para o usuário ${username}` });
        return send(res, 200, { token: sessions.create(user.id), user });
      }

      const noteMatch = url.pathname.match(/^\/notes\/(\d+)$/);
      if (req.method === 'GET' && noteMatch) {
        const userId = sessions.userIdFrom(req);
        if (!userId) return send(res, 401, { error: 'Não autenticado' });
        // VULN-03: IDOR — verifica login, mas não se a nota pertence ao usuário
        const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(Number(noteMatch[1]));
        if (!note) return send(res, 404, { error: 'Nota não encontrada' });
        return send(res, 200, note);
      }

      if (route === 'GET /search') {
        const q = url.searchParams.get('q') ?? '';
        // VULN-02: SQL Injection (UNION) na busca pública
        const sql = `SELECT id, title FROM notes WHERE is_public = 1 AND title LIKE '%${q}%'`;
        return send(res, 200, db.prepare(sql).all());
      }

      if (route === 'GET /greet') {
        const name = url.searchParams.get('name') ?? 'visitante';
        // VULN-04: XSS refletido — parâmetro inserido no HTML sem escape
        return send(res, 200, `<!doctype html><h1>Olá, ${name}!</h1>`);
      }

      if (route === 'GET /files') {
        const name = url.searchParams.get('name') ?? '';
        // VULN-06: Path Traversal — "../" permite sair da pasta de arquivos
        const content = fs.readFileSync(path.join(FILES_DIR, name), 'utf8');
        return send(res, 200, { name, content });
      }

      return send(res, 404, { error: 'Rota não encontrada' });
    } catch (err) {
      // VULN-08: mensagem de erro interna (SQL, caminhos do servidor) devolvida ao cliente
      return send(res, err.status ?? 500, { error: err.message, stack: err.stack });
    }
  });
}

module.exports = { createApp };
