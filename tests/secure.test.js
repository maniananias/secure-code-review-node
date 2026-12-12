'use strict';

/**
 * Testes de regressão de segurança: os MESMOS ataques do arquivo
 * vulnerable.test.js precisam ser bloqueados pela versão CORRIGIDA,
 * e as funcionalidades normais precisam continuar funcionando.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp, hashPassword, verifyPassword, escapeHtml } = require('../src/secure/app');
const { startServer } = require('./helpers');

const UNION_PAYLOAD = "x' UNION SELECT username, password_hash FROM users--";

describe('Versão corrigida — ataques bloqueados', () => {
  let api;
  before(async () => (api = await startServer(createApp)));
  after(() => api.close());

  it('VULN-01 login com SQL Injection é recusado', async () => {
    const res = await api.request('POST', '/login', { body: { username: "admin'--", password: 'errada' } });
    assert.equal(res.status, 401);
    assert.equal(res.json.token, undefined);
  });

  it('VULN-02 UNION na busca é tratado como texto comum', async () => {
    const res = await api.request('GET', `/search?q=${encodeURIComponent(UNION_PAYLOAD)}`);
    assert.equal(res.status, 200);
    assert.deepEqual(res.json, []);
  });

  it('VULN-03 Alice não acessa a nota do Bob (404), mas acessa a própria', async () => {
    const token = await api.login('alice', 'alice-senha-forte');
    const other = await api.request('GET', '/notes/4', { token });
    assert.equal(other.status, 404);

    const own = await api.request('GET', '/notes/2', { token });
    assert.equal(own.status, 200);
    assert.equal(own.json.title, 'Lista de compras');
  });

  it('VULN-04 script injetado é escapado e a CSP é enviada', async () => {
    const payload = '<script>alert(document.cookie)</script>';
    const res = await api.request('GET', `/greet?name=${encodeURIComponent(payload)}`);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes('<script>'));
    assert.ok(res.text.includes('&lt;script&gt;'));
    assert.match(res.headers.get('content-security-policy'), /default-src 'none'/);
  });

  it('VULN-05 senha fraca é recusada no cadastro', async () => {
    const weak = await api.request('POST', '/register', { body: { username: 'fraco', password: '1' } });
    assert.equal(weak.status, 400);

    const ok = await api.request('POST', '/register', { body: { username: 'gabriel', password: 'uma-senha-longa' } });
    assert.equal(ok.status, 201);
    assert.ok(await api.login('gabriel', 'uma-senha-longa'));
  });

  it('VULN-06 Path Traversal é bloqueado; arquivo permitido continua acessível', async () => {
    for (const name of ['../package.json', '..\\package.json', '/etc/passwd', 'manual.txt/../../package.json']) {
      const res = await api.request('GET', `/files?name=${encodeURIComponent(name)}`);
      assert.equal(res.status, 400, `deveria bloquear: ${name}`);
    }
    const ok = await api.request('GET', '/files?name=manual.txt');
    assert.equal(ok.status, 200);
    assert.match(ok.json.content, /Manual do usuário/);
  });

  it('VULN-07 conta é bloqueada após 5 tentativas erradas', async () => {
    for (let i = 0; i < 5; i++) {
      const res = await api.request('POST', '/login', { body: { username: 'bob', password: `chute-${i}` } });
      assert.equal(res.status, 401);
    }
    const blocked = await api.request('POST', '/login', { body: { username: 'bob', password: 'bob-senha-forte' } });
    assert.equal(blocked.status, 429, 'até a senha correta é bloqueada durante o bloqueio');
  });

  it('VULN-08 erros não expõem detalhes internos', async () => {
    const quote = await api.request('GET', `/search?q=${encodeURIComponent("'")}`);
    assert.equal(quote.status, 200); // a aspa agora é só texto

    const badJson = await api.raw('POST', '/login', '{"username": ');
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error, 'JSON inválido');
    assert.equal(badJson.json.stack, undefined);
  });

  it('mensagem de login não revela se o usuário existe', async () => {
    const naoExiste = await api.request('POST', '/login', { body: { username: 'ninguem', password: 'x' } });
    const senhaErrada = await api.request('POST', '/login', { body: { username: 'admin', password: 'x' } });
    assert.equal(naoExiste.json.error, senhaErrada.json.error);
  });

  it('busca normal continua funcionando', async () => {
    const res = await api.request('GET', '/search?q=Receita');
    assert.deepEqual(res.json.map((r) => r.title), ['Receita de bolo']);
  });

  it('cabeçalhos de segurança presentes em todas as respostas', async () => {
    const res = await api.request('GET', '/search?q=');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });
});

describe('Funções de segurança (unitário)', () => {
  it('hash de senha usa salt: mesma senha gera hashes diferentes', () => {
    const a = hashPassword('mesma-senha');
    const b = hashPassword('mesma-senha');
    assert.notEqual(a, b);
    assert.match(a, /^scrypt\$[a-f0-9]{32}\$[a-f0-9]{128}$/);
  });

  it('verificação aceita a senha certa e recusa a errada', () => {
    const stored = hashPassword('senha-correta');
    assert.equal(verifyPassword('senha-correta', stored), true);
    assert.equal(verifyPassword('senha-errada', stored), false);
    assert.equal(verifyPassword('x', 'md5$formato$invalido'), false);
  });

  it('escapeHtml neutraliza todos os caracteres especiais', () => {
    assert.equal(escapeHtml(`<a href="x" onclick='y'>&</a>`), '&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;&lt;/a&gt;');
  });
});
