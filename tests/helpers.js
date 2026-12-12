'use strict';

/** Sobe a API em uma porta livre e devolve funções auxiliares de requisição. */
async function startServer(createApp) {
  const server = createApp();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  async function request(method, path, { body, token } = {}) {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(base + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* resposta HTML */
    }
    return { status: res.status, headers: res.headers, text, json };
  }

  /** Envia um corpo bruto (ex.: JSON malformado). */
  async function raw(method, path, rawBody) {
    const res = await fetch(base + path, { method, headers: { 'Content-Type': 'application/json' }, body: rawBody });
    const text = await res.text();
    return { status: res.status, text, json: JSON.parse(text) };
  }

  async function login(username, password) {
    const res = await request('POST', '/login', { body: { username, password } });
    return res.json?.token;
  }

  return {
    request,
    raw,
    login,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

module.exports = { startServer };
