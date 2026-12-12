'use strict';

// Uso: node src/server.js vulnerable|secure [porta]
const version = process.argv[2];
if (!['vulnerable', 'secure'].includes(version)) {
  console.error('Uso: node src/server.js vulnerable|secure [porta]');
  process.exit(1);
}
const port = Number(process.argv[3] ?? (version === 'vulnerable' ? 3001 : 3002));
const { createApp } = require(`./${version}/app`);

// Escuta só em 127.0.0.1: a versão vulnerável nunca deve ficar exposta na rede
createApp().listen(port, '127.0.0.1', () => {
  console.log(`API ${version} em http://127.0.0.1:${port}`);
});
