'use strict';

const { DatabaseSync } = require('node:sqlite');

/**
 * Cria um banco SQLite em memória com usuários e notas de exemplo.
 * @param {(password: string) => string} hashPassword função de hash de cada versão da API
 */
function createDb(hashPassword) {
  const db = new DatabaseSync(':memory:');

  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user'
    );
    CREATE TABLE notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      is_public INTEGER NOT NULL DEFAULT 0
    );
  `);

  const addUser = db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)');
  addUser.run('admin', hashPassword('admin123'), 'admin');
  addUser.run('alice', hashPassword('alice-senha-forte'), 'user');
  addUser.run('bob', hashPassword('bob-senha-forte'), 'user');

  const addNote = db.prepare('INSERT INTO notes (owner_id, title, body, is_public) VALUES (?, ?, ?, ?)');
  addNote.run(1, 'Senha do servidor', 'root / S3nh@-do-servidor', 0);
  addNote.run(2, 'Lista de compras', 'café, pão, leite', 0);
  addNote.run(2, 'Dicas de segurança', 'Use senhas longas e únicas.', 1);
  addNote.run(3, 'Diário do Bob', 'Conteúdo particular do Bob.', 0);
  addNote.run(3, 'Receita de bolo', 'Farinha, ovos, açúcar.', 1);

  return db;
}

module.exports = { createDb };
