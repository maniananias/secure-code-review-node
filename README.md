# Secure Code Review — Node.js

[![CI](https://github.com/maniananias/secure-code-review-node/actions/workflows/ci.yml/badge.svg)](https://github.com/maniananias/secure-code-review-node/actions/workflows/ci.yml)
![Node.js](https://img.shields.io/badge/Node.js-22+-339933?logo=nodedotjs&logoColor=white)
![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%202021-000000?logo=owasp&logoColor=white)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias-0-brightgreen)

A **mesma API** de notas escrita em duas versões:

- [`src/vulnerable/`](src/vulnerable/app.js): com 8 falhas de segurança comuns, cada uma marcada no código
- [`src/secure/`](src/secure/app.js): com as correções, cada uma referenciando a falha que resolve

Os testes executam **os mesmos ataques** contra as duas versões. Na vulnerável, provam que o ataque funciona; na corrigida, provam que ele é bloqueado e que as funcionalidades normais continuam funcionando.

> Projeto complementar ao [appsec-tests-juice-shop](https://github.com/maniananias/appsec-tests-juice-shop): lá o foco é **encontrar** vulnerabilidades; aqui é **corrigir** e impedir que elas voltem.

## Falhas e correções

| ID | Falha | OWASP 2021 | Correção aplicada |
|---|---|---|---|
| VULN-01 | SQL Injection no login | A03 Injection | Consulta parametrizada |
| VULN-02 | SQL Injection (UNION) na busca | A03 Injection | Parâmetro vinculado também no `LIKE` |
| VULN-03 | IDOR: ler notas de outros usuários | A01 Broken Access Control | Dono da nota na própria consulta; 404 em vez de 403 |
| VULN-04 | XSS refletido | A03 Injection | Escape de HTML + Content-Security-Policy |
| VULN-05 | MD5 sem salt e sem política de senha | A02 Cryptographic Failures | scrypt com salt por usuário, comparação em tempo constante, senha mínima |
| VULN-06 | Path Traversal no download | A01 Broken Access Control | Lista de nomes permitidos + verificação do caminho final |
| VULN-07 | Login sem limite de tentativas | A07 Identification and Authentication Failures | Bloqueio após 5 erros + mensagem genérica |
| VULN-08 | Erro interno (SQL, stack trace) exposto | A05 Security Misconfiguration | Mensagem genérica ao cliente; detalhe só no log |

Extras da versão corrigida: cabeçalhos de segurança em todas as respostas (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), validação de entrada e limite de tamanho do corpo da requisição.

## Antes e depois

**VULN-01: SQL Injection no login**

```js
// ❌ Vulnerável: "admin'--" comenta a verificação de senha
const sql = `SELECT ... WHERE username = '${username}' AND password_hash = '${md5(password)}'`;
db.prepare(sql).get();

// ✅ Corrigido: a entrada é enviada como dado, nunca como parte do SQL
db.prepare('SELECT ... FROM users WHERE username = ?').get(username);
```

**VULN-03: IDOR**

```js
// ❌ Vulnerável: confere o login, mas não o dono
db.prepare('SELECT * FROM notes WHERE id = ?').get(id);

// ✅ Corrigido: só encontra a nota se ela for do usuário logado
db.prepare('SELECT ... FROM notes WHERE id = ? AND owner_id = ?').get(id, userId);
```

**VULN-06: Path Traversal**

```js
// ❌ Vulnerável: "../package.json" sai da pasta de arquivos
fs.readFileSync(path.join(FILES_DIR, name));

// ✅ Corrigido: nome validado e caminho final conferido
if (!/^[\w-]+\.txt$/.test(name)) return 400;
const fullPath = path.resolve(FILES_DIR, name);
if (!fullPath.startsWith(FILES_DIR + path.sep)) return 404;
```

## Testes

```text
✔ Versão vulnerável — ataques funcionam (8 testes)
✔ Versão corrigida — ataques bloqueados (11 testes)
✔ Funções de segurança — unitário (3 testes)
22 testes · 0 falhas
```

Usam apenas o executor nativo do Node.js (`node:test`), sem dependências.

## Análise estática (SAST)

A cada push, o **Semgrep** analisa o código com três conjuntos de regras: as públicas *OWASP Top 10* e *JavaScript*, e as **regras próprias do projeto** em [`.semgrep/regras-projeto.yml`](.semgrep/regras-projeto.yml). O resumo de cada execução mostra os achados por versão, e os alertas vão para a aba **Security → Code scanning**.

**O que aconteceu na prática:** as regras públicas não encontraram **nenhum** problema, nem na versão vulnerável. O código usa o módulo nativo `node:sqlite`, que essas regras não reconhecem, então a SQL Injection passou despercebida. Para cobrir essa lacuna, foram escritas 5 regras específicas:

| Regra | Detecta | Falha |
|---|---|---|
| `sql-concatenado-em-prepare` | Template string com `${...}` passada para `db.prepare()` | VULN-01, 02 |
| `md5-para-senha` | `createHash('md5')` | VULN-05 |
| `leitura-de-arquivo-com-path-join` | `fs.readFileSync(path.join(...))` | VULN-06 |
| `html-com-interpolacao-sem-escape` | HTML com `${...}` sem `escapeHtml()` | VULN-04 |
| `stack-trace-na-resposta` | `stack: err.stack` no corpo da resposta | VULN-08 |

Com elas, a versão vulnerável passa a ter achados e a corrigida continua com zero. O IDOR (VULN-03) e a falta de limite de tentativas (VULN-07) são falhas de **lógica**, e nenhuma ferramenta de SAST as pega: só os testes direcionados. A lição é que ferramenta automática complementa, mas não substitui, revisão de código e testes de segurança.

## Como executar

Requisito: Node.js 22.5 ou superior. Não há dependências para instalar.

```bash
git clone https://github.com/maniananias/secure-code-review-node.git
cd secure-code-review-node

npm test                   # todos os testes
npm run start:vulnerable   # API vulnerável em http://127.0.0.1:3001
npm run start:secure       # API corrigida em http://127.0.0.1:3002
```

Usuários de exemplo: `alice` / `alice-senha-forte`, `bob` / `bob-senha-forte`.

> ⚠️ A versão vulnerável escuta apenas em `127.0.0.1`. Não a exponha na rede nem use este código em produção.

## Estrutura

```text
├── src/
│   ├── vulnerable/app.js   # API com as falhas (VULN-01 a 08)
│   ├── secure/app.js       # API corrigida
│   ├── shared/             # Banco SQLite em memória e utilitários HTTP
│   └── server.js           # Sobe uma das versões
├── tests/
│   ├── vulnerable.test.js  # Provas de conceito dos ataques
│   └── secure.test.js      # Regressão de segurança + funcionalidade
├── files/                  # Arquivos públicos da rota /files
└── .github/workflows/ci.yml  # Testes (Node 22 e 24) + Semgrep
```

## Autor

**Gabriel Mani Ananias** — Bacharel em Ciência da Computação (UNIP)
