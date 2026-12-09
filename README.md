# M.A.P.A. — Método de Avaliação Postural e do Movimento

Ferramenta de coleta de dados para avaliação de movimento e postura — Cyan Lopes (@cyanlopes).

**Link público (pacientes, sem cadastro):** https://jucyanlopes-netizen.github.io/M.A.P.A./

## Segurança

- A ficha é **criptografada no navegador do paciente** (AES-GCM 256 + RSA-OAEP 2048) antes de virar código/arquivo (`MAPA2.…`). Só a chave pública está neste repositório.
- A **chave privada nunca está aqui, nem no site** — fica offline com o profissional.
- Impressão digital SHA-256 da chave pública (SPKI): `831940662e42accad53b7c422b44e5ae01d72ab1e54c2a3fa3684652eeb1bdc4`
- Sem servidor, sem banco de dados, sem analytics e sem chamadas externas (jsPDF local, sem Google Fonts/CDN, CSP `default-src 'self'`).
- **Nunca** poste ficha de paciente em Issue, PR ou comentário — veja `SECURITY.md`. Privacidade em `PRIVACIDADE.md`.

## Arquivos

- `index.html` — página (paciente + painel do profissional)
- `mapa.js` — lógica da ferramenta
- `vendor/jspdf.umd.min.js` — jsPDF 2.5.1, hospedado localmente
