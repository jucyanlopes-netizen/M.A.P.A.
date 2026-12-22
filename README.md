# M.A.P.A. — Modelo de Avaliação Postural Analítica

**Ferramenta de avaliação postural e de movimento, criada por um personal trainer para seus pacientes — do questionário ao diagnóstico provável, com a ficha criptografada de ponta a ponta.**

🔗 **Usar a ferramenta (pacientes, sem cadastro):** https://mapa-cyan.netlify.app/
🌐 Link reserva: https://jucyanlopes-netizen.github.io/M.A.P.A./

> Criado por **Cyan Lopes** — personal trainer, especialista em Diagnóstico de Movimento e Biomecânica aplicada à Performance sem DOR — [@cyanlopes](https://instagram.com/cyanlopes) · Sousa, PB.

---

## O problema que o M.A.P.A. resolve

Quem sente dor nas costas, no joelho ou no pescoço raramente consegue explicar onde dói, há quanto tempo e o que piora — e o profissional, sem uma coleta estruturada, avalia no escuro.

O M.A.P.A. organiza essa coleta antes da consulta: o paciente responde em casa, no celular, e o profissional recebe uma ficha completa para avaliar junto com uma análise automática — e emitir o diagnóstico provável.

## O que o paciente faz

1. **Conta sua história** — onde dói, há quanto tempo, o que piora e o que alivia, cirurgias, lesões e remédios.
2. **Fotografa a própria postura** — frente, costas e lado, com guia de como fotografar. Quem não quer enviar foto marca direto no **modelo anatômico** (frente e costas) do quadro da ferramenta.
3. **Marca a dor direto nas fotos ou no modelo** — alfinete para o ponto exato da dor e pincel em mapa de calor para a área, com tamanho e transparência ajustáveis na barra da própria imagem.
4. **Responde sobre corpo, mente e rotina** — sono, estresse, medo de se movimentar e padrões posturais do dia a dia (trabalho sentado, telas, treino).
5. **Envia a ficha criptografada** — a ficha sai do celular dele já cifrada e fica guardada cifrada no banco por até 30 dias. Ele só precisa mandar o **código de 10 caracteres** pelo WhatsApp: é só com ele que o profissional abre a ficha.

## O que o profissional recebe

- A ficha completa, com respostas, fotos marcadas e o mapa de calor da dor.
- **Análise automática** — sintomas, padrões associados, hipóteses de causa na cadeia cinética (quadril, joelho, tornozelo, coluna cervical e lombar), sinais de alerta e uma **Biblioteca de Evidências** com referências que o profissional deposita.
- Espaço para revisão clínica e emissão do **diagnóstico provável em PDF (laudo)**.

## Por que é diferente

- **Privacidade por arquitetura, não por promessa:** a ficha é cifrada no celular do paciente antes de ser guardada, e o banco só recebe o envelope cifrado — nunca vê respostas, nomes ou fotos em texto legível. Ninguém lista fichas: a leitura é só pelo código exato de 10 caracteres.
- **Painel do profissional com login:** acesso por e-mail e senha (Supabase Auth), com botão "Cadastre-se como profissional" no próprio painel. Após 3 tentativas erradas a conta é bloqueada por 15 minutos, e a sessão é única — um novo login encerra a sessão anterior. O cadastro é público desde a v5.2: qualquer pessoa pode criar uma conta, mas a conta só dá acesso ao painel e à busca por código — a ficha só abre com o código de 10 caracteres do paciente.
- **Criptografia de ponta a ponta:** a ficha é cifrada no celular do paciente com **AES-GCM 256**, com a chave derivada do próprio **código de 10 caracteres** que o paciente envia (PBKDF2, 600.000 iterações). O código é a única chave: quem tem os 10 caracteres (e o login do profissional) abre a ficha. Não há chave privada nem arquivo `.pem` — o código da ficha começa com `MAPA3.`.
- **LGPD levada a sério:** dados de saúde são sensíveis (art. 11). Consentimento explícito, finalidade única, direito à exclusão e política de privacidade em `PRIVACIDADE.md`.
- **Funciona sem instalar nada:** site estático, abre no navegador do celular, sem cadastro.

## Segurança

- O **código de 10 caracteres é a única chave** da ficha: ele cifra (no envio) e abre (no painel). Quem tem os 10 caracteres — e o login do profissional, para buscar no banco — abre a ficha. Envie o código **só no privado do paciente, nunca em grupo**.
- Não há chave privada nem arquivo `.pem`: a versão atual (v5, código `MAPA3.`) derivou a chave do próprio código (PBKDF2 + AES-GCM). Fichas antigas `MAPA2` não abrem mais.
- Sem chamadas externas, exceto a API do próprio banco (Supabase, região São Paulo): jsPDF hospedado localmente, sem Google Fonts ou CDN, com CSP `default-src 'self'` e `connect-src` restrito ao domínio do projeto Supabase.
- **Nunca** poste ficha de paciente em Issue, PR ou comentário — veja `SECURITY.md`.
- O banco (Supabase, plano gratuito) guarda só o envelope cifrado, por até 30 dias, com expiração e limpeza periódica. A chave `anon` do Supabase é pública por desenho — ela só permite guardar uma ficha cifrada e buscar por código exato; ela não abre nenhuma ficha.

## Tecnologias

- HTML + CSS + JavaScript puro (sem framework, sem build)
- **WebCrypto API** — PBKDF2 (600.000 iterações) + AES-GCM 256, tudo no navegador
- **Supabase** (Postgres + Auth, plano gratuito) — banco de fichas cifradas, login do profissional, bloqueio após 3 falhas e sessão única
- **jsPDF 2.5.1** hospedado localmente (`vendor/`) para o laudo em PDF
- Hospedagem estática: **Netlify** (principal) e **GitHub Pages** (reserva), com HTTPS

## Estrutura do projeto

```
index.html                  — página (paciente + painel do profissional)
mapa.js                     — lógica da ferramenta, marcações e criptografia
vendor/jspdf.umd.min.js     — jsPDF 2.5.1, hospedado localmente
PRIVACIDADE.md              — política de privacidade (LGPD)
SECURITY.md                 — como reportar vulnerabilidades
```

## Como rodar localmente

Basta abrir o `index.html` no navegador — não precisa de servidor, instalação ou cadastro.

---

*O M.A.P.A. é uma ferramenta de apoio à avaliação profissional. O diagnóstico provável emitido é uma hipótese clínica a ser confirmada pelo profissional — não substitui a avaliação presencial.*
