# Segurança — M.A.P.A.

## Nunca poste dados de pacientes aqui

**Nunca** abra uma Issue, Pull Request, Discussão ou comentário com ficha de paciente, código de 10 caracteres, código completo (MAPA3.…), arquivo `.mapa`, foto, nome, WhatsApp ou qualquer dado de saúde. Issues deste repositório são públicas.

## Como reportar uma falha de segurança

Fale direto com o profissional (Cyan Lopes, @cyanlopes) pelo WhatsApp, em privado. Descreva a falha sem anexar nenhuma ficha de paciente.

## Modelo de segurança

- O código deste repositório é público; os **dados nunca entram no repositório**.
- A ficha é criptografada no navegador do paciente (PBKDF2 + AES-GCM, código MAPA3) antes de virar arquivo/código. A chave é derivada do **código de 10 caracteres** que o paciente envia: ele é a única chave — quem tem os 10 caracteres (e o login do profissional) abre a ficha. Não há chave privada nem arquivo `.pem` (fichas antigas MAPA2 não abrem mais).
- O site não tem analytics nem chamadas externas, exceto a API do próprio banco (Supabase): CSP `default-src 'self'` com `connect-src` restrito ao domínio do projeto, jsPDF hospedado localmente, sem Google Fonts/CDN. O banco guarda só o envelope cifrado (MAPA3) por até 30 dias; a leitura é só pelo código exato de 10 caracteres, com login do profissional.
- O cadastro do profissional é público desde a v5.2 (botão "Cadastre-se como profissional" no painel; decisão do usuário): qualquer pessoa pode criar uma conta com e-mail e senha, com confirmação por e-mail. A conta só dá acesso ao painel e à busca por código — a ficha só abre com o código de 10 caracteres do paciente. Após 3 tentativas erradas de login, a conta é bloqueada por 15 minutos; a sessão é única por conta.
