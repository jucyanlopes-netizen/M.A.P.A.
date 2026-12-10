# Segurança — M.A.P.A.

## Nunca poste dados de pacientes aqui

**Nunca** abra uma Issue, Pull Request, Discussão ou comentário com ficha de paciente, código completo (MAPA2.…), arquivo `.mapa`, foto, nome, WhatsApp ou qualquer dado de saúde. Issues deste repositório são públicas.

## Como reportar uma falha de segurança

Fale direto com o profissional (Cyan Lopes, @cyanlopes) pelo WhatsApp, em privado. Descreva a falha sem anexar nenhuma ficha de paciente.

## Modelo de segurança

- O código deste repositório é público; os **dados nunca entram no repositório**.
- A ficha é criptografada no navegador do paciente (AES-GCM + RSA-OAEP, código MAPA2) antes de virar arquivo/código. Só a chave pública está no código.
- A **chave privada nunca está neste repositório, nem no site**. Ela fica guardada offline pelo profissional.
- O site não tem analytics nem chamadas externas, exceto a API do próprio banco (Supabase): CSP `default-src 'self'` com `connect-src` restrito ao domínio do projeto, jsPDF hospedado localmente, sem Google Fonts/CDN. O banco guarda só o envelope cifrado (MAPA2) por até 30 dias; a leitura é só pelo código exato de 10 caracteres, com login do profissional.
- Impressão digital SHA-256 da chave pública (SPKI): `831940662e42accad53b7c422b44e5ae01d72ab1e54c2a3fa3684652eeb1bdc4`
