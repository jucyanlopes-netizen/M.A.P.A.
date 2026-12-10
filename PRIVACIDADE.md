# Privacidade — M.A.P.A. (resumo LGPD)

**Controlador:** Cyan Lopes — personal trainer, especialista em Diagnóstico de Movimento / Biomecânica, @cyanlopes.

**O que é coletado:** nome, WhatsApp, idade, sexo, profissão, cidade, objetivo, história e características da dor, exames, tratamentos, medicamentos, condições de saúde, sono, estresse, medo de movimento, humor, contexto psicossocial, padrões posturais do dia a dia e fotos corporais com marcações. São dados pessoais sensíveis (LGPD, art. 11).

**Finalidade:** somente a avaliação de movimento e postura do paciente e o contato sobre ela. Nada mais.

**Como é protegido:** a ficha é criptografada no navegador do paciente (PBKDF2 + AES-GCM 256, código MAPA3) antes de ser guardada — a chave é derivada do **código de 10 caracteres** que o paciente envia, e ele é a única chave: quem tem os 10 caracteres (e o login do profissional) abre a ficha. Não há chave privada nem arquivo `.pem`. A ficha cifrada fica armazenada por até 30 dias em banco de dados (Supabase, região São Paulo), sempre cifrada — o banco nunca vê respostas, fotos ou nomes em texto legível, e ninguém consegue listar as fichas: a leitura é só pelo código exato de 10 caracteres. O transporte do código ao profissional é feito pelo paciente, via WhatsApp, em privado — o código deve ser enviado **só no privado, nunca em grupo**.

**Retenção e exclusão:** a ficha cifrada expira em 30 dias e é apagada do banco na limpeza periódica. A ficha enviada fica guardada pelo profissional para o acompanhamento do paciente. O paciente pode pedir a exclusão a qualquer momento, pelo WhatsApp do profissional. Recomenda-se apagar o arquivo `.mapa` e o PDF do celular após o profissional confirmar o recebimento. O PDF é só para o paciente guardar/imprimir — não deve ser enviado pelo WhatsApp, pois não é cifrado.

**Consentimento:** o paciente confirma, no próprio formulário, que tem 18 anos ou mais (ou está com o responsável) e autoriza o uso dos dados exclusivamente para a avaliação, após ler este resumo.

**Dúvidas:** falar com Cyan Lopes pelo WhatsApp, em privado.
