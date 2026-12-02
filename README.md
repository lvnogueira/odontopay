# OdontoPay

PWA de recebimentos (Particular/Convênio) com backend em **Cloudflare Workers + D1**.

- `public/` – o app (index.html, sw.js, manifest.json), servido como Static Assets do Worker.
- `src/worker.js` – API em `/api/*`: login por PIN, atendimentos, regras e IA (Gemini).
- `migrations/` – esquema do banco D1.
- `scripts/migrate-from-sheet.mjs` – copia os dados da planilha antiga (Apps Script) para o D1.

## Segurança

- O PIN **não fica mais no código**: é um segredo do Worker (`APP_PIN`) e é conferido no servidor.
  Após 5 erros o login fica bloqueado por 15 min, e o bloqueio dobra a cada nova rodada de erros.
- O login devolve um token de sessão (60 dias, renovado com o uso). O banco guarda só o hash do token.
  Num aparelho já autenticado, o PIN é conferido localmente (funciona offline); 5 erros seguidos
  apagam a sessão do aparelho e exigem login no servidor de novo.
- A chave do Gemini fica no segredo `GEMINI_API_KEY`, nunca vai ao navegador.
- A API só aceita chamadas do próprio domínio e valida todos os campos.
- Cada alteração salva só o atendimento alterado (antes, o último aparelho a salvar sobrescrevia tudo).
  Sem internet, as alterações ficam numa fila no aparelho e sobem na próxima sincronização.

## Primeira publicação

Pré-requisito: Node 20+ e login na conta Cloudflare (`npx wrangler login`).

```bash
npm install
npx wrangler d1 create odontopay          # copie o database_id para wrangler.jsonc
npm run db:migrate                         # cria as tabelas no D1
npx wrangler secret put APP_PIN            # digite o PIN (4 dígitos)
npx wrangler secret put GEMINI_API_KEY     # chave do Google AI Studio
npm run deploy                             # publica em https://odontopay.<sua-conta>.workers.dev
```

## Migrar os dados da planilha

```bash
node scripts/migrate-from-sheet.mjs "https://script.google.com/macros/s/.../exec"
npx wrangler d1 execute odontopay --remote --file migration-data.sql
rm migration-data.sql                      # contém dados de pacientes
```

Depois de conferir os dados no app novo, **desative a implantação do Apps Script**
(Apps Script > Implantar > Gerenciar implantações > Arquivar). A URL antiga está no histórico
público do repositório e hoje devolve todos os dados sem pedir PIN.

## Operação

- Trocar o PIN: `npx wrangler secret put APP_PIN` e, para derrubar todas as sessões,
  `npx wrangler d1 execute odontopay --remote --command "DELETE FROM sessions"`.
- Desbloquear login: `npx wrangler d1 execute odontopay --remote --command "UPDATE auth_state SET fails=0, lockouts=0, locked_until=0"`.
- Rodar local: crie `.dev.vars` com `APP_PIN=1234`, depois `npm run db:migrate:local && npm run dev`.
