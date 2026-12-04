# OdontoPay

PWA de recebimentos (Particular/Convênio) com backend em **Cloudflare Workers + D1**.

No ar em **https://odontopay.lvechinogue.workers.dev/** (publicado automaticamente a cada push em `main` pelo Workers Builds).

- `public/` – o app (index.html, sw.js, manifest.json), servido como Static Assets do Worker.
- `src/worker.js` – API em `/api/*`: login por PIN ou Face ID, atendimentos, regras e IA (Gemini).
- `src/webauthn.js` – conferência das passkeys (Face ID) no servidor, só com WebCrypto.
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

## Desbloqueio com Face ID (passkey)

- **Ativar:** no app, aba *Regras & Nuvem* > *Desbloqueio com Face ID*: digita o PIN e confirma com o rosto.
  O PIN é pedido de novo de propósito, para que só quem sabe o PIN consiga cadastrar um rosto.
- **Usar:** ao abrir o app, o iPhone pede o Face ID sozinho (ou pelo botão *Desbloquear com Face ID*).
  Se o rosto falhar, o próprio iPhone oferece o código do aparelho. O PIN continua funcionando.
  Com o Face ID ativo, o app também se bloqueia se ficar mais de 5 minutos em segundo plano.
- **Segurança:** o servidor guarda só a chave pública. A cada desbloqueio, o iPhone assina um desafio
  de uso único (vale 5 min) e o Worker confere a assinatura, o domínio e a verificação do usuário
  antes de abrir uma sessão nova (a anterior é apagada). Sem internet, o Face ID só destrava a tela;
  os dados já estão no aparelho e a sessão existente continua valendo.
- **iPhone novo:** a passkey vem pelo iCloud (Senhas), então o botão de Face ID já funciona. Se não vier,
  entra com o PIN e ativa de novo.
- **Perdeu o iPhone:** remova o aparelho na lista do app (de outro aparelho, entrando com o PIN), ou:
  `npx wrangler d1 execute odontopay --remote --command "DELETE FROM passkeys"`. Troque também o PIN
  e derrube as sessões (ver *Operação*).
- As tabelas `passkeys` e `webauthn_challenges` são criadas pelo próprio Worker na primeira vez
  (`CREATE TABLE IF NOT EXISTS`), sem mexer nas tabelas existentes. `migrations/0003_passkeys.sql`
  tem o mesmo esquema.
- A passkey fica presa ao domínio. Se o app mudar de endereço, é só entrar com o PIN e ativar de novo.

## Publicação pelo navegador (Workers Builds)

O banco D1 `odontopay` já existe e já tem as tabelas (o `database_id` está no `wrangler.jsonc`).
A ramificação de produção do Worker é `main`.

1. Cloudflare > Workers & Pages > Create application > importar repositório do GitHub > `lvnogueira/odontopay`.
   Nome do projeto: `odontopay`. Comando de deploy: `npx wrangler deploy` (padrão).
2. Settings > Build > Branch control: escolha o branch que deve ir para o ar (o do PR, ou `main` depois do merge).
3. Settings > Variables and Secrets > Add: tipo **Secret**, `APP_PIN` = PIN novo de 4 dígitos.
   (Opcional) Secret `GEMINI_API_KEY`.
4. Abra a URL `odontopay.<conta>.workers.dev` e entre com o PIN. **O primeiro login importa
   a planilha antiga automaticamente** (uma única vez, guardando uma cópia bruta em `import_backups`).

## Primeira publicação pela linha de comando (alternativa)

Pré-requisito: Node 20+ e login na conta Cloudflare (`npx wrangler login`).

```bash
npm install
npx wrangler d1 create odontopay          # copie o database_id para wrangler.jsonc
npm run db:migrate                         # cria as tabelas no D1
npx wrangler secret put APP_PIN            # digite o PIN (4 dígitos)
npx wrangler secret put GEMINI_API_KEY     # chave do Google AI Studio
npm run deploy                             # publica em https://odontopay.<sua-conta>.workers.dev
```

## Virada da planilha para o app novo (sem perder dados)

A Gabi usa só o iPhone. O app novo fica em outro endereço, então ele começa sem nada guardado no
aparelho: tudo precisa estar no D1 **antes** de ela trocar de app.

1. Peça para a Gabi **parar de usar o app antigo** até o fim da virada.
   (O app antigo baixa a planilha e substitui a lista do aparelho ao abrir, então a planilha já é
   a cópia completa do que ela registrou.)
2. Backup + SQL:
   ```bash
   node scripts/migrate-from-sheet.mjs "https://script.google.com/macros/s/.../exec"
   ```
   Isso salva `backup-planilha-<data>.json` (guarde num lugar seguro, fora do repositório) e
   mostra quantos atendimentos e o total em R$. Se avisar de linhas sem data ou valor,
   corrija na planilha e rode de novo. Faça também uma cópia da planilha no Google Drive
   (Arquivo > Fazer uma cópia).
3. Gravar no D1:
   ```bash
   npx wrangler d1 execute odontopay --remote --file migration-data.sql
   ```
4. Conferir:
   ```bash
   node scripts/migrate-from-sheet.mjs --verify backup-planilha-<data>.json
   ```
   Só siga se terminar com "OK". Ele confere id por id, a quantidade, o total em R$ e os recebidos.
5. No app novo, entre com o PIN e confira com a Gabi a quantidade de atendimentos e o total do mês.
6. Só então **arquive a implantação do Apps Script** (Apps Script > Implantar > Gerenciar
   implantações > Arquivar). Assim o app antigo não consegue mais gravar nada, e a URL antiga,
   que está no histórico público do repositório, para de expor os dados.
7. `rm migration-data.sql` (contém dados de pacientes).

## Proteções contra perda de dados no app novo

- O servidor é a fonte da verdade. Cada alteração vira um item numa fila no aparelho e só sai da
  fila depois que o servidor confirma.
- Sem internet, a fila fica guardada e é reenviada quando a internet volta, quando o app volta
  para a tela e a cada minuto.
- Se o servidor recusar uma alteração (dado inválido), ela é guardada em
  `odontopay_rejected_v1` no aparelho em vez de ser descartada.
- O app pede ao navegador armazenamento persistente (`navigator.storage.persist`).
- O D1 tem Time Travel: dá para voltar o banco a qualquer minuto dos últimos 7 dias (plano grátis)
  com `npx wrangler d1 time-travel restore odontopay --timestamp <data>`.
- O botão de exportar CSV do app continua funcionando como backup manual.

## Operação

- Trocar o PIN: `npx wrangler secret put APP_PIN` e, para derrubar todas as sessões,
  `npx wrangler d1 execute odontopay --remote --command "DELETE FROM sessions"`.
- Desbloquear login: `npx wrangler d1 execute odontopay --remote --command "UPDATE auth_state SET fails=0, lockouts=0, locked_until=0"`.
- Rodar local: crie `.dev.vars` com `APP_PIN=1234`, depois `npm run db:migrate:local && npm run dev`.
