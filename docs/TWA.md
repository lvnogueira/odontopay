# OdontoPay como app Android (TWA)

O app Android é uma **Trusted Web Activity**: ele abre a PWA em tela cheia pelo Chrome,
sem barra de endereço. O visual é exatamente o do site; nada do front foi alterado.

O projeto Android foi gerado com [Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap)
e fica em `android/`.

## O que já está pronto

- `manifest.json` com ícones PNG (192/512, normais e *maskable*), `id`, `scope` e `lang`.
- `sw.js` só cacheia requisições GET com resposta válida (requisito de funcionar offline do TWA).
- `android/`: projeto Gradle do app (`io.github.lvnogueira.odontopay`).
- `.github/workflows/android-twa.yml`: compila o APK de debug em todo PR que mexe em `android/`
  e, se os secrets da keystore existirem, gera também APK + AAB de release assinados.
  Os arquivos ficam em **Actions → execução → Artifacts → odontopay-android**.

## O que falta (depende de você)

### 1. Domínio com acesso à raiz
O Android só remove a barra de endereço se encontrar
`https://<domínio>/.well-known/assetlinks.json` **na raiz do domínio**.
O GitHub Pages de projeto (`lvnogueira.github.io/odontopay`) não serve a raiz.
Opções:
- usar o domínio do novo backend (Cloudflare Worker, `*.workers.dev` ou domínio próprio), servindo os estáticos e o `/.well-known/`;
- ou um domínio próprio apontado para o GitHub Pages;
- ou criar o repositório `lvnogueira.github.io` só para servir o `/.well-known/assetlinks.json`.

Ao trocar de domínio, atualize `hostName`/`launchUrl` (e as URLs de manifest/scope) em
`android/app/build.gradle` e em `android/twa-manifest.json`.

### 2. Keystore (chave de assinatura)
Gere uma vez e guarde em lugar seguro (se perder, não dá para atualizar o app sem o Play App Signing):

```bash
keytool -genkeypair -v -keystore odontopay.keystore -alias odontopay \
  -keyalg RSA -keysize 2048 -validity 10000
```

Cadastre no repositório (Settings → Secrets and variables → Actions):

| Secret | Valor |
|---|---|
| `ODONTOPAY_KEYSTORE_BASE64` | `base64 -w0 odontopay.keystore` |
| `ODONTOPAY_KEYSTORE_PASSWORD` | senha da keystore |
| `ODONTOPAY_KEY_ALIAS` | `odontopay` |
| `ODONTOPAY_KEY_PASSWORD` | senha da chave |

### 3. assetlinks.json
Pegue o SHA-256 da chave:
- com Play App Signing: Play Console → Configuração → Integridade do app → *Certificado da chave de assinatura do app*;
- sem Play (instalação direta do APK): `keytool -list -v -keystore odontopay.keystore -alias odontopay`.

Copie `android/assetlinks.template.json`, troque o fingerprint e publique em
`https://<domínio>/.well-known/assetlinks.json`. Pode ter mais de um fingerprint
(ex.: chave de upload e chave do Play).

### 4. Distribuição
- **Só para a Gabi**: baixar o APK de release dos Artifacts e instalar no celular.
- **Play Store**: conta de desenvolvedor (US$ 25, taxa única), subir o `.aab`.

## Testar
- Debug APK: instala e abre; sem o assetlinks com o fingerprint de debug, ele abre com barra de endereço (comportamento esperado).
- Validar assetlinks: https://developers.google.com/digital-asset-links/tools/generator
