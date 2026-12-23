# 認証 UI の静的配信仕様

## 目的

`auth.taskly.iy0306.com` の認証 UI を Vite で構築し、Cloudflare Workers Static Assets から配信する。認証 API は既存の `https://taskly-auth-api.iy0306.com` と Go サービスを維持する。UI のビルドと Worker への反映は GitHub Actions が行う。

UI と API を別ホストにしても、次の値は変更しない。

- UI origin: `https://auth.taskly.iy0306.com`
- API issuer: `https://taskly-auth-api.iy0306.com`
- WebAuthn RP ID: `taskly.iy0306.com`
- OAuth redirect URI: `https://api.taskly.iy0306.com/auth/oauth/callback`

UI origin と WebAuthn RP ID を維持するため、既存パスキーの登録情報をホスト移行だけを理由に変更しない。実クレデンシャルによる端末試験は本番切り替えの必須条件とする。

## 構成

```text
browser
  |-- https://auth.taskly.iy0306.com/*
  |      Cloudflare -> Workers Static Assets (static Vite build)
  |
  `-- https://taskly-auth-api.iy0306.com/*
         Cloudflare/Nginx -> Go auth API :3070
```

Go サービスは API のみを提供する。UI のソースは `apps/web` を正本とし、Go の HTML template と JavaScript は廃止する。開発環境では Vite dev server を `http://localhost:3068` で起動し、API は従来どおり `http://localhost:3067` を使う。

ブラウザーから API へ送るすべての認証リクエストは次を満たす。

- `credentials: include` を指定する。
- `X-Auth-UI: 1` を付ける。
- API の CORS は設定済みの `AUTH_UI_URL` と完全一致する origin だけを許可する。
- OAuth client secret、内部 API token、DB 資格情報を UI の環境変数や成果物へ含めない。

## ページとオブジェクトキー

Workers Static Assets の自動 HTML ルーティングで拡張子なしの URL を対応する HTML に解決する。QA では既存の Nginx 用コピーを生成する。

| URL | Static asset | 用途 |
| --- | --- | --- |
| `/login` | `login.html` | メールアドレス入力 |
| `/password` | `password.html` | パスワード入力・別の認証方法の選択 |
| `/mail-code` | `mail-code.html` | パスワードなしのログイン方法選択とコード入力 |
| `/mfa` | `mfa.html` | パスワード後の2段階認証・認証設定の追加確認 |
| `/profile` | `profile.html` | 表示名とメールアドレス |
| `/security` | `security.html` | パスワード、メールコード、復旧コード、TOTP、パスキー管理（`?section=passkeys` を含む） |
| `/login-history` | `login-history.html` | ログイン履歴 |
| `/consent` | `consent.html` | ChatGPT 連携の権限確認と許可・拒否 |
| `/oauth-registry` | `oauth-registry.html` | OAuth registry administration |
| `/passkeys` | `passkeys.html` | 旧リンクから `/security?section=passkeys` への互換転送 |
| `/logout` | `logout.html` | 認証サービスのセッション失効 |
| `/assets/*` | `assets/*` | ハッシュ付き JavaScript と CSS |

`/` は Cloudflare の Single Redirect で `https://auth.taskly.iy0306.com/login` へ 302 リダイレクトする。R2 固有の index document や rewrite 動作には依存しない。アプリと OAuth API が生成する URL も `/login` などの明示的なパスを使う。

## ビルド

API の送信先と Sentry の公開ビルド設定は次のとおり。

```dotenv
VITE_AUTH_API_URL=http://localhost:3067
VITE_SENTRY_DSN=
VITE_SENTRY_ENVIRONMENT=development
VITE_SENTRY_RELEASE=
```

本番 Actions は `VITE_AUTH_API_URL=https://taskly-auth-api.iy0306.com`、`VITE_SENTRY_ENVIRONMENT=production`、`VITE_SENTRY_RELEASE=taskly-auth-ui@<commit SHA>` を指定する。`production-ui` environment の variable `VITE_SENTRY_DSN` に既存 Taskly プロジェクトの**公開 DSN**を設定する。空の場合、本番デプロイは停止する。DSN の secret key や Sentry auth token は設定しない。`VITE_` で始まる値はブラウザーへ公開されるため、secret を指定してはいけない。ローカル・PR 検証は DSN 未設定で通知を停止できる。

Sentry に送る認証 UI イベントの内容と確認方法は [認証 UI のエラー監視](auth-ui-error-monitoring.md)を参照する。

ローカルではリポジトリのルートから次を実行する。

```sh
npm --prefix apps/web ci
npm --prefix apps/web run dev
```

本番相当の成果物は次で生成し、`apps/web/dist` を配信対象とする。

```sh
VITE_AUTH_API_URL=https://taskly-auth-api.iy0306.com npm --prefix apps/web run build
```

ビルド検査では、表にある10ページの拡張子なしオブジェクト、ハッシュ付きアセット、API URL が揃い、secret に見える環境変数が参照されていないことを確認する。

## Workers Static Assets の設定とデプロイ

既存 R2 custom domain の HTTPS と DNS を維持した状態で `auth.taskly.iy0306.com/*` の Worker route を有効化する。配信に問題があれば route を解除して既存 R2 へ切り戻せる。`/` から `/login` への既存リダイレクトを維持する。

`production-ui` environment に `CLOUDFLARE_API_TOKEN`（対象 account の Workers Scripts Edit、対象 zone の Workers Routes Edit と Zone Read）を登録する。既存 `R2_ACCOUNT_ID` は Cloudflare account ID として使用する。`VITE_SENTRY_DSN` は従来の公開 DSN を使う。

`deploy-ui-assets.yml` は `build.yml` から呼び出し、同じリビジョンの本番 API を検証した後に `npm run deploy:assets` を実行する。PR は `npm run deploy:assets -- --dry-run` で成果物と設定を検証する。本番への配信は保護された `main` のみ。QA の Nginx は既存の隔離 S3 互換ストレージを使う。

`_headers` で HTML およびアセットのセキュリティヘッダー、キャッシュ方針を設定する。

### 初回デプロイ実績 (2026-09-25)

- 非公開 bucket `taskly-auth-ui` を APAC / Standard で作成し、公開開発用 `r2.dev` URL は無効のままとした。
- bucket 限定の Object Read & Write credential と `R2_BUCKET=taskly-auth-ui` を GitHub の `production-ui` environment に登録した。
- PR #1 を merge commit `7832e2b4f9859674c71f3789ef3775df78df7875` で main に反映した。
- main の build workflow `36096399918` と R2 deploy workflow `36096400056` は成功した。
- `auth.taskly.iy0306.com` を R2 custom domain として接続し、Cloudflare 上で Active を確認した。従来の同名 A レコードは Cloudflare 管理の R2 向けレコードへ置き換わった。
- Single Redirect `taskly-auth-ui-root` と Response Header Transform Rule `taskly-auth-ui-security-headers` を有効化した。

公開 URL の実測では `/` が `/login` へ 302、`/login`、`/security`、`/passkeys`、`/logout` が HTTPS 200 を返した。HTML は `Content-Type: text/html; charset=utf-8` と `Cache-Control: no-cache`、ハッシュ付き JavaScript/CSS は正しい MIME type と `Cache-Control: public, max-age=31536000, immutable` を返した。5種類のセキュリティヘッダーも全経路で確認した。ブラウザーで `/login` を開き、CSP 違反を含む console warning/error がないことを確認した。

初回 UI デプロイ時点では、認証 API の `/.well-known/oauth-authorization-server` は 503 と `Retry-After: 3600` を返していた。その後 API を公開用 Compose に接続し、health と OAuth メタデータは200、認証・OAuth 操作は503となった（[本番移行手順](production-migration.md)参照）。静的 UI の公開では認証 DB のコピー、移行フラグ、Taskly 側 OAuth 設定を変更していない。

## セキュリティヘッダー

既存の Cloudflare Response Header Transform Rules と生成した `_headers` で設定する。

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src https://taskly-auth-api.iy0306.com https://o4510197265989632.ingest.us.sentry.io; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Permissions-Policy: camera=(), geolocation=(), microphone=()
```

HTML 内に inline script と inline style を置かず、この CSP で動作させる。開発サーバーでは Vite の実行に必要な設定を使い、本番ヘッダーの確認は custom domain で行う。

## 初回 R2 配信時の移行検証（履歴）

R2 への初回デプロイだけでは利用者を切り替えなかった。次を順に確認する。

1. Actions の build と upload が成功する。
2. R2 custom domain を接続し、`/login`、`/security`、`/passkeys`、`/logout` が HTTPS 200 になる。
3. 応答ヘッダー、MIME type、キャッシュ方針、API の CORS preflight を確認する。
4. 隔離済みの1ユーザー・1パスキー DB と公開 API を一時接続し、既存パスキーでログインする。
5. 試験後は公開 API を 503 ゲートへ戻し、隔離 DB の行数が変わっていないことを確認する。
6. 認証データの書き込み所有権、最終コピー、照合、バックアップ復元の全ゲートが揃ってから `AUTH_MIGRATION_READY=1` と Taskly 側の OAuth 設定を有効にする。

UI の配信先変更は認証 DB のコピーや切り替えを実行しない。既存ユーザーを保持し、旧ログインを正本とした状態で進める。

## ロールバック

UI だけに問題がある場合は、Worker の直前の正常なバージョンへ切り戻すか、正常だった版への revert PR を `main` へマージして再デプロイする。初回移行の切り戻しでは Worker route を解除する。API または認証データに問題がある場合は API の 503 ゲートを戻し、Taskly の OAuth リンクを無効にして旧ログインを維持する。R2 bucket や旧 DB のデータを削除しない。
