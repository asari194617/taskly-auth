# 認証 API と UI の本番配備

保護された `main` へマージすると、`build` が単体テスト、Web の検査、MySQL 統合テスト、OAuth スモークを実行する。成功したコミットの API イメージを非公開 GHCR に公開する。配備ジョブはビルドが出力したダイジェストでそのイメージを取得し、本番用 SSH 接続で直接転送する。GHCR の認証は GitHub-hosted runner 内で完結する。

本番の変更は1件ずつ処理する。実行中の配備は後続の push で打ち切らず、ホスト上でもロックを取る。最新の `main` から外れた実行は配備をスキップする。

本番ホストでは稼働中の SHA と `.env` の `AUTH_IMAGE_TAG` を照合してから、転送されたイメージのチェックサムとタグを検証する。Compose の `auth` サービスを更新し、コンテナ、オリジン、公開 API のヘルスを確認する。移行ゲートが開いているときは、テスト用アドレスに対するログイン方法の応答も確認する。検証に成功すると `AUTH_IMAGE_TAG` を更新し、その後に同じコミットの認証 UI を Workers Static Assets に配信する。API を検証できなかった場合は以前のイメージへ戻し、UI の配信を止める。

手動で本番配備を再実行するには、Actions の `build` を `main` で起動して `deploy_production` を有効にする。初期値のまま実行すると、イメージと成果物を作成する。配備済みのコードを戻す場合は、`main` に revert をマージし、同じ自動配備を通す。

## SSH の初期設定と更新

GitHub OIDC で Tailscale に一時参加する。リポジトリ変数 `MIRAI_TAILNET_HOST`（本番の Tailscale IP または MagicDNS 名）、`TS_OAUTH_CLIENT_ID`、`TS_AUDIENCE` を登録する。Tailscale の信頼条件は当該リポジトリの `main` と `production-api` Environment に限定し、`tag:mirai-deploy` から本番の TCP/22 だけを許可する。SSH の専用鍵とホスト鍵の検証も行う。

- `production-api` environment の配備ブランチには `main` のみを許可する。`PROD_USER`、専用鍵の `PROD_SSH_KEY`、別経路で確認した ML-DSA-44 + Ed25519 ホスト公開鍵（`ssh-mldsa44-ed25519 <base64>`）の `PROD_SSH_HOST_KEY` を登録する。
- 本番ホストの `/home/ubuntu/taskly-auth/scripts/deploy-production.py` にレビュー済みのスクリプトを実行可能な状態で配置する。ホスト側のスクリプトと Compose 設定を変更するときは、管理用 SSH 接続から `scripts/auth_env.py` も併せて配置する。`.env.production.age` を使用する場合は実行ユーザーに環境設定用の復号鍵を用意する。[暗号鍵の準備](production-migration.md#プロビジョニング用の暗号鍵)
- 公開鍵をデプロイ用ユーザーの `authorized_keys` に登録する際は、`restrict,command="/home/ubuntu/taskly-auth/scripts/deploy-production.py"` を付ける。この接続は `status` と `deploy <commit SHA> <SHA-256>` を受け付ける。本番 API の接続確認には `status` を使う。
- UI は `production-ui` environment に登録した Cloudflare Workers 設定で配信する。[静的 UI の配信仕様](static-ui-r2.md)を参照。
