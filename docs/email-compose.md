# 認証メールの構成と配信

ログインメールの件名、HTML、プレーンテキストには、Taskly の `apps/email-compose` にある `LoginCodeEmail` の日本語・英語テンプレートを使う。[生成元のテンプレート](https://github.com/asari194617/taskly/blob/cc7ce16266dd11bec89ba8526b18cdf9b824ba12/apps/email-compose/src/templates/LoginCode.tsx) をサンプル値でレンダリングした出力を Go バイナリに埋め込み、送信時に auth プロセスで宛先、コード、有効期限、日本時間の送信日時を差し込む。認証設定の追加確認とメールアドレス確認のコードも auth 内で構成する。宛先と言語は認証 DB の登録情報を使い、3種類ともコードは10分間有効。

完成したメールを SMTP に渡す。共有ネットワーク上の `email-compose` gRPC には認証コードや宛先を渡さない。SMTP は本番で TLS を必須にし、件名や宛先は送信前に検証する。

## ログインテンプレートの更新

Taskly の `apps/email-compose` で `npm ci --ignore-scripts` と `npm run build` を実行する。次に taskly-auth から `node scripts/sync-login-email-template.mjs /path/to/taskly/apps/email-compose` を実行し、`cmd/auth/templates/login-code/` の生成差分を確認する。テンプレートの参照コミットをこの文書に記録し、Go テストで MIME・翻訳・差し込みを確認する。

配備後は、ログイン・追加確認・メール確認の3種類を実際に受信して、件名・本文・有効期限を確認する。
