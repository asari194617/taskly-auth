# メールコード許可設定仕様

認証設定の変更条件は [追加確認の仕様](security-step-up.md) に従います。以下の「ログインから10分以内」は `AUTH_SECURITY_STEP_UP_REQUIRED=0` の条件です。`1` ではログイン時刻に代わり、同じ有効な認証セッションでの追加確認から5分以内を要求します。現在のパスワードや TOTP コードなど、操作固有の確認条件も引き続き必要です。

Status: implemented and verified in development CI; production migration gate remains closed (2026-09-22)

## 目的

`users.email_code_allowed` の本人向け変更先を認証 DB に移す。認証アプリが無効な場合、この値はログイン用メールコードの発行・検証に適用する。パスワードを設定済みのアカウントは、パスワード認証後にメールコードを使う。認証アプリが有効な場合は、メールコードの設定値を保持したままログインでの発行・検証を停止する。

## API と画面

- `GET /auth/email-code/settings` は有効・無効だけを返す。`POST /auth/email-code/settings` は `{"enabled":true|false}` の厳密な JSON を受ける。
- 読み取りは有効な認証サービスセッション、更新は直近10分以内にログインしたセッションを要求する。どちらも認証 UI と完全一致する `Origin` と `X-Auth-UI: 1` を要求する。
- 無効化には、同じユーザーにパスワード、パスキー、有効な TOTP のいずれかが必要。復旧コードは使い切る可能性があるため、通常のログイン手段の確認から除く。ユーザー行をロックして判定・更新し、未使用のメールコードを同じトランザクションで消費済みにする。
- 変更が失敗した場合は許可設定とコードの状態を戻す。DB エラーは Discord に通知する。画面は `/security` に設定を表示する。
- 本番 `AUTH_MIGRATION_READY=0` の API は503を返す。

## 切り替え条件

Taskly Web は `PUBLIC_AUTH_EMAIL_CODE_URL=https://auth.taskly.iy0306.com/security` のビルドで本人設定へのリンクを表示し、旧トグルを隠す。Taskly API の `AUTH_EMAIL_SETTINGS_EXTERNAL=1` は本人用 GraphQL `setAuthSettings` と REST `POST /settings/auth` を拒否する。両設定は既定で無効にする。管理者の `adminUserUpdate` など旧 DB へ書く経路、旧ログインとコード使用経路が残る間は最終コピーと公開切り替えを行わない。

開発用 MySQL の CI は、未ログインの拒否、必須値の検証、有効化・無効化と設定の読み戻しを確認した。最後のログイン手段を残す判定は Go 単体テストで確認した。内部ステージングは移行ゲートを閉じたままのため、実ユーザーでの変更は未実施。
