# OAuth リソース登録

Taskly-auth は、外部サービス用の OAuth クライアント、許可先 URL、スコープ、認可画面の説明、イントロスペクション用の資格情報、トークン交換の委任規則を DB のレジストリで管理します。サービス固有のコードを追加せず、登録情報を更新して利用できます。

## 登録と管理

Auth の実行環境から管理者が `/usr/local/bin/auth oauth-registry export` と `/usr/local/bin/auth oauth-registry apply` を実行します。登録は認可 API の内部 DB と同じ DB に保存されます。API は OAuth リクエストごとに最新の確定したレジストリを読み取り、更新にサービスの再起動は必要ありません。

```sh
umask 077
docker exec taskly-auth-auth-1 /usr/local/bin/auth oauth-registry export > registry.json
# registry.json に必要なクライアント・バックエンドを登録する。
docker exec -i taskly-auth-auth-1 /usr/local/bin/auth oauth-registry apply < registry.json
```

`export` は現在の全登録と `revision` を出力します。`apply` は document 全体を検証し、同じ revision の場合だけトランザクションで置き換えます。別の管理者が先に更新していた場合は、再取得して変更を取り込みます。登録の変更・削除によって影響を受けるクライアントの発行済み access/refresh token と未消費の認可要求・コードを失効させます。委任トークンも親トークンの有効性を毎回確認します。

既存の環境変数による Taskly・企業ガイダンス登録は初回の `export` にそのまま含まれます。最初の `apply` 後は DB のレジストリが認可ポリシーの情報源になります。従来の Taskly Web ログインと `OAUTH_PUBLIC_CLIENTS_JSON` による既存公開ログインクライアントの登録も維持します。

## 任意サービスの登録例

次の例は公開クライアント `calendar-mcp` と専用のイントロスペクション主体 `calendar-api` の場合です。実際の `export` 結果へ追加してください。`secret_sha256` は専用の十分な長さのランダム secret の SHA-256（小文字 hex）を登録します。平文の secret は対象サービスの安全な設定に保管します。

```json
{
  "revision": 0,
  "clients": {
    "calendar-mcp": {
      "client_id": "calendar-mcp",
      "name": "Calendar integration",
      "resource": "https://calendar.example.com/mcp",
      "redirect_uris": ["https://client.example.com/oauth/callback"],
      "scopes": {
        "calendar:read": { "ja": "予定を閲覧する", "en": "Read calendar events" }
      },
      "required_scopes": ["calendar:read"],
      "introspection_client_id": "calendar-api"
    }
  },
  "backends": {
    "calendar-api": {
      "client_id": "calendar-api",
      "secret_sha256": "<64桁のSHA-256 hex>"
    }
  }
}
```

公開クライアントは PKCE S256 を使います。機密クライアントには `secret_sha256` を追加して `client_secret_basic` を指定できます。redirect URI は完全一致で検証します。本番の resource と redirect URI は HTTPS が必要です。`taskly:login` は既存 Taskly ログイン専用に予約しています。動的なクライアント登録を開放せず、管理者が登録を管理します。

接続先のサービスは、OAuth トークンを専用のイントロスペクション主体で `/oauth/introspect` へ送信し、発行者・利用対象・クライアント・期限・スコープを検査して操作権限を適用します。認可サーバーは、その主体に許可された resource の token だけを公開します。

## トークン交換

バックエンドの `exchanges` に委任規則を追加できます。各規則は親のクライアント ID、交換先 resource、交換トークンを検証できる主体、交換先スコープごとの必要な親スコープを指定します。例えば、閲覧する権限を別リソースで短時間利用させる場合は次の構造を使います。

```json
{
  "parent_client_id": "calendar-mcp",
  "target_resource": "https://some-api.example.com/calendar-events",
  "target_introspection_client_id": "events-api",
  "scopes": { "events:read": ["calendar:read"] }
}
```

親の resource と権限、期限、失効状態を検査し、交換したトークンは最長60秒で期限を迎えます。refresh token は発行しません。親スコープから交換先スコープへの対応は登録データが定義します。

## QA と切り戻し

API は `oauth_resource_registry` を起動時に作成します。従来の認可・トークンテーブルに新しい列は不要です。既存環境から移行したときは `export` で既存登録と委任規則を確認し、差分を適用してください。

以前の Auth へ切り戻す場合は新たに追加したサービスの登録を解除してその資格情報を失効させ、旧版が理解できる既存の環境設定に戻します。Auth UI も対応するバージョンへ切り戻します。レジストリのテーブルは保持します。

仕様参照: [Resource Indicators](https://www.rfc-editor.org/rfc/rfc8707.html)、[Token Introspection](https://www.rfc-editor.org/rfc/rfc7662.html)、[Token Exchange](https://www.rfc-editor.org/rfc/rfc8693.html)。

## Web 管理画面

Auth UI の `/oauth-registry` から登録を管理できます。OAuth 管理者にはアカウント情報ページ (`/profile`) に管理画面へのリンクが表示されます。OAuth 管理者権限は Auth 実行環境から明示的に付与・取り消します。ユーザー ID または登録メールアドレスを指定できます。

```sh
docker exec taskly-auth-auth-1 /usr/local/bin/auth oauth-registry grant-admin user@example.com
docker exec taskly-auth-auth-1 /usr/local/bin/auth oauth-registry revoke-admin user@example.com
```

管理者は Auth アカウントでログインし、サービス名、resource、コールバック、スコープ、必須スコープ、イントロスペクションのバックエンド、トークン交換規則を編集できます。保存にはセッションに結び付いた追加認証（有効期間 5 分）が必要です。既存のシークレットは取得できません。新しい値を入力した場合にのみ SHA-256 で保存し、公開クライアントへ切り替える場合はシークレットが削除されます。既存のシークレットを維持するには空欄のまま保存します。

画面では「スコープを追加」から [スコープ一覧](oauth-scopes.md) に定義した認可用スコープと、同じ resource の登録済み独自スコープを検索・選択できます。日英の同意画面の説明と必須スコープを設定できます。外部サービスの新しい独自スコープは CLI で登録します。トークン交換の委任規則は JSON で編集します。

設定バージョン（revision）が一致する変更のみ適用できます。変更・削除された登録の発行済みトークンと保留中の認可は失効します。管理者権限を失ったアカウント、ブロック・削除されたアカウント、失効したセッションは変更できません。
