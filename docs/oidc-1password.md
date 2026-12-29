# 1Password Business の SSO を Taskly Auth に接続する

1Password Business の **Policies → Single sign-on → Manage policies** で **Other** と **Public Client** を選びます。任意の固定 Client ID（例 `onepassword-sso`）と、Taskly Auth API の OpenID Configuration URL を入力します。本番の URL は `https://taskly-auth-api.iy0306.com/.well-known/openid-configuration` です。[1Password の設定手順](https://support.1password.com/sso-configure-generic/)

1. 1Password の画面に表示された **Browser Redirect URI** と **Native App Redirect URI** をコピーします。
2. Taskly Auth の `OAUTH_PUBLIC_CLIENTS_JSON` の配列に、次のような登録を追加します。ブラウザの例は自組織の URL に置き換えます。スキーム、末尾のスラッシュ、パスを含めて画面の値と一致させます。[1Password の URI 設定例](https://support.1password.com/sso-configure-jumpcloud/)

   ```json
   {
     "client_id": "onepassword-sso",
     "oidc": true,
     "redirect_uris": [
       "https://example.1password.com/sso/oidc/redirect/",
       "onepassword://sso/oidc/redirect"
     ]
   }
   ```

3. 永続化する RSA 署名鍵を生成し、出力を `AUTH_OIDC_SIGNING_KEY` に保存します。既存の本番設定と同じ秘密管理経路を使い、同じ issuer のプロセス間で同じ鍵を使います。QA で試す場合は別の署名鍵を用意し、`qa.env` の `QA_AUTH_OIDC_SIGNING_KEY` と `QA_OAUTH_PUBLIC_CLIENTS_JSON` を使います。

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 |
     openssl pkcs8 -topk8 -nocrypt -outform DER |
     openssl base64 -A
   ```

4. Auth API を再起動し、Discovery URL が `200` を返し、`issuer` が Auth API の HTTPS origin と一致することを確認します。1Password の **Test Connection** で Taskly Auth にログインして設定を保存し、テスト用グループでブラウザとアプリから確認します。

初回 SSO では Taskly Auth で確認済みのメールアドレスと 1Password のメールアドレスを一致させます。必要なら Taskly Auth のアカウント情報でメールを確認します。OIDC の `sub` は Taskly のユーザー ID で、表示名が未設定のときは `profile` と `email` を両方要求したクライアントに確認済みのメールアドレスを `name` として返します。

OIDC を有効にした公開クライアントには Authorization Code + PKCE（S256）、RS256 の ID トークン、スコープに応じた UserInfo を提供します。ブラウザからのトークン交換と UserInfo は、登録済み HTTPS コールバックの origin から利用できます。
