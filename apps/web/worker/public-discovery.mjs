export const origin = "https://auth.taskly.iy0306.com";
export const pagePath = "/login";
export const title = "Taskly 認証";
const issuer = "https://taskly-auth-api.iy0306.com";
const metadata = `${issuer}/.well-known/oauth-authorization-server`;
export const pages = [
  {
    title: "Taskly でログイン",
    description: "利用するサービスからログインを開始し、画面の案内に沿って認証を完了します。認証後、元のサービスに戻ります。",
    href: "https://taskly.iy0306.com/",
    keywords: "login sign in authorization passkey パスキー 認証 ログイン",
  },
  {
    title: "OAuth 認可サーバー",
    description: "Taskly の登録済みクライアントは認可サーバーの公開メタデータから、認可とトークンのエンドポイントを確認できます。",
    href: metadata,
    keywords: "OAuth metadata issuer PKCE S256 token API メタデータ",
  },
];
export const linkset = [
  { anchor: issuer, "service-desc": [{ href: metadata, type: "application/json" }] },
];
export const catalog = [
  {
    identifier: "urn:air:auth.taskly.iy0306.com:oauth-authorization-server",
    type: "application/json",
    url: metadata,
    displayName: "Taskly OAuth authorization server metadata",
    representativeQueries: ["What is the Taskly OAuth issuer?", "Does Taskly OAuth support PKCE?"],
  },
];
export const extras = {};
