# 認証 QA

[QA テストクライアント](https://taskly-auth-qa.iy0306.com/) で「ログインを開始」を選び、`qa-login@nagaoka-ct.ac.jp` を入力する。[メールキャッチャー](https://taskly-auth-qa-mail.iy0306.com/) で最新のメールコードを確認して入力する。「ログイン完了」画面は、クライアントが state と発行元を照合し、PKCE 付きの認可コード交換と UserInfo の取得に成功した場合に表示される。

ログイン完了後にブラウザーの履歴から使い終わった認証画面に戻り、「元のサービスでログインをやり直す」から新しいリクエストを開始できる。パスキーなどを試す場合は、完了画面からアカウント設定を開く。共有アカウントでログイン方法を変更すると、ほかの検証にも影響する。

ログイン履歴を検証する場合は、共有 QA の公開 URL から新たにメールコードでログインし、アカウント設定の「ログイン履歴」で最新行の「場所」を確認する。CSV の `ip_source` は `cloudflare_tunnel` になる。位置はログイン時に保存する。

両方のサイトに Cloudflare Access がかかる。QA の MySQL と Mailpit は専用ボリュームを使用し、Auth が送信するメールは Mailpit 内に留まる。メールの保存上限は 24 時間、100 件。Taskly や企業ガイダンスへの連携は使わない。`qa-smoke@nagaoka-ct.ac.jp` は自動検証専用。

## OAuth 管理画面の検証

QA テストクライアントで `qa-oauth-admin@nagaoka-ct.ac.jp` を入力し、メールキャッチャーで受信したコードでログインする。ログイン完了後にアカウント情報（`/profile`）を開き、「OAuth 管理画面」から `/oauth-registry` に移動する。登録の保存時には追加認証が必要なため、メールキャッチャーで追加認証のコードを確認する。

このアカウントは OAuth 管理の検証専用で、`qa-login` と `qa-smoke` には OAuth 管理権限を付与しない。

## Sentry の送信テスト

[QA の Sentry テスト画面](https://taskly-auth-qa.iy0306.com/qa/sentry) で「テストイベントを送信」を選ぶ。画面のイベント ID を Sentry で検索し、`environment:qa`、`component:auth-ui`、`auth.operation:qa.test`、`release:taskly-auth-ui@<commit SHA>` を確認する。失敗が表示された場合は、ブラウザーの開発者ツールで Sentry の ingest リクエストと CSP の `connect-src` を確認する。

共有 QA では `/etc/taskly-auth-qa/qa.env` の `QA_SENTRY_DSN` にプロジェクトの公開ブラウザー DSN を設定する。値は UI のビルドに含まれる。変更は次の QA 配備時に反映される。値を設定していない環境ではテスト画面に設定状況が表示される。

## ブランチとリリース

- 通常の変更は `dev` から作業ブランチを切り、PR で `dev` に取り込む。Dependabot も `dev` を使用する。
- `dev` の push で `build` が成功すると、QA VM がそのコミットを取り込む。`dev` に PR をマージすると、自動化 App が「dev の変更を main へ反映」という昇格 PR を作成する。開いている昇格 PR があれば、その PR に変更が加わる。
- 昇格 PR のコメントにある QA の URL を開き、最新のコミットが配備されたら本文の案内に沿って差分を確認する。未昇格の変更 PR が 5 件に達すると、昇格 PR にマージ開始を促すコメントが 1 回付き、Discord でも担当者に通知が届く。履歴のみの同期は集計から除く。
- QA 確認と必要な承認・CI がそろったら昇格 PR を Squash merge する。5 件未満でもマージできる。
- 緊急修正は `main` から `hotfix/<内容>` を切り、同じリポジトリ内から `main` への PR を作る。通常の承認と CI を通した後、修正を作業ブランチ経由で `dev` にも取り込む。
- `dev` と `main` は PR と `auth-branch-source` を必須とする。保護対象ブランチのワークフローも、PR の最新コミットとテスト用マージコミットに `auth-branch-flow/dev` または `auth-branch-flow/main` の判定を記録する。

`main` に新しいコミットが入ったら、`dev` を更新する。次の手順で `main` の履歴を同期し、次の昇格 PR が最新の `main` を元に検証できるようにする。

```sh
git fetch origin main dev
git switch -c "sync/main-$(git rev-parse --short origin/main)" origin/dev
git merge --no-edit origin/main
git push -u origin HEAD
gh pr create --base dev
```

同期 PR は **Create a merge commit** でマージし、`main` のコミットを履歴に残す。

## QA VM

`nishikawa-sv-vm-taskly` に Docker と Compose v2 を用意する。`deploy/qa/qa.env.example` を `/etc/taskly-auth-qa/qa.env` にコピーし、5 件の秘密値それぞれに独立した `openssl rand -hex 32` の出力を入れる。所有者は root、権限は 0600 にする。

```sh
sudo install -m 0755 deploy/qa/deploy.sh /usr/local/sbin/taskly-auth-qa-deploy
sudo install -m 0644 deploy/qa/taskly-auth-qa.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now taskly-auth-qa.timer
sudo systemctl start --no-block taskly-auth-qa.service
sudo journalctl -u taskly-auth-qa.service -n 80 --no-pager
```

タイマーは約 2 分おきに `dev` を確認する。該当 SHA の push ビルドが成功したら API と静的 UI を同じ SHA からビルドし、OAuth と Mailpit のスモークが通過した SHA を `/srv/taskly-auth-qa/current` に記録する。起動や検証に失敗した場合は直前のサービスに戻す。QA の DB とメールのボリュームは維持する。DB を変更するリリースを戻す場合は、新しいスキーマで直前の API が起動できることを確認する。

QA の Web イメージは、ビルド時に AWS Emulator を起動し、本番 R2 と同じアップロード、一覧取得、古いオブジェクトの削除処理を実行する。拡張子なしのページとハッシュ付きアセットを取得し、内容、Content-Type、Cache-Control を照合してから、取得したファイルを Nginx の配信元にする。Emulator は署名付き HTTPS を使い、ビルド中だけ起動する。AWS Emulator のテレメトリーは無効化している。`deploy/qa/web.Dockerfile` はパッケージのバージョン（現在は 1.0.1207-1）と amd64・arm64 の SHA-256 を固定し、配備データの生成前に対象アーキテクチャーのパッケージを検証する。更新時は同じ Dockerfile のバージョンと両方の SHA-256 を合わせて更新し、QA ビルドで検証する。

Cloudflare Tunnel の ingress は認証 QA を `http://127.0.0.1:13667`、メールキャッチャーを `http://127.0.0.1:13668` に接続する。共有 QA の `qa.env` で `COMPOSE_PROFILES=qa-tunnel` を有効にし、トークンを `/etc/taskly-auth-qa/tunnel.token` に置く。コネクターは Web コンテナとネットワーク名前空間を共有し、認証の Tunnel 専用リスナーはその中のループバックに束縛する。旧ホストネットワークのコネクターから移行する際は、新コネクターの接続と両ホスト名の応答を確認してから旧コネクターを停止する。

[DB-IP City Lite MMDB](login-history.md#本番導入と月次更新) を公式チェックサムで照合して配置する。`qa.env` の `QA_GEOIP_DIR` にホスト上のデータベースディレクトリ、`QA_GEOIP_MMDB_PATH` に `/geoip/` 以下の版付きファイルパスを設定する。新しい版に切り替えたときは、稼働中のリリースの Compose で `auth` コンテナを再作成して読み直す。

CI は隔離した Compose 環境でメールコード発行・受信、認可コード交換、UserInfo、コールバック再利用の拒否、元のクライアントからの再開を検証する。QA VM で同じ検証を行うには、`sudo python3 /srv/taskly-auth-qa/current/deploy/qa/smoke.py` を実行する。
