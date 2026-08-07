# ShareTrail

ShareTrail は、Samba サーバーの audit ログをブラウザ上で検索・集計するためのローカル Web アプリです。

主に以下の用途を想定しています。

- 共有フォルダ上の削除、名前変更、権限変更などの操作確認
- ユーザー別、操作別、上位フォルダ別の集計
- 特定ファイル名やパスをキーワードで検索
- `.log` / `.txt` / `.bz2` 形式の Samba audit ログ確認

## 起動方法

```bash
cd ~/ShareTrail
docker compose up -d --build
```

起動後、ブラウザで以下を開きます。

```text
http://192.168.22.76:8501
```

ローカルホスト上で確認する場合は以下です。

```text
http://localhost:8501
```

## ログの読み込み方法

画面上で以下のどちらかを選択できます。

- サーバ上のログを選択
- ファイルをアップロード

### サーバ上のログを選択

Docker コンテナ内の `/logs` 配下を自動的にスキャンし、対象ログファイルを一覧表示します。

対象ファイルは以下です。

```text
.log
.txt
.bz2
```

サブディレクトリ内のログも対象です。

例:

```text
/logs/smb-audit.log
/logs/smb-audit.log.0.bz2
/logs/archive/2026-08-04.log.bz2
```

画面では次のように相対パスで表示されます。

```text
smb-audit.log
smb-audit.log.0.bz2
archive/2026-08-04.log.bz2
```

現在は、選択した 1 ファイルのみを読み込みます。ディレクトリ内の全ファイルを自動でまとめて読む仕様ではありません。

### ログディレクトリの指定

ホスト側のログディレクトリは、起動時に `SHARETRAIL_HOST_LOG_DIR` で指定します。

```bash
cd ~/ShareTrail
SHARETRAIL_HOST_LOG_DIR=/var/log/samba docker compose up -d --build
```

指定したディレクトリは、コンテナ内の `/logs` に読み取り専用でマウントされます。

環境変数を指定しない場合は、プロジェクト配下の `./logs` が使用されます。

```text
~/ShareTrail/logs
```

### ファイルをアップロード

画面からログファイルを直接アップロードできます。

対応形式:

```text
.log
.txt
.bz2
```

`.bz2` ファイルは自動的に展開して読み込みます。

## 対応しているログ形式

以下のような Samba audit ログを想定しています。

```text
Aug  5 07:27:44 hch-filesrv smbd_audit: DOMAIN\user|client_ip|server_ip|share|operation|result|path
```

`rename` の場合は、変更前パスと変更後パスを持つ形式にも対応しています。

```text
Aug  5 07:27:44 hch-filesrv smbd_audit: DOMAIN\user|client_ip|server_ip|share|rename|ok|old_path|new_path
```

## 画面機能

### イベント一覧

以下の項目を一覧表示します。

- 日時
- ユーザー
- 接続元 IP
- 共有名
- 操作
- 結果
- パス
- 変更後パス

### 絞り込み

サイドバーで以下の条件を指定できます。

- ユーザー
- 操作
- 結果
- パス検索

### 集計

以下の集計を表示します。

- ユーザー別
- 操作別
- 上位フォルダ別

## 操作名の日本語表示

画面上では、一部の Samba operation を日本語で表示します。

例:

```text
rename -> 名前の変更
unlink -> 削除
mkdir -> フォルダ作成
rmdir -> フォルダ削除
read / pread -> 読み取り
write / pwrite -> 書き込み
chmod -> 権限変更
chown -> 所有者変更
ok -> 成功
fail -> 失敗
```

内部データでは元の operation 値を保持しています。

## 開発メモ

主要ファイル:

```text
app.py              Streamlit 画面
parser.py           Samba audit ログのパーサ
docker-compose.yml  Docker 起動設定
Dockerfile          アプリコンテナ定義
requirements.txt    Python 依存関係
```

構文チェック:

```bash
docker compose exec -T app python -m py_compile app.py parser.py
```

テスト実行:

```bash
docker compose exec -T app pytest -q
```

コンテナ状態確認:

```bash
docker compose ps
```

ログ確認:

```bash
docker compose logs --tail=100 app
```

## 簡易 syslog 受信

検証用に syslog 受信コンテナを同梱しています。

受信ポート:

```text
5514/udp
5514/tcp
```

受信したログは以下に保存されます。

```text
~/ShareTrail/logs/syslog/remote.log
```

起動:

```bash
docker compose up -d --build syslog
```

テスト送信例:

```bash
logger -n 127.0.0.1 -P 5514 -d "ShareTrail syslog test"
```
