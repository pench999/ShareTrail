from __future__ import annotations

import bz2
import os
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from parser import parse_lines


LOG_DIR = Path(os.environ.get("SHARETRAIL_LOG_DIR", "/logs"))
LOG_EXTENSIONS = (".log", ".txt", ".bz2")
DISPLAY_ROW_LIMIT = int(os.environ.get("SHARETRAIL_DISPLAY_ROW_LIMIT", "5000"))
DOWNLOAD_ROW_LIMIT = int(os.environ.get("SHARETRAIL_DOWNLOAD_ROW_LIMIT", "100000"))
EXPORT_DIR = LOG_DIR / "exports"
EVENT_COLUMNS = [
    "timestamp",
    "user",
    "client_ip",
    "share",
    "audit_category",
    "operation_label",
    "result_label",
    "audit_reason",
    "path",
    "dest_path",
]
DISPLAY_COLUMNS = {
    "timestamp": "日時",
    "user": "ユーザー",
    "client_ip": "接続元IP",
    "share": "共有名",
    "audit_category": "監査分類",
    "operation_label": "操作",
    "result_label": "結果",
    "audit_reason": "監査理由",
    "path": "パス",
    "dest_path": "変更後パス",
}


def read_uploaded_log(uploaded_file) -> list[str]:
    data = uploaded_file.read()
    if uploaded_file.name.lower().endswith(".bz2"):
        data = bz2.decompress(data)
    return data.decode("utf-8", errors="replace").splitlines()


def read_log_file(path: Path) -> list[str]:
    data = path.read_bytes()
    if path.name.lower().endswith(".bz2"):
        data = bz2.decompress(data)
    return data.decode("utf-8", errors="replace").splitlines()


def list_server_logs(log_dir: Path) -> list[Path]:
    if not log_dir.exists() or not log_dir.is_dir():
        return []
    return sorted(
        (
            path
            for path in log_dir.rglob("*")
            if path.is_file() and path.name.lower().endswith(LOG_EXTENSIONS)
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )


def export_full_csv(df: pd.DataFrame) -> Path:
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    export_path = EXPORT_DIR / f"sharetrail_export_{datetime.now():%Y%m%d_%H%M%S}.csv.gz"
    df.to_csv(export_path, index=False, encoding="utf-8-sig", compression="gzip")
    return export_path


st.set_page_config(page_title="ShareTrail", layout="wide")

st.title("ShareTrail")

source = st.radio(
    "ログの読み込み方法",
    ["サーバ上のログを選択", "ファイルをアップロード"],
    horizontal=True,
)
year = st.number_input("ログの年", min_value=2000, max_value=2100, value=datetime.now().year)

content: list[str] | None = None

if source == "サーバ上のログを選択":
    server_logs = list_server_logs(LOG_DIR)
    if not server_logs:
        st.info(f"{LOG_DIR} 配下にログファイルが見つかりませんでした。")
        st.stop()

    labels = [str(path.relative_to(LOG_DIR)) for path in server_logs]
    selected_label = st.selectbox("ログファイル", labels)
    selected_path = server_logs[labels.index(selected_label)]

    try:
        content = read_log_file(selected_path)
    except OSError:
        st.error("ログファイルを読み込めませんでした。ファイル形式や権限を確認してください。")
        st.stop()
else:
    uploaded = st.file_uploader("Samba auditログ", type=["log", "txt", "bz2"])
    if uploaded is None:
        st.info("Samba auditログをアップロードしてください。")
        st.stop()

    try:
        content = read_uploaded_log(uploaded)
    except OSError:
        st.error("ログファイルを読み込めませんでした。ファイル形式を確認してください。")
        st.stop()

events = parse_lines(content, int(year))

if not events:
    st.warning("Samba auditイベントが見つかりませんでした。")
    st.stop()

df = pd.DataFrame([asdict(event) for event in events])
df["timestamp"] = pd.to_datetime(df["timestamp"])

with st.sidebar:
    st.header("絞り込み")
    users = sorted(df["user"].dropna().unique())
    operation_options = {
        label: sorted(group["operation"].unique())
        for label, group in df[["operation", "operation_label"]]
        .drop_duplicates()
        .sort_values("operation_label")
        .groupby("operation_label")
    }
    result_options = {
        label: sorted(group["result"].unique())
        for label, group in df[["result", "result_label"]]
        .drop_duplicates()
        .sort_values("result_label")
        .groupby("result_label")
    }

    selected_users = st.multiselect("ユーザー", users)
    selected_categories = st.multiselect(
        "監査分類",
        ["重要", "ACL変更", "中程度", "低", "その他"],
        default=["重要", "ACL変更"],
    )
    selected_operation_labels = st.multiselect("操作", list(operation_options))
    selected_result_labels = st.multiselect(
        "結果",
        list(result_options),
        default=["成功"] if "成功" in result_options else [],
    )
    keyword = st.text_input("パス検索")

filtered = df.copy()
if selected_users:
    filtered = filtered[filtered["user"].isin(selected_users)]
if selected_categories:
    filtered = filtered[filtered["audit_category"].isin(selected_categories)]
selected_operations = [
    operation
    for label in selected_operation_labels
    for operation in operation_options[label]
]
if selected_operations:
    filtered = filtered[filtered["operation"].isin(selected_operations)]
selected_results = [
    result
    for label in selected_result_labels
    for result in result_options[label]
]
if selected_results:
    filtered = filtered[filtered["result"].isin(selected_results)]
if keyword:
    mask = filtered["path"].str.contains(keyword, case=False, na=False)
    mask |= filtered["dest_path"].fillna("").str.contains(keyword, case=False, na=False)
    filtered = filtered[mask]

metric_cols = st.columns(4)
metric_cols[0].metric("イベント数", f"{len(filtered):,}")
metric_cols[1].metric("ユーザー数", f"{filtered['user'].nunique():,}")
metric_cols[2].metric("接続元IP数", f"{filtered['client_ip'].nunique():,}")
metric_cols[3].metric("ファイル数", f"{filtered['path'].nunique():,}")

tab_events, tab_summary = st.tabs(["イベント一覧", "集計"])

with tab_events:
    event_table = (
        filtered[EVENT_COLUMNS]
        .sort_values("timestamp", ascending=False)
        .rename(columns=DISPLAY_COLUMNS)
    )
    display_table = event_table.head(DISPLAY_ROW_LIMIT)
    if len(event_table) > DISPLAY_ROW_LIMIT:
        st.info(
            f"イベント一覧はPCの負荷を抑えるため最新 {DISPLAY_ROW_LIMIT:,} 件のみ表示しています。"
            " 全件が必要な場合はサーバ側CSV出力を使用してください。"
        )

    download_cols = st.columns([1, 1, 3])
    if len(event_table) <= DOWNLOAD_ROW_LIMIT:
        csv_data = event_table.to_csv(index=False).encode("utf-8-sig")
        download_cols[0].download_button(
            "表示条件のCSVをダウンロード",
            data=csv_data,
            file_name="sharetrail_events.csv",
            mime="text/csv",
        )
    else:
        download_cols[0].button(
            "表示条件のCSVをダウンロード",
            disabled=True,
            help=f"{DOWNLOAD_ROW_LIMIT:,} 件を超えるため、ブラウザ直接ダウンロードは無効です。",
        )

    if download_cols[1].button("全件CSVをサーバに出力"):
        export_path = export_full_csv(event_table)
        st.success(f"CSVをサーバに出力しました: {export_path}")

    st.dataframe(
        display_table,
        use_container_width=True,
        hide_index=True,
    )

with tab_summary:
    left, right = st.columns(2)
    left.subheader("ユーザー別")
    left.bar_chart(filtered.groupby("user").size().sort_values(ascending=False).head(20))
    right.subheader("操作別")
    right.bar_chart(filtered.groupby("operation_label").size().sort_values(ascending=False))

    st.subheader("監査分類別")
    st.bar_chart(filtered.groupby("audit_category").size().sort_values(ascending=False))

    st.subheader("上位フォルダ別")
    st.dataframe(
        filtered.groupby("top_folder").size().sort_values(ascending=False).rename("イベント数"),
        use_container_width=True,
    )
