from __future__ import annotations

from dataclasses import asdict
from datetime import datetime

import pandas as pd
import streamlit as st

from parser import parse_lines


st.set_page_config(page_title="ShareTrail", layout="wide")

st.title("ShareTrail")

uploaded = st.file_uploader("Samba auditログ", type=["log", "txt"])
year = st.number_input("ログの年", min_value=2000, max_value=2100, value=datetime.now().year)

if uploaded is None:
    st.info("Samba auditログをアップロードしてください。")
    st.stop()

content = uploaded.read().decode("utf-8", errors="replace").splitlines()
events = parse_lines(content, int(year))

if not events:
    st.warning("Samba auditイベントが見つかりませんでした。")
    st.stop()

df = pd.DataFrame([asdict(event) for event in events])
df["timestamp"] = pd.to_datetime(df["timestamp"])

with st.sidebar:
    st.header("絞り込み")
    users = sorted(df["user"].dropna().unique())
    operations = sorted(df["operation"].dropna().unique())
    results = sorted(df["result"].dropna().unique())

    selected_users = st.multiselect("ユーザー", users)
    selected_operations = st.multiselect("操作", operations)
    selected_results = st.multiselect("結果", results, default=["ok"] if "ok" in results else [])
    keyword = st.text_input("パス検索")

filtered = df.copy()
if selected_users:
    filtered = filtered[filtered["user"].isin(selected_users)]
if selected_operations:
    filtered = filtered[filtered["operation"].isin(selected_operations)]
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
    display_columns = {
        "timestamp": "日時",
        "user": "ユーザー",
        "client_ip": "接続元IP",
        "share": "共有名",
        "operation": "操作",
        "result": "結果",
        "path": "パス",
        "dest_path": "変更後パス",
    }
    st.dataframe(
        filtered[
            [
                "timestamp",
                "user",
                "client_ip",
                "share",
                "operation",
                "result",
                "path",
                "dest_path",
            ]
        ]
        .sort_values("timestamp", ascending=False)
        .rename(columns=display_columns),
        use_container_width=True,
        hide_index=True,
    )

with tab_summary:
    left, right = st.columns(2)
    left.subheader("ユーザー別")
    left.bar_chart(filtered.groupby("user").size().sort_values(ascending=False).head(20))
    right.subheader("操作別")
    right.bar_chart(filtered.groupby("operation").size().sort_values(ascending=False))

    st.subheader("上位フォルダ別")
    st.dataframe(
        filtered.groupby("top_folder").size().sort_values(ascending=False).rename("イベント数"),
        use_container_width=True,
    )
