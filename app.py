from __future__ import annotations

from dataclasses import asdict
from datetime import datetime

import pandas as pd
import streamlit as st

from parser import parse_lines


st.set_page_config(page_title="ShareTrail", layout="wide")

st.title("ShareTrail")

uploaded = st.file_uploader("Samba audit log", type=["log", "txt"])
year = st.number_input("Log year", min_value=2000, max_value=2100, value=datetime.now().year)

if uploaded is None:
    st.info("Upload a Samba audit log to start.")
    st.stop()

content = uploaded.read().decode("utf-8", errors="replace").splitlines()
events = parse_lines(content, int(year))

if not events:
    st.warning("No Samba audit events were found.")
    st.stop()

df = pd.DataFrame([asdict(event) for event in events])
df["timestamp"] = pd.to_datetime(df["timestamp"])

with st.sidebar:
    users = sorted(df["user"].dropna().unique())
    operations = sorted(df["operation"].dropna().unique())
    results = sorted(df["result"].dropna().unique())

    selected_users = st.multiselect("User", users)
    selected_operations = st.multiselect("Operation", operations)
    selected_results = st.multiselect("Result", results, default=["ok"] if "ok" in results else [])
    keyword = st.text_input("Path keyword")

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
metric_cols[0].metric("Events", f"{len(filtered):,}")
metric_cols[1].metric("Users", f"{filtered['user'].nunique():,}")
metric_cols[2].metric("Client IPs", f"{filtered['client_ip'].nunique():,}")
metric_cols[3].metric("Files", f"{filtered['path'].nunique():,}")

tab_events, tab_summary = st.tabs(["Events", "Summary"])

with tab_events:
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
        ].sort_values("timestamp", ascending=False),
        use_container_width=True,
        hide_index=True,
    )

with tab_summary:
    left, right = st.columns(2)
    left.subheader("By User")
    left.bar_chart(filtered.groupby("user").size().sort_values(ascending=False).head(20))
    right.subheader("By Operation")
    right.bar_chart(filtered.groupby("operation").size().sort_values(ascending=False))

    st.subheader("By Top Folder")
    st.dataframe(
        filtered.groupby("top_folder").size().sort_values(ascending=False).rename("events"),
        use_container_width=True,
    )
