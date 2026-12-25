import os
import sys

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.runtime import ApexRuntime


os.environ.setdefault("APEX_TRAFFIC_MODE", "synthetic")
os.environ.setdefault("APEX_REAL_FIREWALL", "0")
os.environ.setdefault("APEX_DB_PATH", "/tmp/apex.db")


@st.cache_resource
def get_runtime():
    runtime = ApexRuntime.from_env()
    runtime.start()
    return runtime


st.set_page_config(page_title="APEX Protocol", layout="wide")
st.title("APEX Protocol")
st.caption("AI-assisted intrusion prevention demo - synthetic traffic only")

runtime = get_runtime()
st_autorefresh(interval=1000, key="apex_refresh")
payload = runtime.process_tick()

threat = payload["threat"]

metric_columns = st.columns(4)
metric_columns[0].metric("Posture", payload["posture_score"])
metric_columns[1].metric("Packets / sec", f"{payload['pps']:.1f}")
metric_columns[2].metric("Risk", threat["risk_score"])
metric_columns[3].metric("Status", payload["status"].upper())

st.subheader("Threat status")
st.progress(min(100, max(0, threat["risk_score"])))
st.write(threat["attack_label"])
st.write(threat["reason"])

left, right = st.columns(2)
with left:
    st.subheader("Traffic metrics")
    st.metric("Z-score", f"{payload['z_score']:.2f}")
    st.metric("SYN ratio", f"{payload['syn_ratio']:.3f}")
    st.metric("Port entropy", f"{payload['port_entropy']:.3f}")

with right:
    st.subheader("Generate simulated attack")
    attack = st.selectbox("Attack type", ["SYN flood", "Port scan", "Traffic burst"])
    count = st.slider("Packet count", 50, 500, 180)

    if st.button("Inject attack"):
        if attack == "SYN flood":
            runtime.sniffer.inject_syn_flood(count=count)
        elif attack == "Port scan":
            runtime.sniffer.inject_port_scan(count=count)
        else:
            runtime.sniffer.inject_burst(count=count)
        st.success(f"{attack} injected. This traffic is simulated.")

st.subheader("Recent security events")
events = runtime.db.list_events(limit=50)
if events:
    columns = [
        "iso_time",
        "source_ip",
        "attack_label",
        "risk_score",
        "severity",
        "recommended_action",
        "action_taken",
    ]
    st.dataframe(pd.DataFrame(events)[columns], use_container_width=True)
else:
    st.info("No security events yet.")
