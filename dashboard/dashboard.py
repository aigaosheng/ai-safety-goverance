import streamlit as st
import requests
import json
from collections import Counter
import pandas as pd

API_BASE = "http://localhost:8000"

st.set_page_config(page_title="AI Governance Dashboard", layout="wide")
st.title("AI Governance Dashboard — PII & Compliance")

# --- Section 1: Recent audits ---
st.header("Recent Audit Records (Last 50)")
try:
    resp = requests.get(f"{API_BASE}/ai/audit", params={"last_n":50})
    resp.raise_for_status()
    records = resp.json()
except:
    records = []

pii_counter = Counter()

for r in records:
    with st.expander(f"ID: {r.get('id')} | user: {r.get('user')} | result: {r.get('result','NA')}"):
        st.json(r)
        pii_list = r.get("pii_detected", [])
        if pii_list:
            st.subheader("Detected PII")
            highlighted_text = r.get("messages",[{}])[0].get("content","")
            for pii in pii_list:
                highlighted_text = highlighted_text.replace(pii['text'], f"**{pii['text']}**")
                pii_counter[pii['type']] +=1
            st.markdown(highlighted_text)

# --- Section 2: PII Heatmap ---
if pii_counter:
    st.header("PII Type Heatmap")
    df = pd.DataFrame.from_dict(pii_counter, orient='index', columns=["count"])
    st.bar_chart(df)

# --- Section 3: Ad-hoc Prompt Check ---
st.header("Run Ad-hoc Prompt Check")
text_input = st.text_area("Enter prompt to check for PII & compliance")
user_id_input = st.text_input("User ID", value="dashboard_user")

if st.button("Check Prompt"):
    payload = {
        "user_id": user_id_input,
        "model":"llama3",
        "messages":[{"role":"user","content": text_input}]
    }
    try:
        resp = requests.post(f"{API_BASE}/ai/chat", json=payload, timeout=20)
        if resp.status_code == 200:
            st.success("Prompt passed pre-check and model responded")
            st.json(resp.json())
        else:
            detail = resp.json().get("detail",{})
            st.warning("Blocked by Pre-Check or Post-Check")
            st.json(detail)
            # Display PII highlights
            pii_list = detail.get("pii", [])
            highlighted = text_input
            for pii in pii_list:
                highlighted = highlighted.replace(pii['text'], f"**{pii['text']}**")
            st.markdown(highlighted)
            # Human approval buttons
            if pii_list:
                if st.button("Approve anyway"):
                    st.info("Human approved — log for audit")
                if st.button("Ignore"):
                    st.info("Human ignored — request discarded")
    except Exception as e:
        st.error(str(e))
