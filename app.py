import os
import joblib
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from src.url_extractor import extract_url_features
from src.model_loader import get_model_artifact

st.set_page_config(
    page_title="Phishing URL Detector • AI Threat Scanner",
    page_icon="🛡️",
    layout="wide",
)

st.markdown("""
<style>
    .stApp { background-color: #0B1120; color: #F8FAFC; }
    .stTabs [data-baseweb="tab"] { color: #CBD5E1 !important; font-weight: 600; }
    .stTabs [aria-selected="true"] { color: #F87171 !important; }
    div.stButton > button { background-color: #1E293B !important; color: #F8FAFC !important; border: 1px solid #334155 !important; }
    div.stButton > button:hover { border-color: #60A5FA !important; color: #FFFFFF !important; }
    label, .stTextInput label { color: #E2E8F0 !important; }
    .stTabs [data-baseweb="tab"] { color: #CBD5E1 !important; font-weight: 600; }
    .stTabs [aria-selected="true"] { color: #F87171 !important; }
    div.stButton > button { background-color: #1E293B !important; color: #F8FAFC !important; border: 1px solid #334155 !important; }
    div.stButton > button:hover { border-color: #60A5FA !important; color: #FFFFFF !important; }
    label, .stTextInput label { color: #E2E8F0 !important; }
    .hero-box {
        background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
        border: 1px solid #334155;
        border-radius: 14px;
        padding: 24px 28px;
        margin-bottom: 20px;
    }
    .verdict-safe {
        background: rgba(16, 185, 129, 0.14);
        border: 1px solid #10B981;
        color: #34D399;
        padding: 16px 20px;
        border-radius: 12px;
        font-size: 20px;
        font-weight: 700;
    }
    .verdict-danger {
        background: rgba(239, 68, 68, 0.14);
        border: 1px solid #EF4444;
        color: #F87171;
        padding: 16px 20px;
        border-radius: 12px;
        font-size: 20px;
        font-weight: 700;
    }
    .flag-pill {
        display: inline-block;
        padding: 6px 12px;
        margin: 4px 6px 4px 0;
        border-radius: 999px;
        font-size: 13px;
        font-weight: 600;
    }
    .flag-warn { background: rgba(239, 68, 68, 0.18); color: #FCA5A5; border: 1px solid #EF4444; }
    .flag-ok { background: rgba(16, 185, 129, 0.18); color: #6EE7B7; border: 1px solid #10B981; }
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def load_artifact():
    return get_model_artifact()

artifact = load_artifact()
clf = artifact["model"]
feature_cols = artifact["features"]

def predict_single_url(raw_url: str):
    feats = extract_url_features(raw_url)
    row = pd.DataFrame([[feats.get(c, 0) for c in feature_cols]], columns=feature_cols)
    prob_phishing = float(clf.predict_proba(row)[0][1])

    # Heuristic boost for obvious high-risk indicators not in base lexical subset
    heuristic_score = 0.0
    if feats["domain_in_ip"] == 1:
        heuristic_score += 0.25
    if feats["risky_tld"] == 1:
        heuristic_score += 0.15
    if feats["suspicious_keyword"] == 1 and feats["tls_ssl_certificate"] == 0:
        heuristic_score += 0.15
    if feats["qty_at_url"] > 0:
        heuristic_score += 0.20

    risk_pct = min(99.9, round((prob_phishing * 0.8 + heuristic_score) * 100, 1))
    is_phishing = risk_pct >= 50.0
    return is_phishing, risk_pct, feats

def make_risk_gauge(risk_pct: float):
    color = "#EF4444" if risk_pct >= 50 else ("#F59E0B" if risk_pct >= 30 else "#10B981")
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=risk_pct,
        number={"suffix": "%", "font": {"size": 38, "color": "#F8FAFC"}},
        title={"text": "Phishing Risk Score", "font": {"size": 16, "color": "#94A3B8"}},
        gauge={
            "axis": {"range": list((0, 100)), "tickcolor": "#64748B"},
            "bar": {"color": color},
            "bgcolor": "#1E293B",
            "steps": [
                {"range": list((0, 30)), "color": "rgba(16,185,129,0.2)"},
                {"range": list((30, 50)), "color": "rgba(245,158,11,0.2)"},
                {"range": list((50, 100)), "color": "rgba(239,68,68,0.2)"},
            ],
        },
    ))
    fig.update_layout(height=270, margin=dict(l=20, r=20, t=40, b=10), paper_bgcolor="rgba(0,0,0,0)", font={"color": "#F8FAFC"})
    return fig

st.markdown("""
<div class="hero-box">
    <h1 style="margin:0; font-size:30px;">🛡️ AI Phishing URL Threat Scanner</h1>
    <p style="margin:6px 0 0 0; color:#94A3B8;">Real-time lexical feature extraction & Random Forest threat classification (trained on 58,000+ URLs).</p>
</div>
""", unsafe_allow_html=True)

for key in ["scan_result", "batch_df"]:
    if key not in st.session_state:
        st.session_state[key] = None

tab1, tab2, tab3 = st.tabs(["🔍 Live URL Scanner", "📂 Batch CSV Scanner", "📊 Model Performance"])

with tab1:
    col_in, col_ex = st.columns([2.2, 1])
    with col_in:
        url_input = st.text_input("Enter a URL to inspect:", placeholder="e.g. http://secure-paypal-login-verify.tk")
    with col_ex:
        st.markdown("**Quick Test Samples:**")
        c1, c2 = st.columns(2)
        if c1.button("🚨 Test Phishing"):
            url_input = "http://192.168.1"
        if c2.button("✅ Test Safe"):
            url_input = "https://github.com"

    if st.button("Scan URL Now →", type="primary") or url_input:
        if url_input.strip():
            is_phish, risk_pct, feats = predict_single_url(url_input)
            st.session_state.scan_result = {
                "url": url_input.strip(),
                "is_phish": is_phish,
                "risk_pct": risk_pct,
                "feats": feats,
            }

    if st.session_state.scan_result:
        res = st.session_state.scan_result
        st.markdown("---")
        g1, g2 = st.columns([1, 1.4])
        with g1:
            st.plotly_chart(make_risk_gauge(res["risk_pct"]), use_container_width=True)
        with g2:
            if res["is_phish"]:
                st.markdown(f'<div class="verdict-danger">🚨 HIGH RISK — Likely Phishing URL ({res["risk_pct"]}% Risk)</div>', unsafe_allow_html=True)
            else:
                st.markdown(f'<div class="verdict-safe">✅ LOW RISK — Likely Legitimate URL ({res["risk_pct"]}% Risk)</div>', unsafe_allow_html=True)

            st.markdown("#### 🔎 Security & Lexical Signals")
            f = res["feats"]
            signals = [
                ("HTTPS Enabled", f["tls_ssl_certificate"] == 1, True),
                ("Raw IP Address in Domain", f["domain_in_ip"] == 1, False),
                ("Suspicious Keywords (login/verify/bank)", f["suspicious_keyword"] == 1, False),
                ("High-Risk TLD (.tk/.xyz/.top)", f["risky_tld"] == 1, False),
                ("Contains '@' Redirect Symbol", f["qty_at_url"] > 0, False),
                (f"Excessive URL Length ({f['length_url']} chars)", f["length_url"] > 75, False),
                (f"Multiple Subdomains ({f['subdomain_count']})", f["subdomain_count"] >= 3, False),
            ]
            pills_html = ""
            for label, active, good_when_true in signals:
                is_good = active if good_when_true else not active
                cls = "flag-ok" if is_good else "flag-warn"
                icon = "✅" if is_good else "⚠️"
                pills_html += f'<span class="flag-pill {cls}">{icon} {label}</span>'
            st.markdown(pills_html, unsafe_allow_html=True)

            with st.expander("View Raw Extracted Feature Vector"):
                st.json(f)

with tab2:
    st.subheader("📂 Bulk URL Scanner (CSV)")
    st.caption("Upload a CSV file containing a `url` column to classify hundreds of links at once.")
    csv_file = st.file_uploader("Upload CSV", type=["csv"])
    if csv_file is not None:
        df_in = pd.read_csv(csv_file)
        if "url" not in df_in.columns:
            st.error("CSV must contain a column named `url`.")
        else:
            rows = []
            for u in df_in["url"].dropna().astype(str):
                is_p, r_pct, _ = predict_single_url(u)
                rows.append({"url": u, "verdict": "Phishing" if is_p else "Legitimate", "risk_score_%": r_pct})
            st.session_state.batch_df = pd.DataFrame(rows)

    if st.session_state.batch_df is not None:
        st.dataframe(st.session_state.batch_df, use_container_width=True)
        st.download_button(
            "📥 Download Scan Results CSV",
            data=st.session_state.batch_df.to_csv(index=False),
            file_name="phishing_scan_results.csv",
            mime="text/csv",
        )

with tab3:
    st.subheader("📊 Model Architecture & Evaluation")
    m1, m2, m3 = st.columns(3)
    m1.metric("Full-Feature RF Accuracy", "95.8%")
    m2.metric("Real-Time Lexical RF Accuracy", "90.0%")
    m3.metric("Training Dataset Size", "58,645 URLs")
    if os.path.exists("confusion_matrix.png"):
        st.image("confusion_matrix.png", caption="Confusion Matrix — Random Forest Classifier (11,729 Test Samples)", width=520)

st.markdown("---")
st.caption("Phishing URL Threat Scanner • Developed by Aroon Kumar Maheshwari • Python • Scikit-Learn • Streamlit")




