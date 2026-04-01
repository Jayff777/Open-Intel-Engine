import streamlit as st
import asyncio
import json
from datetime import datetime
from core.ioc_detector import detect_ioc_type
from core.enricher import enrich_ioc
from core.analyzer import analyze_with_claude
from core.scorer import compute_risk_score
from ui.dashboard import render_dashboard
from ui.sidebar import render_sidebar

st.set_page_config(
    page_title="OpenIntel Engine",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load custom CSS
with open("ui/style.css") as f:
    st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

# Header
st.markdown("""
<div class="oie-header">
  <div class="oie-logo">
    <span class="logo-ring"></span>
    <span class="logo-dot"></span>
  </div>
  <div class="oie-title">
    <h1>OpenIntel Engine</h1>
    <p class="oie-subtitle">// Cyber Threat Intelligence · IOC Analysis Platform</p>
  </div>
  <div class="oie-live"><span class="live-dot"></span>LIVE OSINT</div>
</div>
""", unsafe_allow_html=True)

# Sidebar config
api_keys = render_sidebar()

# Main search
st.markdown('<div class="search-section">', unsafe_allow_html=True)
col1, col2 = st.columns([5, 1])
with col1:
    ioc_input = st.text_input(
        label="IOC Input",
        placeholder="Enter IP address, domain, URL, or file hash (MD5 / SHA1 / SHA256)…",
        label_visibility="collapsed",
        key="ioc_input"
    )
with col2:
    analyze_btn = st.button("🔍 Analyze", type="primary", use_container_width=True)
st.markdown('</div>', unsafe_allow_html=True)

# Auto-detect type display
if ioc_input:
    ioc_type = detect_ioc_type(ioc_input.strip())
    type_colors = {
        "IPv4": "#00ffaa", "IPv6": "#00ffaa", "Domain": "#00ccff",
        "URL": "#ffb347", "MD5": "#ff6b9d", "SHA1": "#ff6b9d", "SHA256": "#ff6b9d",
        "Unknown": "#888"
    }
    color = type_colors.get(ioc_type, "#888")
    st.markdown(
        f'<div class="type-detect">Detected: <span style="color:{color};font-weight:700">{ioc_type}</span></div>',
        unsafe_allow_html=True
    )

# Analysis
if analyze_btn and ioc_input:
    ioc = ioc_input.strip()
    ioc_type = detect_ioc_type(ioc)

    if ioc_type == "Unknown":
        st.error("⚠ Could not detect IOC type. Please enter a valid IP, domain, URL, or file hash.")
    else:
        # Progress tracking
        progress_bar = st.progress(0, text="Initializing intelligence pipeline…")
        status_container = st.empty()

        def update_progress(pct, msg):
            progress_bar.progress(pct, text=msg)

        with st.spinner(""):
            try:
                # Step 1: Enrich
                update_progress(10, "🔍 Querying threat intelligence sources…")
                raw_data = enrich_ioc(ioc, ioc_type, api_keys, update_progress)

                # Step 2: Score
                update_progress(70, "📊 Computing risk score…")
                scored = compute_risk_score(raw_data, ioc_type)

                # Step 3: Claude AI Analysis
                update_progress(80, "🧠 Running Claude AI CTI analysis…")
                anthropic_key = api_keys.get("anthropic", "")
                intel = analyze_with_claude(ioc, ioc_type, raw_data, scored, anthropic_key)

                update_progress(95, "🖥 Rendering dashboard…")

                # Store in session
                st.session_state["last_result"] = {
                    "ioc": ioc,
                    "ioc_type": ioc_type,
                    "raw_data": raw_data,
                    "scored": scored,
                    "intel": intel,
                    "timestamp": datetime.utcnow().isoformat()
                }

                progress_bar.progress(100, text="✅ Analysis complete")
                status_container.empty()

            except Exception as e:
                progress_bar.empty()
                st.error(f"Analysis failed: {e}")

# Render dashboard if results exist
if "last_result" in st.session_state:
    r = st.session_state["last_result"]
    render_dashboard(r["ioc"], r["ioc_type"], r["raw_data"], r["scored"], r["intel"], r["timestamp"])
