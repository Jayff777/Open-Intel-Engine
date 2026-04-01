import streamlit as st

def render_sidebar() -> dict:
    api_keys = {}

    with st.sidebar:
        st.markdown("""
        <div class="sidebar-header">
          <span class="sidebar-logo">⬡</span>
          <span class="sidebar-title">OpenIntel Engine</span>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("---")

        st.markdown("### 🔑 API Keys")
        st.markdown(
            '<p style="font-size:11px;color:#6a8880;font-family:monospace">Optional — more keys = richer analysis</p>',
            unsafe_allow_html=True
        )

        # Free sources info
        with st.expander("✅ Always-Free Sources (no key needed)", expanded=False):
            st.markdown("""
            - **IPinfo** — Geo, org, ASN
            - **BGPView** — ASN & routing
            - **HackerTarget** — DNS & reverse DNS
            - **URLhaus** (abuse.ch) — Malware URLs
            - **MalwareBazaar** (abuse.ch) — File hashes
            - **ThreatFox** (abuse.ch) — Threat feed
            - **Cloudflare DNS** — DNS records
            - **RDAP WHOIS** — Domain registration
            - **crt.sh** — Certificate transparency
            """)

        st.markdown("#### 🔐 Optional Keys (free tiers available)")

        api_keys["anthropic"] = st.text_input(
            "Anthropic (Claude AI)",
            type="password",
            placeholder="sk-ant-...",
            help="Powers AI CTI analysis. Get free at console.anthropic.com"
        )

        api_keys["virustotal"] = st.text_input(
            "VirusTotal",
            type="password",
            placeholder="Free key — virustotal.com",
            help="Multi-engine file/URL/IP/domain scanning"
        )

        api_keys["abuseipdb"] = st.text_input(
            "AbuseIPDB",
            type="password",
            placeholder="Free key — abuseipdb.com",
            help="IP abuse reports and confidence scores"
        )

        api_keys["greynoise"] = st.text_input(
            "GreyNoise",
            type="password",
            placeholder="Free community key",
            help="Internet noise classification for IPs"
        )

        api_keys["otx"] = st.text_input(
            "AlienVault OTX",
            type="password",
            placeholder="Free key — otx.alienvault.com",
            help="Community threat pulses and IOC intel"
        )

        api_keys["urlscan"] = st.text_input(
            "URLScan.io",
            type="password",
            placeholder="Free key — urlscan.io",
            help="URL scanning and screenshot analysis"
        )

        api_keys["securitytrails"] = st.text_input(
            "SecurityTrails",
            type="password",
            placeholder="Free tier available",
            help="Historical DNS and subdomain data"
        )

        st.markdown("---")

        # IOC History
        if "history" in st.session_state and st.session_state["history"]:
            st.markdown("### 🕓 Recent IOCs")
            for item in reversed(st.session_state["history"][-8:]):
                col1, col2 = st.columns([3, 1])
                with col1:
                    st.markdown(
                        f'<div class="hist-item" title="{item["ioc"]}">{item["ioc"][:24]}{"…" if len(item["ioc"])>24 else ""}</div>',
                        unsafe_allow_html=True
                    )
                with col2:
                    score = item.get("score", 0)
                    color = "#ff4455" if score >= 60 else "#ffb347" if score >= 30 else "#00ffaa"
                    st.markdown(
                        f'<span style="color:{color};font-size:12px;font-family:monospace;font-weight:700">{score}</span>',
                        unsafe_allow_html=True
                    )

        st.markdown("---")
        st.markdown(
            '<p style="font-size:10px;color:#4a6860;text-align:center;font-family:monospace">OpenIntel Engine v2.0<br/>All sources free &amp; open</p>',
            unsafe_allow_html=True
        )

    return api_keys
