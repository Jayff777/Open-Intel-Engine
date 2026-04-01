import streamlit as st
import json
from datetime import datetime

def render_dashboard(ioc, ioc_type, raw_data, scored, intel, timestamp):
    """Full SOC-style intelligence dashboard."""

    score = intel.get("risk_score", scored.get("risk_score", 0))
    classification = intel.get("classification", scored.get("risk_classification", "Unknown"))
    confidence = intel.get("confidence_level", "Low")
    sources = raw_data.get("sources", {})
    verdicts = scored.get("source_verdicts", {})

    def score_color(s):
        if s >= 80: return "#ff4455"
        if s >= 60: return "#ff8844"
        if s >= 40: return "#ffb347"
        if s >= 20: return "#00ccff"
        return "#00ffaa"

    col = score_color(score)

    # Save to history
    if "history" not in st.session_state:
        st.session_state["history"] = []
    st.session_state["history"].append({"ioc": ioc, "type": ioc_type, "score": score})

    # ── HERO RISK CARD ────────────────────────────────────────────
    st.markdown(f"""
    <div class="hero-card">
      <div class="hero-left">
        <div class="hero-score" style="color:{col}">{score}<span class="hero-denom">/100</span></div>
        <div class="hero-badge" style="border-color:{col};color:{col}">{classification} Risk</div>
        <div class="hero-ioc">{ioc}</div>
        <div class="hero-meta">
          <span class="hero-tag">{ioc_type}</span>
          <span class="hero-tag">Confidence: {confidence}</span>
          <span class="hero-tag">{datetime.fromisoformat(timestamp).strftime('%Y-%m-%d %H:%M UTC')}</span>
        </div>
      </div>
      <div class="hero-bar-wrap">
        <div class="hero-bar-bg">
          <div class="hero-bar-fill" style="width:{score}%;background:{col}"></div>
        </div>
        <div class="hero-bar-labels">
          <span>0 — Benign</span><span>100 — Critical</span>
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    # ── METRIC STRIP ──────────────────────────────────────────────
    vt = verdicts.get("VirusTotal", {})
    ab = verdicts.get("AbuseIPDB", {})
    gn = verdicts.get("GreyNoise", {})
    mb = verdicts.get("MalwareBazaar", {})
    tf = verdicts.get("ThreatFox", {})
    uh = verdicts.get("URLhaus", {})

    m1, m2, m3, m4, m5 = st.columns(5)
    with m1:
        vt_mal = vt.get("malicious", "—")
        _metric("VirusTotal", f"{vt_mal} engines" if vt else "No key", "🔬",
                "red" if isinstance(vt_mal, int) and vt_mal > 0 else "green" if vt else "gray")
    with m2:
        ab_conf = ab.get("confidence")
        _metric("AbuseIPDB", f"{ab_conf}%" if ab_conf is not None else "No key / N/A", "🚨",
                "red" if isinstance(ab_conf, int) and ab_conf >= 50 else "green" if ab_conf is not None else "gray")
    with m3:
        gn_cls = gn.get("classification", "No key / N/A")
        _metric("GreyNoise", gn_cls.title() if gn_cls != "No key / N/A" else gn_cls, "📡",
                "red" if gn_cls == "malicious" else "green" if gn_cls == "benign" else "gray")
    with m4:
        mb_found = mb.get("found")
        _metric("MalwareBazaar", mb.get("signature", "Not found") if mb_found else "Clean / No key", "🧬",
                "red" if mb_found else "green" if mb else "gray")
    with m5:
        uh_status = uh.get("status", "—")
        uh_listed = uh_status in ("is_host", "isknown", "is_url")
        _metric("URLhaus", f"LISTED ({uh.get('url_count',0)} URLs)" if uh_listed else uh_status or "Clean", "☣️",
                "red" if uh_listed else "green" if uh else "gray")

    st.markdown("---")

    # ── TABS ──────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "📋 Intelligence Report",
        "🔬 Source Evidence",
        "🌐 Infrastructure",
        "🕐 Timeline",
        "🧬 Raw Data",
        "📤 Export"
    ])

    # ── TAB 1: INTELLIGENCE REPORT ────────────────────────────────
    with tab1:
        st.markdown('<div class="section-header">Executive Summary</div>', unsafe_allow_html=True)
        st.markdown(f'<div class="summary-box">{intel.get("executive_summary","—")}</div>', unsafe_allow_html=True)

        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown('<div class="section-header">Key Findings</div>', unsafe_allow_html=True)
            for finding in (intel.get("key_findings") or []):
                sev = "🔴" if any(k in finding.lower() for k in ["malicious","malware","c2","trojan","ransomware","phish","listed"]) else \
                      "🟡" if any(k in finding.lower() for k in ["suspect","scanner","anomal","unusual"]) else "🔵"
                st.markdown(f'<div class="finding-item">{sev} {finding}</div>', unsafe_allow_html=True)

        with col_b:
            st.markdown('<div class="section-header">Behavioral Profile</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="summary-box">{intel.get("behavior","—")}</div>', unsafe_allow_html=True)

            ctx = intel.get("campaign_context", {})
            if ctx.get("malware_family") or ctx.get("threat_actor"):
                st.markdown('<div class="section-header" style="margin-top:1rem">Campaign Context</div>', unsafe_allow_html=True)
                if ctx.get("threat_actor"):
                    st.markdown(f'<div class="kv-row"><span class="kv-k">Threat Actor</span><span class="kv-v red">{ctx["threat_actor"]}</span></div>', unsafe_allow_html=True)
                if ctx.get("malware_family"):
                    st.markdown(f'<div class="kv-row"><span class="kv-k">Malware Family</span><span class="kv-v red">{ctx["malware_family"]}</span></div>', unsafe_allow_html=True)
                for c in (ctx.get("associated_campaigns") or []):
                    st.markdown(f'<span class="tag-chip">{c}</span>', unsafe_allow_html=True)

        # MITRE ATT&CK
        mitre = intel.get("mitre_techniques", [])
        if mitre:
            st.markdown('<div class="section-header">MITRE ATT&CK Techniques</div>', unsafe_allow_html=True)
            cols = st.columns(min(len(mitre), 4))
            for i, t in enumerate(mitre[:8]):
                with cols[i % 4]:
                    st.markdown(f'<div class="mitre-tag">{t}</div>', unsafe_allow_html=True)

        # Contradictions
        contradictions = intel.get("contradictions", [])
        if contradictions:
            st.markdown('<div class="section-header">⚠ Signal Contradictions</div>', unsafe_allow_html=True)
            for c in contradictions:
                st.warning(c)

        # False positives
        fps = intel.get("false_positive_considerations", [])
        if fps:
            st.markdown('<div class="section-header">🛡 False Positive Considerations</div>', unsafe_allow_html=True)
            for f in fps:
                st.info(f)

        # Recommended Action
        st.markdown('<div class="section-header">✅ Recommended Action</div>', unsafe_allow_html=True)
        st.markdown(f'<div class="action-box">{intel.get("recommended_action","—")}</div>', unsafe_allow_html=True)

        steps = intel.get("remediation_steps", [])
        if steps:
            st.markdown('<div class="section-header">Remediation Steps</div>', unsafe_allow_html=True)
            for i, step in enumerate(steps, 1):
                st.markdown(f'<div class="step-item"><span class="step-num">{i}</span>{step}</div>', unsafe_allow_html=True)

    # ── TAB 2: SOURCE EVIDENCE ────────────────────────────────────
    with tab2:
        evidence = intel.get("evidence", [])
        if evidence:
            st.markdown('<div class="section-header">Evidence Layers</div>', unsafe_allow_html=True)
            header_cols = st.columns([1, 1.5, 4, 1, 1])
            for h, col_w in zip(["Layer","Source","Insight","Confidence","Weight"], header_cols):
                col_w.markdown(f'<span class="ev-hdr">{h}</span>', unsafe_allow_html=True)

            for ev in evidence:
                c1,c2,c3,c4,c5 = st.columns([1,1.5,4,1,1])
                conf = ev.get("confidence","")
                wt = ev.get("weight","")
                conf_color = "#00ffaa" if conf=="High" else "#ffb347" if conf=="Medium" else "#6a8880"
                wt_color = "#ff4455" if wt=="HIGH" else "#ffb347" if wt=="MEDIUM" else "#6a8880"
                c1.markdown(f'<span class="ev-layer">{ev.get("layer","")}</span>', unsafe_allow_html=True)
                c2.markdown(f'<span class="ev-source">{ev.get("source","")}</span>', unsafe_allow_html=True)
                c3.markdown(f'<span class="ev-insight">{ev.get("insight","")}</span>', unsafe_allow_html=True)
                c4.markdown(f'<span style="color:{conf_color};font-size:12px;font-family:monospace;font-weight:600">{conf}</span>', unsafe_allow_html=True)
                c5.markdown(f'<span style="color:{wt_color};font-size:12px;font-family:monospace;font-weight:700">{wt}</span>', unsafe_allow_html=True)
                st.markdown('<div class="ev-divider"></div>', unsafe_allow_html=True)
        else:
            st.info("No structured evidence available. Check Raw Data tab for source responses.")

        # Source verdicts cards
        st.markdown('<div class="section-header" style="margin-top:1.5rem">Source Verdicts</div>', unsafe_allow_html=True)
        vd = scored.get("source_verdicts", {})
        if vd:
            v_cols = st.columns(min(len(vd), 3))
            for i, (src, data) in enumerate(vd.items()):
                with v_cols[i % 3]:
                    _source_card(src, data)
        else:
            st.info("No verdicts computed. Try adding optional API keys for richer analysis.")

    # ── TAB 3: INFRASTRUCTURE ─────────────────────────────────────
    with tab3:
        ip_info = sources.get("ipinfo")
        bgpview = sources.get("bgpview")
        dns = sources.get("dns")
        rdap = sources.get("rdap")
        crtsh = sources.get("crtsh")

        col_geo, col_dns = st.columns(2)

        with col_geo:
            if ip_info and isinstance(ip_info, dict):
                st.markdown('<div class="section-header">Geographic & Network</div>', unsafe_allow_html=True)
                kv_pairs = [
                    ("IP", ip_info.get("ip","")),
                    ("Country", f"{ip_info.get('country','')} {ip_info.get('city','')}".strip()),
                    ("Region", ip_info.get("region","")),
                    ("Org / ISP", ip_info.get("org","")),
                    ("Hostname", ip_info.get("hostname","")),
                    ("Timezone", ip_info.get("timezone",""))
                ]
                for k, v in kv_pairs:
                    if v:
                        st.markdown(f'<div class="kv-row"><span class="kv-k">{k}</span><span class="kv-v">{v}</span></div>', unsafe_allow_html=True)

            if bgpview and isinstance(bgpview, dict):
                asns = bgpview.get("data", {}).get("asns", [])
                if asns:
                    st.markdown('<div class="section-header" style="margin-top:1rem">BGP / ASN</div>', unsafe_allow_html=True)
                    for a in asns[:3]:
                        st.markdown(f'<div class="kv-row"><span class="kv-k">AS{a.get("asn","")}</span><span class="kv-v">{a.get("name","")}</span></div>', unsafe_allow_html=True)

        with col_dns:
            if dns and isinstance(dns, dict):
                st.markdown('<div class="section-header">DNS Records</div>', unsafe_allow_html=True)
                for rtype, records in dns.items():
                    if records:
                        st.markdown(f'<div class="dns-type">{rtype}</div>', unsafe_allow_html=True)
                        for r in records[:5]:
                            data_val = r.get("data", "") if isinstance(r, dict) else str(r)
                            st.markdown(f'<div class="dns-record">{data_val}</div>', unsafe_allow_html=True)

            if rdap and isinstance(rdap, dict):
                st.markdown('<div class="section-header" style="margin-top:1rem">WHOIS / RDAP</div>', unsafe_allow_html=True)
                for ev in rdap.get("events", [])[:5]:
                    date = ev.get("eventDate","")[:10] if ev.get("eventDate") else ""
                    st.markdown(f'<div class="kv-row"><span class="kv-k">{ev.get("eventAction","")}</span><span class="kv-v">{date}</span></div>', unsafe_allow_html=True)
                ns_list = rdap.get("nameservers", [])
                if ns_list:
                    st.markdown(f'<div class="kv-row"><span class="kv-k">Nameservers</span><span class="kv-v">{", ".join(n.get("ldhName","") for n in ns_list[:4])}</span></div>', unsafe_allow_html=True)

        # crt.sh
        if crtsh and isinstance(crtsh, list) and len(crtsh) > 0:
            st.markdown('<div class="section-header">Certificate Transparency (crt.sh)</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="kv-row"><span class="kv-k">Total certs found</span><span class="kv-v">{len(crtsh)}</span></div>', unsafe_allow_html=True)
            unique_cns = list(set(c.get("common_name","") for c in crtsh[:30] if c.get("common_name")))[:10]
            for cn in unique_cns:
                st.markdown(f'<span class="tag-chip">{cn}</span>', unsafe_allow_html=True)

        # Correlation
        corr = intel.get("correlation_summary")
        if corr:
            st.markdown('<div class="section-header" style="margin-top:1rem">Correlation Summary</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="summary-box">{corr}</div>', unsafe_allow_html=True)

        rels = intel.get("ioc_relationships", [])
        if rels:
            st.markdown('<div class="section-header">IOC Relationships</div>', unsafe_allow_html=True)
            for r in rels:
                st.markdown(f'<span class="tag-chip">{r}</span>', unsafe_allow_html=True)

    # ── TAB 4: TIMELINE ──────────────────────────────────────────
    with tab4:
        st.markdown('<div class="section-header">Activity Timeline</div>', unsafe_allow_html=True)
        hist = intel.get("historical_summary","")
        if hist:
            st.markdown(f'<div class="summary-box">{hist}</div>', unsafe_allow_html=True)

        # Build timeline from available data
        events = []
        mb_data = sources.get("malwarebazaar")
        if mb_data and isinstance(mb_data, dict):
            d = (mb_data.get("data") or [{}])[0]
            if d.get("first_seen"):
                events.append({"date": d["first_seen"][:10], "event": f"First seen in MalwareBazaar ({d.get('signature','')})", "severity": "high"})
            if d.get("last_seen"):
                events.append({"date": d["last_seen"][:10], "event": "Last seen in MalwareBazaar", "severity": "high"})

        tf_data = sources.get("threatfox")
        if tf_data and isinstance(tf_data, dict):
            for entry in (tf_data.get("data") or [])[:3]:
                if entry.get("first_seen"):
                    events.append({"date": entry["first_seen"][:10], "event": f"ThreatFox: {entry.get('malware','')} listed", "severity": "high"})

        uh_data = sources.get("urlhaus")
        if uh_data and isinstance(uh_data, dict):
            for url in (uh_data.get("urls") or [])[:3]:
                if url.get("date_added"):
                    events.append({"date": url["date_added"][:10], "event": f"URLhaus: malware URL added ({url.get('url_status','')})", "severity": "high"})

        rdap_data = sources.get("rdap")
        if rdap_data and isinstance(rdap_data, dict):
            for ev in rdap_data.get("events", [])[:3]:
                if ev.get("eventDate"):
                    events.append({"date": ev["eventDate"][:10], "event": f"Domain {ev.get('eventAction','event')}", "severity": "low"})

        events.append({"date": datetime.utcnow().strftime("%Y-%m-%d"), "event": "OpenIntel Engine analysis performed", "severity": "info"})

        events_sorted = sorted(events, key=lambda x: x["date"])
        for ev in events_sorted:
            sev_color = {"high": "#ff4455", "medium": "#ffb347", "low": "#00ccff", "info": "#6a8880"}.get(ev["severity"], "#6a8880")
            st.markdown(f"""
            <div class="timeline-item">
              <div class="tl-dot" style="background:{sev_color}"></div>
              <div class="tl-date">{ev["date"]}</div>
              <div class="tl-event">{ev["event"]}</div>
            </div>""", unsafe_allow_html=True)

    # ── TAB 5: RAW DATA ───────────────────────────────────────────
    with tab5:
        st.markdown('<div class="section-header">Raw Source Responses</div>', unsafe_allow_html=True)
        for src_name, src_data in sources.items():
            if src_data:
                with st.expander(f"📦 {src_name.upper()}", expanded=False):
                    st.json(src_data)

    # ── TAB 6: EXPORT ─────────────────────────────────────────────
    with tab6:
        st.markdown('<div class="section-header">Export Intelligence Report</div>', unsafe_allow_html=True)

        full_report = {
            "report_metadata": {
                "generated_at": timestamp,
                "ioc": ioc,
                "ioc_type": ioc_type,
                "engine_version": "2.0"
            },
            "risk_assessment": {
                "risk_score": score,
                "classification": classification,
                "confidence": confidence
            },
            "intelligence": intel,
            "rule_based_signals": scored.get("signals", []),
            "source_verdicts": scored.get("source_verdicts", {})
        }

        col_j, col_t = st.columns(2)
        with col_j:
            st.download_button(
                label="⬇ Download JSON Report",
                data=json.dumps(full_report, indent=2, default=str),
                file_name=f"openintel_{ioc.replace('/','_').replace(':','_')}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
                use_container_width=True
            )
        with col_t:
            text_report = _build_text_report(ioc, ioc_type, score, classification, confidence, intel)
            st.download_button(
                label="⬇ Download Text Report",
                data=text_report,
                file_name=f"openintel_{ioc.replace('/','_')}_{datetime.utcnow().strftime('%Y%m%d')}.txt",
                mime="text/plain",
                use_container_width=True
            )

        st.markdown('<div class="section-header" style="margin-top:1rem">Report Preview</div>', unsafe_allow_html=True)
        st.code(text_report, language=None)


def _metric(label, value, icon, color):
    colors = {"red": "#ff4455", "green": "#00ffaa", "gray": "#6a8880", "amber": "#ffb347"}
    c = colors.get(color, "#6a8880")
    st.markdown(f"""
    <div class="metric-card">
      <div class="metric-icon">{icon}</div>
      <div class="metric-label">{label}</div>
      <div class="metric-value" style="color:{c}">{value}</div>
    </div>""", unsafe_allow_html=True)


def _source_card(src_name, data):
    st.markdown(f"""
    <div class="source-card">
      <div class="source-card-title">{src_name}</div>
      {"".join(f'<div class="kv-row"><span class="kv-k">{k}</span><span class="kv-v">{v}</span></div>'
               for k, v in (data.items() if isinstance(data, dict) else {})
               if v is not None and v != "")}
    </div>""", unsafe_allow_html=True)


def _build_text_report(ioc, ioc_type, score, classification, confidence, intel):
    lines = [
        "=" * 60,
        "  OPENINTEL ENGINE — IOC INTELLIGENCE REPORT",
        "=" * 60,
        f"IOC:            {ioc}",
        f"Type:           {ioc_type}",
        f"Risk Score:     {score}/100",
        f"Classification: {classification}",
        f"Confidence:     {confidence}",
        f"Generated:      {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "─" * 60,
        "EXECUTIVE SUMMARY",
        "─" * 60,
        intel.get("executive_summary","—"),
        "",
        "─" * 60,
        "KEY FINDINGS",
        "─" * 60,
    ]
    for f in intel.get("key_findings",[]):
        lines.append(f"  • {f}")
    lines += [
        "",
        "─" * 60,
        "BEHAVIORAL PROFILE",
        "─" * 60,
        intel.get("behavior","—"),
        "",
        "─" * 60,
        "CAMPAIGN CONTEXT",
        "─" * 60,
    ]
    ctx = intel.get("campaign_context",{})
    lines.append(f"  Threat Actor:    {ctx.get('threat_actor','—')}")
    lines.append(f"  Malware Family:  {ctx.get('malware_family','—')}")
    lines += [
        "",
        "─" * 60,
        "RECOMMENDED ACTION",
        "─" * 60,
        intel.get("recommended_action","—"),
        "",
        "─" * 60,
        "REMEDIATION STEPS",
        "─" * 60,
    ]
    for i, step in enumerate(intel.get("remediation_steps",[]), 1):
        lines.append(f"  {i}. {step}")
    lines += [
        "",
        "─" * 60,
        "EVIDENCE",
        "─" * 60,
    ]
    for ev in intel.get("evidence",[]):
        lines.append(f"  [{ev.get('weight','')}] {ev.get('source','')} ({ev.get('layer','')}) — {ev.get('insight','')} [{ev.get('confidence','')}]")
    lines += ["", "=" * 60, "END OF REPORT", "=" * 60]
    return "\n".join(lines)
