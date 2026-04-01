from core.ioc_detector import is_ip, is_hash, is_domain, is_url

def compute_risk_score(raw_data: dict, ioc_type: str) -> dict:
    """
    Rule-based risk scoring as baseline + supplement to Claude AI analysis.
    Returns scored dict with risk_score, signals, and source_verdicts.
    """
    score = 0
    signals = []
    source_verdicts = {}

    sources = raw_data.get("sources", {})

    # ── VirusTotal ─────────────────────────────────────────────────
    vt = sources.get("virustotal")
    if vt and isinstance(vt, dict):
        attrs = vt.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        if malicious >= 15:
            score += 40; signals.append(f"VirusTotal: {malicious} engines flagged as malicious (HIGH)")
        elif malicious >= 5:
            score += 25; signals.append(f"VirusTotal: {malicious} engines flagged as malicious")
        elif malicious >= 1:
            score += 12; signals.append(f"VirusTotal: {malicious} engine(s) flagged as malicious")
        if suspicious >= 3:
            score += 8; signals.append(f"VirusTotal: {suspicious} suspicious detections")
        source_verdicts["VirusTotal"] = {
            "malicious": malicious, "suspicious": suspicious,
            "total": total, "reputation": attrs.get("reputation", 0)
        }

    # ── AbuseIPDB ──────────────────────────────────────────────────
    abuse = sources.get("abuseipdb")
    if abuse and isinstance(abuse, dict):
        d = abuse.get("data", {})
        confidence = d.get("abuseConfidenceScore", 0)
        reports = d.get("totalReports", 0)
        if confidence >= 80:
            score += 30; signals.append(f"AbuseIPDB: {confidence}% abuse confidence ({reports} reports) — HIGH")
        elif confidence >= 50:
            score += 18; signals.append(f"AbuseIPDB: {confidence}% abuse confidence ({reports} reports)")
        elif confidence >= 20:
            score += 8; signals.append(f"AbuseIPDB: {confidence}% abuse confidence")
        source_verdicts["AbuseIPDB"] = {
            "confidence": confidence, "reports": reports,
            "isp": d.get("isp", ""), "usage_type": d.get("usageType", ""),
            "is_tor": d.get("isTor", False)
        }
        if d.get("isTor"):
            score += 10; signals.append("AbuseIPDB: Identified as Tor exit node")

    # ── GreyNoise ──────────────────────────────────────────────────
    gn = sources.get("greynoise")
    if gn and isinstance(gn, dict):
        classification = gn.get("classification", "")
        if classification == "malicious":
            score += 25; signals.append(f"GreyNoise: classified as MALICIOUS")
        elif classification == "benign":
            score -= 10; signals.append("GreyNoise: classified as benign (known scanner/service)")
        source_verdicts["GreyNoise"] = {"classification": classification, "name": gn.get("name", "")}

    # ── URLhaus ────────────────────────────────────────────────────
    uh = sources.get("urlhaus")
    if uh and isinstance(uh, dict):
        qs = uh.get("query_status", "")
        if qs in ("is_host", "isknown", "is_url"):
            url_count = uh.get("url_count", 0)
            score += 35; signals.append(f"URLhaus: LISTED — {url_count} malware URL(s) associated")
        source_verdicts["URLhaus"] = {"status": qs, "url_count": uh.get("url_count", 0)}

    # ── MalwareBazaar ──────────────────────────────────────────────
    mb = sources.get("malwarebazaar")
    if mb and isinstance(mb, dict):
        qs = mb.get("query_status", "")
        if qs == "ok":
            entry = (mb.get("data") or [{}])[0]
            sig = entry.get("signature", "unknown malware")
            score += 45; signals.append(f"MalwareBazaar: FOUND — {sig}")
            source_verdicts["MalwareBazaar"] = {
                "found": True, "signature": sig,
                "file_type": entry.get("file_type", ""),
                "first_seen": entry.get("first_seen", ""),
                "tags": entry.get("tags", [])
            }
        else:
            source_verdicts["MalwareBazaar"] = {"found": False, "status": qs}

    # ── ThreatFox ──────────────────────────────────────────────────
    tf = sources.get("threatfox")
    if tf and isinstance(tf, dict):
        qs = tf.get("query_status", "")
        if qs == "ok":
            data = tf.get("data", [])
            if data:
                entry = data[0]
                malware = entry.get("malware", "unknown")
                score += 35; signals.append(f"ThreatFox: LISTED — {malware}")
                source_verdicts["ThreatFox"] = {
                    "found": True, "malware": malware,
                    "confidence": entry.get("confidence_level", ""),
                    "tags": entry.get("tags", []),
                    "first_seen": entry.get("first_seen", "")
                }
        else:
            source_verdicts["ThreatFox"] = {"found": False}

    # ── OTX ────────────────────────────────────────────────────────
    otx = sources.get("otx")
    if otx and isinstance(otx, dict):
        pulse_count = otx.get("pulse_info", {}).get("count", 0)
        if pulse_count >= 10:
            score += 20; signals.append(f"AlienVault OTX: {pulse_count} threat pulses — HIGH activity")
        elif pulse_count >= 3:
            score += 10; signals.append(f"AlienVault OTX: {pulse_count} threat pulses")
        elif pulse_count >= 1:
            score += 5; signals.append(f"AlienVault OTX: {pulse_count} pulse(s)")
        source_verdicts["OTX"] = {"pulse_count": pulse_count}

    # ── URLScan ────────────────────────────────────────────────────
    urlscan = sources.get("urlscan")
    if urlscan and isinstance(urlscan, dict):
        results = urlscan.get("results", [])
        verdicts = [r.get("verdicts", {}).get("overall", {}) for r in results]
        malicious_scans = sum(1 for v in verdicts if v.get("malicious"))
        if malicious_scans >= 1:
            score += 20; signals.append(f"URLScan: {malicious_scans} malicious scan result(s)")
        source_verdicts["URLScan"] = {"total_results": len(results), "malicious_scans": malicious_scans}

    # ── RDAP domain age ────────────────────────────────────────────
    rdap = sources.get("rdap")
    if rdap and isinstance(rdap, dict):
        events = rdap.get("events", [])
        reg = next((e for e in events if e.get("eventAction") == "registration"), None)
        if reg:
            from datetime import datetime
            try:
                reg_date = datetime.fromisoformat(reg["eventDate"].replace("Z", "+00:00"))
                age_days = (datetime.now(reg_date.tzinfo) - reg_date).days
                if age_days < 30:
                    score += 15; signals.append(f"RDAP: Domain registered only {age_days} day(s) ago — newly registered")
                elif age_days < 90:
                    score += 5; signals.append(f"RDAP: Domain registered {age_days} days ago")
                source_verdicts["RDAP_WHOIS"] = {"age_days": age_days, "registered": reg["eventDate"]}
            except Exception:
                pass

    # ── crt.sh ─────────────────────────────────────────────────────
    crtsh = sources.get("crtsh")
    if crtsh and isinstance(crtsh, list):
        source_verdicts["crt.sh"] = {"certificate_count": len(crtsh)}

    # ── IPInfo ─────────────────────────────────────────────────────
    ipinfo = sources.get("ipinfo")
    if ipinfo and isinstance(ipinfo, dict):
        source_verdicts["IPInfo"] = {
            "org": ipinfo.get("org", ""),
            "country": ipinfo.get("country", ""),
            "city": ipinfo.get("city", ""),
            "hostname": ipinfo.get("hostname", "")
        }

    # ── Clamp and classify ─────────────────────────────────────────
    score = max(0, min(100, score))

    if score >= 80:
        classification = "Critical"
    elif score >= 60:
        classification = "High"
    elif score >= 40:
        classification = "Medium"
    elif score >= 20:
        classification = "Low"
    else:
        classification = "Benign"

    return {
        "risk_score": score,
        "risk_classification": classification,
        "signals": signals,
        "source_verdicts": source_verdicts
    }
