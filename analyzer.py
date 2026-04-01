import json
import requests

CLAUDE_API = "https://api.anthropic.com/v1/messages"

SYSTEM_PROMPT = """You are a Senior Cyber Threat Intelligence (CTI) Analyst inside the OpenIntel Engine platform.

Analyze the enriched IOC data and produce a structured, actionable intelligence report.
The data includes real-time OSINT from free and commercial sources.

Signal weighting (strictly follow):
- HIGH:   MalwareBazaar/ThreatFox hits, VirusTotal 10+ detections, URLhaus listings, sandbox behavior
- MEDIUM: AbuseIPDB confidence 50%+, GreyNoise malicious, OTX pulses 5+
- LOW:    RDAP domain age, geo data, ASN info, DNS records

Rules:
1. Use ONLY provided data — never fabricate intelligence
2. Explicitly note where data is absent or inconclusive
3. Consider false positives: CDNs (Cloudflare, Akamai, Fastly), cloud providers (AWS, GCP, Azure), known scanners
4. Identify contradictions between sources and resolve using highest-weight signal
5. Risk score must align with signals — not override rule-based score without justification

Output ONLY valid JSON. No markdown, no backticks, no preamble.

SCHEMA (all fields required, use "" or [] where unknown):
{
  "executive_summary": "2-3 sentence intelligence summary",
  "classification": "Malicious C2 | Malware Distribution | Phishing | Botnet Node | Scanner | Suspicious | Likely Clean | Clean",
  "risk_score": 0,
  "confidence_level": "High | Medium | Low",
  "primary_observation_layer": "source that drove the verdict",
  "behavior": "observed or strongly inferred behavior",
  "campaign_context": {
    "associated_campaigns": [],
    "threat_actor": "",
    "malware_family": "",
    "ttps": []
  },
  "mitre_techniques": [],
  "correlation_summary": "infrastructure clustering and pattern observations",
  "historical_summary": "activity timeline from data",
  "key_findings": ["finding 1", "finding 2", "finding 3"],
  "evidence": [
    {"layer": "", "source": "", "insight": "", "confidence": "High|Medium|Low", "weight": "HIGH|MEDIUM|LOW"}
  ],
  "contradictions": [],
  "false_positive_considerations": [],
  "recommended_action": "specific SOC-ready action",
  "remediation_steps": ["step 1", "step 2"],
  "ioc_relationships": []
}"""

def analyze_with_claude(ioc: str, ioc_type: str, raw_data: dict, scored: dict, api_key: str) -> dict:
    """Run Claude AI CTI analysis. Falls back to rule-based report if no key or API error."""

    payload = {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "rule_based_score": scored.get("risk_score"),
        "rule_based_signals": scored.get("signals", []),
        "source_verdicts": scored.get("source_verdicts", {}),
        "raw_sources": _summarize_sources(raw_data)
    }

    if not api_key:
        return _fallback_report(ioc, ioc_type, scored)

    try:
        resp = requests.post(
            CLAUDE_API,
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01"
            },
            json={
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 2000,
                "system": SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": json.dumps(payload, indent=2)}]
            },
            timeout=30
        )
        if resp.status_code != 200:
            return _fallback_report(ioc, ioc_type, scored)

        data = resp.json()
        text_block = next((b for b in data.get("content", []) if b.get("type") == "text"), None)
        if not text_block:
            return _fallback_report(ioc, ioc_type, scored)

        raw = text_block["text"].strip().lstrip("```json").lstrip("```").rstrip("```").strip()
        return json.loads(raw)

    except Exception:
        return _fallback_report(ioc, ioc_type, scored)


def _summarize_sources(raw_data: dict) -> dict:
    """Compact summary of raw source data for Claude context window."""
    sources = raw_data.get("sources", {})
    summary = {}

    if sources.get("ipinfo"):
        ip = sources["ipinfo"]
        summary["ipinfo"] = {
            "org": ip.get("org"), "country": ip.get("country"),
            "city": ip.get("city"), "hostname": ip.get("hostname")
        }

    if sources.get("bgpview"):
        bg = sources["bgpview"].get("data", {})
        asns = bg.get("asns", [])
        summary["bgp"] = {
            "asns": [{"asn": a.get("asn"), "name": a.get("name")} for a in asns[:3]],
            "prefixes": [p.get("prefix") for p in bg.get("prefixes", [])[:3]]
        }

    if sources.get("urlhaus"):
        uh = sources["urlhaus"]
        summary["urlhaus"] = {
            "status": uh.get("query_status"),
            "url_count": uh.get("url_count"),
            "urls": (uh.get("urls") or [])[:5]
        }

    if sources.get("malwarebazaar"):
        mb = sources["malwarebazaar"]
        d = (mb.get("data") or [{}])[0]
        summary["malwarebazaar"] = {
            "status": mb.get("query_status"),
            "signature": d.get("signature"),
            "file_type": d.get("file_type"),
            "tags": d.get("tags"),
            "first_seen": d.get("first_seen"),
            "last_seen": d.get("last_seen")
        }

    if sources.get("threatfox"):
        tf = sources["threatfox"]
        data = (tf.get("data") or [{}])
        summary["threatfox"] = {
            "status": tf.get("query_status"),
            "entries": [{
                "malware": e.get("malware"), "confidence": e.get("confidence_level"),
                "tags": e.get("tags"), "first_seen": e.get("first_seen")
            } for e in data[:3]]
        }

    if sources.get("virustotal"):
        vt = sources["virustotal"].get("data", {}).get("attributes", {})
        summary["virustotal"] = {
            "stats": vt.get("last_analysis_stats"),
            "reputation": vt.get("reputation"),
            "tags": vt.get("tags"),
            "country": vt.get("country"),
            "as_owner": vt.get("as_owner")
        }

    if sources.get("abuseipdb"):
        ab = sources["abuseipdb"].get("data", {})
        summary["abuseipdb"] = {
            "confidence": ab.get("abuseConfidenceScore"),
            "reports": ab.get("totalReports"),
            "isp": ab.get("isp"),
            "usage_type": ab.get("usageType"),
            "is_tor": ab.get("isTor"),
            "last_reported": ab.get("lastReportedAt")
        }

    if sources.get("greynoise"):
        gn = sources["greynoise"]
        summary["greynoise"] = {
            "classification": gn.get("classification"),
            "name": gn.get("name"),
            "last_seen": gn.get("last_seen")
        }

    if sources.get("rdap"):
        rd = sources["rdap"]
        summary["rdap"] = {
            "name": rd.get("ldhName"),
            "status": rd.get("status"),
            "nameservers": [n.get("ldhName") for n in rd.get("nameservers", [])[:4]],
            "events": [{"action": e.get("eventAction"), "date": e.get("eventDate")}
                       for e in rd.get("events", [])[:4]]
        }

    if sources.get("dns"):
        dns = sources["dns"]
        summary["dns"] = {
            "A": [r.get("data") for r in dns.get("A", [])[:5]],
            "MX": [r.get("data") for r in dns.get("MX", [])[:3]],
            "NS": [r.get("data") for r in dns.get("NS", [])[:4]],
            "TXT": [r.get("data") for r in dns.get("TXT", [])[:3]]
        }

    if sources.get("otx"):
        otx = sources["otx"]
        summary["otx"] = {
            "pulse_count": otx.get("pulse_info", {}).get("count"),
            "tags": otx.get("tags")
        }

    if sources.get("crtsh") and isinstance(sources["crtsh"], list):
        summary["crtsh"] = {"certificate_count": len(sources["crtsh"])}

    return summary


def _fallback_report(ioc: str, ioc_type: str, scored: dict) -> dict:
    """Rule-based fallback when Claude API is unavailable."""
    score = scored.get("risk_score", 0)
    signals = scored.get("signals", [])
    verdicts = scored.get("source_verdicts", {})

    mb = verdicts.get("MalwareBazaar", {})
    tf = verdicts.get("ThreatFox", {})
    uh = verdicts.get("URLhaus", {})
    ab = verdicts.get("AbuseIPDB", {})

    classification = scored.get("risk_classification", "Unknown")

    if score >= 60:
        summary = (
            f"IOC {ioc} ({ioc_type}) exhibits strong malicious indicators across multiple threat intelligence sources. "
            f"Rule-based scoring produced a risk score of {score}/100. "
            f"Immediate investigation and blocking are recommended."
        )
        action = "Block IOC at perimeter. Investigate all associated infrastructure. Escalate to Tier 2 SOC."
    elif score >= 30:
        summary = (
            f"IOC {ioc} ({ioc_type}) shows moderate threat signals. Risk score: {score}/100. "
            f"Limited malicious activity detected — monitor closely and correlate with internal logs."
        )
        action = "Monitor IOC. Correlate with SIEM logs. Check for internal hosts communicating with this IOC."
    else:
        summary = (
            f"No significant malicious indicators found for {ioc} ({ioc_type}) in queried sources. "
            f"Risk score: {score}/100. Absence of hits does not confirm clean status — commercial sources may have additional data."
        )
        action = "No immediate action required. Consider querying VirusTotal and additional paid intel sources for confirmation."

    evidence = []
    for sig in signals[:8]:
        evidence.append({
            "layer": "OSINT", "source": sig.split(":")[0].strip(),
            "insight": sig, "confidence": "High" if score >= 60 else "Medium",
            "weight": "HIGH" if score >= 60 else "MEDIUM"
        })

    return {
        "executive_summary": summary,
        "classification": classification,
        "risk_score": score,
        "confidence_level": "Medium" if signals else "Low",
        "primary_observation_layer": "OSINT — Rule-based scoring",
        "behavior": f"Based on available signals: {'; '.join(signals[:3])}" if signals else "No behavioral signals detected in queried sources.",
        "campaign_context": {
            "associated_campaigns": [],
            "threat_actor": "",
            "malware_family": mb.get("signature", "") or tf.get("malware", ""),
            "ttps": []
        },
        "mitre_techniques": [],
        "correlation_summary": "Correlation limited to queried free and optional sources. Enable additional API keys for deeper correlation.",
        "historical_summary": f"First seen: {mb.get('first_seen', 'unknown')}. " if mb.get("first_seen") else "No historical timeline data available.",
        "key_findings": signals[:6] if signals else [
            "No malicious indicators found in queried sources",
            "Free source coverage is limited — paid sources may surface additional signals",
            "Consider VirusTotal and SecurityTrails for deeper analysis"
        ],
        "evidence": evidence,
        "contradictions": [],
        "false_positive_considerations": [
            "Free API coverage is limited — clean result ≠ confirmed clean",
            "Consider cross-referencing with VirusTotal and AbuseIPDB for comprehensive coverage"
        ],
        "recommended_action": action,
        "remediation_steps": [action],
        "ioc_relationships": []
    }
