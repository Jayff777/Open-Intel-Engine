import requests
import json
from urllib.parse import urlparse
from core.ioc_detector import is_ip, is_hash, is_domain, is_url

TIMEOUT = 8

def safe_get(url, headers=None, params=None):
    try:
        r = requests.get(url, headers=headers or {}, params=params or {}, timeout=TIMEOUT)
        if r.status_code == 200:
            try:
                return r.json()
            except Exception:
                return r.text
    except Exception:
        pass
    return None

def safe_post(url, data=None, json_data=None, headers=None):
    try:
        r = requests.post(url, data=data, json=json_data, headers=headers or {}, timeout=TIMEOUT)
        if r.status_code == 200:
            try:
                return r.json()
            except Exception:
                return r.text
    except Exception:
        pass
    return None

def enrich_ioc(ioc: str, ioc_type: str, api_keys: dict, progress_cb=None) -> dict:
    results = {"ioc": ioc, "ioc_type": ioc_type, "sources": {}}
    pct = 10
    step = 8

    def tick(label):
        nonlocal pct
        pct = min(pct + step, 68)
        if progress_cb:
            progress_cb(pct, f"🔍 {label}…")

    # ── FREE SOURCES (no key) ─────────────────────────────────────

    # 1. IPinfo (IP only)
    if is_ip(ioc_type):
        tick("IPinfo — geo & org")
        results["sources"]["ipinfo"] = safe_get(f"https://ipinfo.io/{ioc}/json")

    # 2. BGPView (IP only)
    if is_ip(ioc_type):
        tick("BGPView — ASN & routing")
        results["sources"]["bgpview"] = safe_get(f"https://api.bgpview.io/ip/{ioc}")

    # 3. HackerTarget (IP & Domain)
    if is_ip(ioc_type):
        tick("HackerTarget — reverse DNS")
        results["sources"]["hackertarget_rdns"] = safe_get(
            f"https://api.hackertarget.com/reversedns/?q={ioc}"
        )
    if is_domain(ioc_type):
        tick("HackerTarget — DNS lookup")
        results["sources"]["hackertarget_dns"] = safe_get(
            f"https://api.hackertarget.com/dnslookup/?q={ioc}"
        )
        tick("HackerTarget — host search")
        results["sources"]["hackertarget_hostsearch"] = safe_get(
            f"https://api.hackertarget.com/hostsearch/?q={ioc}"
        )

    # 4. URLhaus / abuse.ch (all types)
    tick("URLhaus — malware database")
    uh_data = None
    if is_url(ioc_type):
        uh_data = safe_post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": ioc},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
    elif is_ip(ioc_type) or is_domain(ioc_type):
        uh_data = safe_post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": ioc},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
    elif is_hash(ioc_type):
        uh_data = safe_post(
            "https://urlhaus-api.abuse.ch/v1/payload/",
            data={"sha256_hash": ioc if ioc_type == "SHA256" else None,
                  "md5_hash": ioc if ioc_type == "MD5" else None},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
    results["sources"]["urlhaus"] = uh_data

    # 5. MalwareBazaar (hashes only)
    if is_hash(ioc_type) and ioc_type != "SHA1":
        tick("MalwareBazaar — hash lookup")
        mb_data = safe_post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": ioc}
        )
        results["sources"]["malwarebazaar"] = mb_data

    # 6. ThreatFox (abuse.ch, all IOC types)
    tick("ThreatFox — threat feed")
    tf_data = safe_post(
        "https://threatfox-api.abuse.ch/api/v1/",
        json_data={"query": "search_ioc", "search_term": ioc},
        headers={"Content-Type": "application/json"}
    )
    results["sources"]["threatfox"] = tf_data

    # 7. Cloudflare DNS over HTTPS (domains & URLs)
    if is_domain(ioc_type) or is_url(ioc_type):
        domain = ioc if is_domain(ioc_type) else urlparse(ioc).hostname or ioc
        tick("Cloudflare DNS — record lookup")
        dns = {}
        for rtype in ["A", "MX", "NS", "TXT", "CNAME"]:
            d = safe_get(
                f"https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}",
                headers={"Accept": "application/dns-json"}
            )
            if d and isinstance(d, dict):
                dns[rtype] = d.get("Answer", [])
        results["sources"]["dns"] = dns

    # 8. RDAP WHOIS (domains)
    if is_domain(ioc_type):
        tick("RDAP WHOIS — registration")
        results["sources"]["rdap"] = safe_get(f"https://rdap.org/domain/{ioc}")

    # 9. crt.sh — certificate transparency (domains)
    if is_domain(ioc_type):
        tick("crt.sh — certificate transparency")
        results["sources"]["crtsh"] = safe_get(
            f"https://crt.sh/?q=%.{ioc}&output=json"
        )

    # ── OPTIONAL API-KEYED SOURCES ────────────────────────────────

    # 10. VirusTotal
    vt_key = api_keys.get("virustotal", "")
    if vt_key:
        tick("VirusTotal — multi-engine scan")
        vt_url = None
        if is_ip(ioc_type):
            vt_url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
        elif is_domain(ioc_type):
            vt_url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
        elif is_hash(ioc_type):
            vt_url = f"https://www.virustotal.com/api/v3/files/{ioc}"
        if vt_url:
            results["sources"]["virustotal"] = safe_get(vt_url, headers={"x-apikey": vt_key})

    # 11. AbuseIPDB
    abuse_key = api_keys.get("abuseipdb", "")
    if abuse_key and is_ip(ioc_type):
        tick("AbuseIPDB — abuse reports")
        results["sources"]["abuseipdb"] = safe_get(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ioc}&maxAgeInDays=90",
            headers={"Key": abuse_key, "Accept": "application/json"}
        )

    # 12. GreyNoise
    gn_key = api_keys.get("greynoise", "")
    if gn_key and is_ip(ioc_type):
        tick("GreyNoise — internet noise classification")
        results["sources"]["greynoise"] = safe_get(
            f"https://api.greynoise.io/v3/community/{ioc}",
            headers={"key": gn_key}
        )

    # 13. URLScan.io
    urlscan_key = api_keys.get("urlscan", "")
    if urlscan_key and (is_url(ioc_type) or is_domain(ioc_type)):
        tick("URLScan.io — site scan")
        results["sources"]["urlscan"] = safe_get(
            f"https://urlscan.io/api/v1/search/?q=domain:{ioc}&size=5",
            headers={"API-Key": urlscan_key}
        )

    # 14. AlienVault OTX
    otx_key = api_keys.get("otx", "")
    if otx_key:
        tick("AlienVault OTX — pulse intel")
        otx_type_map = {
            "IPv4": "IPv4", "IPv6": "IPv6", "Domain": "domain",
            "URL": "url", "MD5": "file", "SHA1": "file", "SHA256": "file"
        }
        otype = otx_type_map.get(ioc_type, "")
        if otype:
            results["sources"]["otx"] = safe_get(
                f"https://otx.alienvault.com/api/v1/indicators/{otype}/{ioc}/general",
                headers={"X-OTX-API-KEY": otx_key}
            )

    # 15. SecurityTrails
    st_key = api_keys.get("securitytrails", "")
    if st_key and is_domain(ioc_type):
        tick("SecurityTrails — historical DNS")
        results["sources"]["securitytrails"] = safe_get(
            f"https://api.securitytrails.com/v1/domain/{ioc}",
            headers={"APIKEY": st_key}
        )

    return results
