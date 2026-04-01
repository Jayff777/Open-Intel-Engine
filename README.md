# 🛡️ OpenIntel Engine

**Modular Cyber Threat Intelligence Pipeline — SOC-grade IOC Analysis**

[![Streamlit](https://img.shields.io/badge/Streamlit-1.35+-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Python](https://img.shields.io/badge/Python-3.9+-3776AB?logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

---

## 📌 Overview

OpenIntel Engine transforms raw IOCs (IP addresses, domains, URLs, file hashes) into **actionable, SOC-ready intelligence** by automatically querying multiple threat intelligence sources, enriching the data, running AI-powered CTI analysis, and presenting results in an interactive analyst dashboard.

---

## 🧠 Intelligence Sources

### ✅ Always Free — No API Key Required
| Source | Coverage |
|---|---|
| **IPinfo** | Geo, org, ASN, hostname |
| **BGPView** | ASN details, routing prefixes |
| **HackerTarget** | Reverse DNS, DNS lookup, host search |
| **URLhaus** (abuse.ch) | Malware URLs, hosting, payloads |
| **MalwareBazaar** (abuse.ch) | File hash malware lookup |
| **ThreatFox** (abuse.ch) | Threat IOC feed |
| **Cloudflare DNS** | A, MX, NS, TXT, CNAME records |
| **RDAP WHOIS** | Domain registration data |
| **crt.sh** | Certificate transparency logs |

### 🔐 Optional — Free API Keys Available
| Source | Coverage | Free Tier |
|---|---|---|
| **Claude AI** (Anthropic) | AI-powered CTI analysis | console.anthropic.com |
| **VirusTotal** | 70+ engine multi-scan | virustotal.com |
| **AbuseIPDB** | IP abuse reports | abuseipdb.com |
| **GreyNoise** | Internet noise classification | greynoise.io |
| **AlienVault OTX** | Community threat pulses | otx.alienvault.com |
| **URLScan.io** | URL/site scanning | urlscan.io |
| **SecurityTrails** | Historical DNS | securitytrails.com |

---

## 🔄 Workflow

```
IOC Input
  ↓
Type Detection (IPv4/IPv6/Domain/URL/MD5/SHA1/SHA256)
  ↓
Parallel Enrichment (9 free + 6 optional sources)
  ↓
Rule-Based Scoring (signal weighting engine)
  ↓
Claude AI CTI Analysis (with fallback to rule-based)
  ↓
SOC Dashboard
  ├── Risk Score (0–100)
  ├── Intelligence Report
  ├── Source Evidence Table
  ├── Infrastructure View (Geo, ASN, DNS, WHOIS)
  ├── Activity Timeline
  ├── Raw Source Data
  └── Export (JSON + Text report)
```

---

## ⚙️ Signal Weighting

| Priority | Sources |
|---|---|
| **HIGH** | MalwareBazaar, ThreatFox, URLhaus listings, VirusTotal 10+ detections |
| **MEDIUM** | AbuseIPDB 50%+ confidence, GreyNoise malicious, OTX 5+ pulses |
| **LOW** | Domain age (RDAP), geo/ASN data, DNS records |

---

## 🚀 Getting Started

### Local Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/openintel-engine.git
cd openintel-engine

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run
streamlit run app.py
```

Open your browser at **http://localhost:8501**

### Deploy to Streamlit Cloud (Free Hosting)

1. Push this repo to GitHub
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. Click **New app** → select your repo → `app.py`
4. Add API keys as **Secrets** (optional):
   ```toml
   # .streamlit/secrets.toml (do NOT commit this file)
   ANTHROPIC_KEY = "sk-ant-..."
   VT_KEY = "..."
   ```
5. Deploy — your app is live at `https://YOUR_APP.streamlit.app`

---

## 📊 Dashboard Tabs

| Tab | Contents |
|---|---|
| **Intelligence Report** | Executive summary, key findings, MITRE ATT&CK, recommendations |
| **Source Evidence** | Weighted evidence table, source verdict cards |
| **Infrastructure** | Geo, ASN, DNS records, WHOIS, certificate transparency |
| **Timeline** | Activity history from all sources |
| **Raw Data** | Full JSON responses from every source |
| **Export** | Download JSON + plain-text SOC reports |

---

## 🧬 Supported IOC Types

| Type | Example |
|---|---|
| IPv4 | `185.220.101.47` |
| IPv6 | `2a02:7aa0::1` |
| Domain | `malicious-domain.ru` |
| URL | `http://evil.ru/payload/install.exe` |
| MD5 | `d41d8cd98f00b204e9800998ecf8427e` |
| SHA1 | `da39a3ee5e6b4b0d3255bfef95601890afd80709` |
| SHA256 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

---

## 🔮 Future Enhancements

- [ ] MITRE ATT&CK full TTP mapping
- [ ] SIEM integration (Microsoft Sentinel, Splunk)
- [ ] Real-time threat feed ingestion
- [ ] Bulk IOC analysis (CSV upload)
- [ ] MISP integration
- [ ] Automated alerting pipeline
- [ ] Historical IOC tracking database

---

## 📁 Project Structure

```
openintel-engine/
├── app.py                    # Main Streamlit application
├── requirements.txt
├── README.md
├── .streamlit/
│   └── config.toml           # Dark theme config
├── core/
│   ├── __init__.py
│   ├── ioc_detector.py       # IOC type detection
│   ├── enricher.py           # Multi-source data collection
│   ├── scorer.py             # Rule-based risk scoring
│   └── analyzer.py           # Claude AI CTI analysis
└── ui/
    ├── __init__.py
    ├── dashboard.py          # SOC dashboard renderer
    ├── sidebar.py            # API key sidebar
    └── style.css             # Dark terminal aesthetic
```

---

## 🔐 Security & Privacy

- API keys are **never stored** — entered per session only
- No IOC data is logged or persisted by the engine
- All source APIs are queried directly from your browser/server

---

## 📄 License

MIT License — free to use, modify, and deploy.
