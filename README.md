# 🔍 OSINT Hub

> Complete Open Source Intelligence Toolkit — powered by 50+ APIs from [cipher387/API-s-for-OSINT](https://github.com/cipher387/API-s-for-OSINT)

![OSINT Hub Screenshot](https://raw.githubusercontent.com/cipher387/API-s-for-OSINT/main/logo.png)

## 🚀 Live Demo

Open `index.html` in your browser — no server required for most tools!

## 🧰 Tools Included

| Tool | APIs Used | Requires Key |
|------|-----------|-------------|
| IP / Domain Lookup | IPQuery.io, BGPView, DomainsDB | No |
| Phone Lookup | Veriphone | No (Numverify optional) |
| Email Lookup | EVA, Kickbox, FachaAPI | No |
| WHOIS | IP2Whois | No (free tier) |
| GeoIP | ip-api.com | No |
| Malware / URL Check | URLScan.io, AbuseIPDB | Optional / Yes |
| Breach / Leaks | BreachDirectory, HIBP | Yes (free/paid) |
| Crypto Address | BTC.com, Etherscan | No / Optional |
| Flight Tracking | OpenSky Network, AviationStack | No / Optional |
| Names Analysis | Genderize, Agify, Nationalize | No |
| CVE Lookup | NVD (NIST) | No |
| Web Archive | Wayback Machine | No |

## 🔑 API Keys

All keys are stored **locally in your browser** (localStorage). They are never sent to any external server by this app.

Get your free API keys:
- [URLScan.io](https://urlscan.io)
- [AbuseIPDB](https://www.abuseipdb.com)
- [Etherscan](https://etherscan.io/apis)
- [AviationStack](https://aviationstack.com)
- [BreachDirectory](https://rapidapi.com/rohan-patra/api/breachdirectory)
- [HaveIBeenPwned](https://haveibeenpwned.com/API/Key) ($3.50/mo)

## 📦 Installation

```bash
git clone https://github.com/seyfellah/osint-hub.git
cd osint-hub
# Open index.html in browser
```

Or use a simple HTTP server:
```bash
python -m http.server 8080
# Open http://localhost:8080
```

## ⚠️ Legal Notice

This tool is intended for **legal OSINT investigations** only. Always ensure you have proper authorization before investigating any target. The authors are not responsible for misuse.

## 📚 Based On

- [cipher387/API-s-for-OSINT](https://github.com/cipher387/API-s-for-OSINT) — The definitive collection of OSINT APIs

## License

MIT
