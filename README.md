# 🛡️ ConnTriage

**Automated network connection triage for Windows.** ConnTriage collects live network connections, maps each one to its process, and checks the remote IPs against the VirusTotal API in a single run, instead of looking them up one by one.

> Status: working prototype, built as a college mini project.

<!-- After deploying, uncomment and replace the link:
> **Live demo (works on mobile):** https://YOUR-APP.streamlit.app
> IP lookup and pasted-netstat analysis only. The live system scan runs locally.
-->

![Malicious IP lookup with flagged vendors](docs/malicious.png)

---

## Problem

Checking where a machine is connected is a manual job:

1. Run `netstat -ano` and read the output
2. Copy each remote IP
3. Paste it into VirusTotal, one at a time
4. Work out which program owns the connection

ConnTriage automates this workflow and adds the missing context: which process owns each connection.

## Features

- Parses `netstat -ano` output into structured data (IPv4 and IPv6), skipping malformed lines
- Filters out private, loopback and reserved addresses, which have no public reputation
- Maps every connection to its process name using `psutil`
- Queries the VirusTotal v3 API for each unique public IP, with one retry on network errors
- Caches results in SQLite for 24 hours to stay within the free API rate limit
- Rule-based verdicts: `MALICIOUS`, `SUSPICIOUS`, `LOW RISK`, `UNKNOWN`, `CLEAN`, `ERROR`
- Self-explanatory results: engine vote cards, a colour bar, and a one-line reason for each verdict
- Lists which engines flagged an IP, with the vote and detection label each one gave
- One-tap example IPs and a sample netstat input, so the hosted demo is usable on a phone without typing
- Responsive Streamlit interface with four views (see below)
- CSV export of results, and a command-line scanner

## Interface

| View | What it does | Where it runs |
|---|---|---|
| **IP Lookup** | Check any public IPv4 or IPv6 address, or tap an example | Local and hosted |
| **Scan My System** | Analyze this machine's live connections, with process names | Local only |
| **Analyze netstat output** | Paste `netstat -ano` output, or load a sample | Local and hosted |
| **How it works** | Pipeline, verdict rules, design decisions, limitations | Local and hosted |

A hosted server cannot read a visitor's connections, so a hosted deployment replaces the live scan with analysis of pasted `netstat -ano` output.

## How to read a result

VirusTotal asks dozens of independent engines about an IP, and each engine votes on its own. The engines include antivirus vendors and threat-intelligence feeds, and ConnTriage counts each one as a single vote.

| Vote | Meaning |
|---|---|
| **Malicious** | Engines that say the IP is dangerous |
| **Suspicious** | Engines that are unsure but see warning signs |
| **Harmless** | Engines that checked it and found it safe |
| **Undetected** | Engines that checked but gave no opinion |

The verdict is **not** provided by VirusTotal. ConnTriage derives it from these counts. Engines often disagree on the category: for example, one flagged IP was labelled `phishing` by several vendors and `malware` by another, which is why the verdict uses the vote count and the labels are shown separately.

## Verdict logic

Rules are checked in this order:

| Condition | Verdict |
|---|---|
| API request failed | `ERROR` |
| No engine rated the IP malicious, suspicious or harmless | `UNKNOWN` |
| `MALICIOUS_THRESHOLD` (default 3) or more engines say malicious | `MALICIOUS` |
| Any engine says suspicious | `SUSPICIOUS` |
| 1 to 2 malicious, none suspicious | `LOW RISK` |
| Everything else | `CLEAN` |

**Design notes**

- The threshold of 3 is a **tunable heuristic**, not an official standard. It is a single constant, `MALICIOUS_THRESHOLD`, in `src/virustotal.py`.
- `LOW RISK` exists because isolated detections are common even on well-known services (see the validation table below).
- `UNKNOWN` is kept separate from `CLEAN`, because an IP that was never rated should not be reported as safe.
- The verdict is produced by deterministic rules, not by a model.

## Threshold validation

The rule was tested on known-good and flagged IPs. Counts come from VirusTotal and change over time.

| IP | Type | Date checked | Malicious / Suspicious | Verdict |
|---|---|---|---|---|
| `8.8.8.8` | Google public DNS (known good) | 3-5 Dec 2026 | 1 / 0 (of 92 engines) | `LOW RISK` |
| `1.1.1.1` | Cloudflare public DNS (known good) | 3-5 Dec 2026 | 1 / 0 (of 92 engines) | `LOW RISK` |
| `103.158.138.179` | Flagged IP | 3 Dec 2026 | 10 / 4 | `MALICIOUS` |
| `103.158.138.179` | Flagged IP | 19 Dec 2026 | 11 / 4 | `MALICIOUS` |

Both well-known DNS resolvers received one stray detection. With the earlier rule (any detection means suspicious) they were flagged as `SUSPICIOUS`, which is why the `LOW RISK` tier was added. A later check on 19 Dec 2026 showed zero detections for `8.8.8.8`, so detection counts shift over time, which is also why cached results expire after 24 hours. No formal evaluation on a larger dataset has been done yet.

## Architecture

```
netstat -ano
    │
    ▼
Parse connections ──► Keep public IPs ──► PID → process name (psutil)
                                                  │
                                                  ▼
                                Cache lookup (SQLite, 24h TTL)
                                      │ miss             │ hit
                                      ▼                  │
                              VirusTotal API v3          │
                                      │                  │
                                      └────────┬─────────┘
                                               ▼
                                        Verdict engine
                                               │
                                  ┌────────────┴────────────┐
                                  ▼                         ▼
                             CSV report               Streamlit UI
```

## Project structure

```
conntriage/
├── app.py                 # Streamlit web interface
├── main.py                # Command-line scanner
├── requirements.txt
├── .env.example           # Template for required environment variables
├── LICENSE
├── docs/                  # Screenshots
└── src/
    ├── connections.py     # netstat execution, parsing, public-IP filtering
    ├── process_info.py    # PID → process name (psutil)
    ├── virustotal.py      # VirusTotal client and verdict engine
    ├── cache.py           # SQLite cache with TTL
    ├── ratelimit.py       # Shared rate limiter for hosted mode
    └── report.py          # CSV report writer
```

## Requirements

- Windows for the local system scan (the parser targets the Windows `netstat -ano` format)
- Python 3.10 or newer
- A free [VirusTotal](https://www.virustotal.com) account and API key

## Setup

```bash
git clone https://github.com/himanshu-tomer/conntriage.git
cd conntriage

python -m venv venv
venv\Scripts\activate

python -m pip install -r requirements.txt
```

### Configure your own API key

Each user brings their own VirusTotal key. Create a `.env` file in the project root (see `.env.example`):

```
VT_API_KEY=your_virustotal_key_here
```

Alternatively, set a Windows environment variable and restart your terminal and editor:

```powershell
setx VT_API_KEY "your_virustotal_key_here"
```

> Never commit your real key. `.env` is listed in `.gitignore`.

## Usage

### Web interface

```bash
streamlit run app.py --server.address 127.0.0.1 --server.port 2222
```

Open `http://127.0.0.1:2222`. Binding to `127.0.0.1` keeps the app, including the system scan, reachable only from your own machine.

### Command line

```bash
python main.py
```

Prints a verdict for every public connection and saves `report_<timestamp>.csv`. Each new IP waits about 16 seconds to respect the free API limit, so the first run on a busy machine takes a while. Later runs are faster because results are cached.

### Hosted mode

Setting `CONNTRIAGE_MODE=public` hides the local system scan and enables the shared rate limiter. This is intended for hosting only; leave it unset on your own machine.

<!-- After deploying, uncomment:
### Try it on your phone

Scan the QR code, or open the live demo link above.

![QR code](docs/qr.png)

On a phone, use **IP Lookup** and tap an example, or open **Analyze netstat output** and tap **Load sample netstat output**. The first load may take a few seconds if the app was asleep.
-->

## Sample output

```
[+] Public connections: 177
[+] Unique IPs to check: 129

103.231.99.208      CLEAN       mal=0 sus=0 JP  PubMatic, Inc.       [api] | msedge.exe
103.231.99.234      SUSPICIOUS  mal=0 sus=1 JP  PubMatic, Inc.       [api] | msedge.exe
104.108.242.185     UNKNOWN     mal=0 sus=0 IN  Akamai Technologies, [api] | msedge.exe
104.18.21.114       CLEAN       mal=0 sus=0 N/A Cloudflare, Inc.     [api] | System Idle Process
104.18.25.18        CLEAN       mal=0 sus=0 N/A Cloudflare, Inc.     [api] | msedge.exe
...
```

## Screenshots

![Malicious IP lookup with flagged vendors](docs/malicious.png)

<!-- Add more screenshots to docs/ and uncomment. Redact usernames, local IPs and personal tabs first.
![Low risk result](docs/low-risk.png)
![System scan](docs/scan.png)
-->

## Security considerations

- The API key is read from the environment and never hard-coded. It stays on the server side and is never sent to the browser.
- Input is validated with Python's `ipaddress` module before any API call. Private and reserved addresses are rejected.
- Pasted `netstat` text is size-limited, processed in memory and not stored.
- Cache queries use parameterized SQL, and errors are never cached, so temporary failures can be retried.
- Only public IP addresses are sent to VirusTotal. Process names, ports and private addresses stay on the machine.
- A shared rate limiter protects the API quota in hosted mode.
- The tool is read-only. It reports findings and does not modify firewall rules or block traffic.

## Limitations

- `netstat` is a point-in-time snapshot, so very short-lived connections can be missed.
- The parser supports Windows output only.
- Only IP reputation is checked. Domains, URLs and file hashes are not analyzed.
- Private (internal) traffic is out of scope for reputation checks. Lateral movement inside a network needs behavioural rules, not reputation data.
- All engines are weighted equally, although their accuracy differs.
- The threshold is a heuristic and has not been validated on a large dataset.
- Shared CDN or cloud IPs can produce misleading results, and a single suspicious vote on an ad-network IP is common noise.
- Zero detections does not guarantee that an IP is safe.
- The free VirusTotal tier allows 4 requests per minute and 500 per day. At about 16 seconds per new IP, a first scan with over a hundred new IPs takes more than half an hour. In hosted mode at most 5 new IPs are analyzed per paste.
- It is a single-machine prototype. There is no authentication, multi-device agent or persistent shared database.

## Future scope

- Internal-connections view with rule-based checks (sensitive ports, unexpected processes), with no external API calls
- Linux support (`ss` or `netstat -tunp` parsing)
- Bring-your-own-key input in the hosted demo
- Additional threat-intelligence sources, combined into one score
- Scheduled scans with alerting
- Unit tests and CI
- Formal evaluation of the verdict threshold

## Development note

Built as a learning project with the help of an AI assistant (Claude), which generated much of the code under my direction. I defined the scope and verdict logic, tested the tool on live connections and on known-good and flagged IPs, and debugged the setup.

## Disclaimer

ConnTriage is intended strictly for defensive security analysis, educational purposes, and authorized system monitoring. Reputation data comes from VirusTotal and can contain false positives and false negatives. Always investigate flagged results manually before taking action. Use of the VirusTotal API is subject to VirusTotal's own terms of service.

## License

This project is licensed under the [MIT License](LICENSE).