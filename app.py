import ipaddress
import os
import time

import pandas as pd
import streamlit as st

from src.cache import get_cached, save_cache
from src.connections import (get_public_connections, get_unique_ips,
                             is_public_ip, parse_connections)
from src.process_info import get_process_name
from src.ratelimit import RateLimiter
from src.virustotal import MALICIOUS_THRESHOLD, check_ip, get_verdict

DELAY = 16  # free API tier allows 4 requests per minute
PUBLIC_MODE = os.getenv("CONNTRIAGE_MODE", "local") == "public"

MAX_PASTE_CHARS = 60_000   # reject oversized input
MAX_PASTE_IPS = 300        # unique IPs processed per paste
MAX_PASTE_LOOKUPS = 5      # new VirusTotal lookups per paste

SEVERITY = {"MALICIOUS": 0, "SUSPICIOUS": 1, "LOW RISK": 2, "ERROR": 3,
            "UNKNOWN": 4, "NOT CHECKED": 5, "CLEAN": 6}
COLORS = {"MALICIOUS": "#f8d7da", "SUSPICIOUS": "#fff3cd",
          "LOW RISK": "#fff9db", "UNKNOWN": "#e2e3e5", "CLEAN": "#d4edda"}
STATUS_COLORS = {"malicious": "#dc3545", "suspicious": "#fd7e14",
                 "harmless": "#28a745", "undetected": "#adb5bd"}
CARD_INFO = {
    "malicious": ("Malicious", "Engines that say this IP is dangerous"),
    "suspicious": ("Suspicious", "Engines that are unsure but see warning signs"),
    "harmless": ("Harmless", "Engines that checked it and found it safe"),
    "undetected": ("Undetected", "Engines that checked but gave no opinion"),
}

# One-tap examples, so the app is usable on a phone without typing
EXAMPLE_IPS = [
    ("Google DNS", "8.8.8.8"),
    ("Cloudflare DNS", "1.1.1.1"),
    ("Previously flagged IP", "103.158.138.179"),
]

# Sample input only. Verdicts always come from live VirusTotal lookups.
SAMPLE_NETSTAT = """  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1360
  TCP    192.168.1.5:50123      8.8.8.8:443            ESTABLISHED     4321
  TCP    192.168.1.5:50124      1.1.1.1:443            ESTABLISHED     4321
  TCP    192.168.1.5:50130      103.158.138.179:443    ESTABLISHED     5120
  TCP    192.168.1.5:50140      192.168.1.1:80         ESTABLISHED     4321
"""

st.set_page_config(page_title="ConnTriage | Threat Analyzer", page_icon="🛡️",
                   layout="wide")

# Readable column on desktop, tighter padding on phones
st.markdown(
    "<style>"
    ".block-container{max-width:1100px;padding-top:2rem;padding-bottom:1rem}"
    "@media (max-width:640px){"
    ".block-container{padding:1rem 0.8rem}"
    "h1{font-size:1.8rem !important}}"
    "</style>",
    unsafe_allow_html=True,
)


@st.cache_resource
def get_limiter():
    """One limiter shared by all visitors (protects the API key quota)."""
    return RateLimiter(max_calls=4, period_seconds=60)


def use_example(ip):
    """Button callback: fill the IP box and trigger the analysis."""
    st.session_state["ip_input"] = ip
    st.session_state["auto_run"] = True


def load_sample():
    """Button callback: fill the paste box with sample netstat output."""
    st.session_state["paste_input"] = SAMPLE_NETSTAT


def style_verdict(value):
    color = COLORS.get(value, "")
    return f"background-color: {color}; color: #212529" if color else ""


def build_table(rows):
    """Turn result rows into a DataFrame sorted by severity."""
    df = pd.DataFrame(rows)
    df["_rank"] = df["verdict"].map(SEVERITY)
    return df.sort_values("_rank").drop(columns="_rank").reset_index(drop=True)


def render_results(df, key):
    """Summary counters, highlighted table and CSV download."""
    counts = df["verdict"].value_counts()
    labels = ["MALICIOUS", "SUSPICIOUS", "LOW RISK", "UNKNOWN", "CLEAN",
              "ERROR", "NOT CHECKED"]

    cols = st.columns(len(labels))
    for col, label in zip(cols, labels):
        col.metric(label.title(), int(counts.get(label, 0)))

    flagged = counts.get("MALICIOUS", 0) + counts.get("SUSPICIOUS", 0)
    incomplete = counts.get("NOT CHECKED", 0) + counts.get("ERROR", 0)

    if flagged:
        st.error("Flagged IPs detected. Review the highlighted rows below.")
    elif incomplete:
        st.warning(f"No malicious or suspicious IPs among the checked "
                   f"addresses, but {incomplete} could not be checked. "
                   f"Run the analysis again to complete them.")
    else:
        st.success("No malicious or suspicious IPs detected.")

    st.dataframe(df.style.map(style_verdict, subset=["verdict"]),
                 hide_index=True)

    st.download_button("Download CSV report", df.to_csv(index=False),
                       file_name="conntriage_report.csv", mime="text/csv",
                       key=f"download_{key}")


# ---------------------------------------------------------------- IP lookup
def render_vote_cards(result):
    """Four compact colour-coded cards with a one-line meaning each."""
    cols = st.columns(4)
    for col, key in zip(cols, CARD_INFO):
        label, description = CARD_INFO[key]
        color = STATUS_COLORS[key]
        value = result.get(key, 0) or 0
        col.markdown(
            f'<div style="border-left:5px solid {color};background:{color}1f;'
            f'padding:8px 12px;border-radius:6px">'
            f'<div style="font-size:0.75rem;font-weight:700;color:{color};'
            f'text-transform:uppercase">{label}</div>'
            f'<div style="font-size:1.7rem;font-weight:700;line-height:1.1">'
            f'{value}</div>'
            f'<div style="font-size:0.72rem;opacity:0.75">{description}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )


def render_breakdown_bar(result):
    """Stacked bar showing how the engines voted."""
    keys = ["malicious", "suspicious", "harmless", "undetected"]
    total = sum(result.get(k, 0) or 0 for k in keys)
    if total == 0:
        return
    segments = "".join(
        f'<div title="{k}: {result.get(k, 0)}" style="width:'
        f'{result.get(k, 0) / total * 100:.2f}%;background:{STATUS_COLORS[k]};'
        f'height:16px"></div>'
        for k in keys if result.get(k, 0)
    )
    st.markdown(
        f'<div style="display:flex;border-radius:6px;overflow:hidden">'
        f'{segments}</div>',
        unsafe_allow_html=True,
    )


def verdict_reason(verdict, result):
    """One-line explanation of why this verdict was assigned."""
    mal, sus = result["malicious"], result["suspicious"]
    if verdict == "MALICIOUS":
        return (f"Why MALICIOUS? ConnTriage needs {MALICIOUS_THRESHOLD} or more "
                f"malicious votes. This IP has {mal}.")
    if verdict == "SUSPICIOUS":
        return (f"Why SUSPICIOUS? {sus} engine(s) consider this IP suspicious "
                f"and {mal} flagged it as malicious.")
    if verdict == "LOW RISK":
        return (f"Why LOW RISK? Only {mal} engine(s) flagged this IP, below the "
                f"{MALICIOUS_THRESHOLD} needed for MALICIOUS, and none rated it "
                f"suspicious. Isolated detections are often false positives, "
                f"even on well-known services.")
    if verdict == "UNKNOWN":
        return ("Why UNKNOWN? No engine rated this IP as malicious, suspicious "
                "or harmless, so it cannot be called safe.")
    return ("Why CLEAN? Engines rated this IP and none flagged it as malicious "
            "or suspicious.")


def render_flagged_engines(result):
    """Table of the engines that flagged this IP."""
    flagged = result.get("flagged_by", [])
    if not flagged:
        return

    st.markdown(f"**Engines that flagged this IP ({len(flagged)})**")
    df = pd.DataFrame(flagged).rename(columns={
        "engine": "Vendor / engine",
        "category": "Vote",
        "label": "Detection label",
    })
    df["Vote"] = df["Vote"].str.title()
    st.dataframe(df, hide_index=True)
    st.caption("Vendor names and labels are reported by VirusTotal and reflect "
               "each vendor's own opinion, not confirmed fact.")


def render_lookup():
    # Input and button share one row; pressing Enter also submits
    with st.form("lookup_form", border=False):
        c_in, c_btn = st.columns([5, 1], vertical_alignment="bottom")
        ip = c_in.text_input("Enter an IP address", placeholder="e.g. 8.8.8.8",
                             key="ip_input")
        submitted = c_btn.form_submit_button("Analyze", type="primary",
                                             use_container_width=True)

    st.caption("Or tap an example (live VirusTotal lookup):")
    ex_cols = st.columns(len(EXAMPLE_IPS))
    for col, (label, example_ip) in zip(ex_cols, EXAMPLE_IPS):
        col.button(label, key=f"ex_{example_ip}", help=example_ip,
                   on_click=use_example, args=(example_ip,),
                   use_container_width=True)

    if st.session_state.pop("auto_run", False):
        submitted = True
        ip = st.session_state.get("ip_input", ip)

    if not submitted:
        return

    ip = ip.strip()

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        st.error("Invalid input. Please enter a valid IPv4 or IPv6 address.")
        return

    if not ip_obj.is_global:
        st.warning("This is a private or reserved address. "
                   "Reputation lookups apply only to public IP addresses.")
        return

    result = get_cached(ip)
    source = "Local cache"
    if result is not None and "error" not in result and "flagged_by" not in result:
        result = None  # old cache entry without engine names: fetch it again

    if result is None:
        if not get_limiter().allow():
            st.warning("The service is busy. Please try again in a minute.")
            return
        with st.spinner("Querying VirusTotal..."):
            result = check_ip(ip)
        save_cache(ip, result)
        source = "VirusTotal API"

    verdict = get_verdict(result)

    if verdict == "ERROR":
        st.error(f"Lookup failed: {result['error']}")
        return

    # Verdict banner (verdict and IP on one line)
    if verdict == "MALICIOUS":
        st.error(f"🚨 MALICIOUS  ·  {ip}")
    elif verdict == "SUSPICIOUS":
        st.warning(f"⚠️ SUSPICIOUS  ·  {ip}")
    elif verdict == "LOW RISK":
        st.info(f"🟡 LOW RISK  ·  {ip}")
    elif verdict == "UNKNOWN":
        st.info(f"❔ UNKNOWN  ·  {ip}")
    else:
        st.success(f"✅ CLEAN  ·  {ip}")

    keys = ["malicious", "suspicious", "harmless", "undetected"]
    total = sum(result.get(k, 0) or 0 for k in keys)
    mal = result["malicious"]

    st.markdown(f"**{mal} of {total}** security engines flagged this IP as "
                f"malicious. Each engine votes independently.")

    render_vote_cards(result)

    st.write("")
    render_breakdown_bar(result)
    st.caption("🟥 Malicious  ·  🟧 Suspicious  ·  🟩 Harmless  ·  ⬜ Undetected")
    st.caption(verdict_reason(verdict, result))
    render_flagged_engines(result)

    c1, c2 = st.columns([4, 1], vertical_alignment="center")
    c1.markdown(f"**Country:** {result['country']}  ·  "
                f"**Network owner:** {result['owner']}  ·  "
                f"Source: {source}")
    c2.link_button("Full VirusTotal report",
                   f"https://www.virustotal.com/gui/ip-address/{ip}",
                   use_container_width=True)

    with st.expander("How ConnTriage decides the verdict"):
        st.markdown(
            "| Votes | Verdict |\n"
            "|---|---|\n"
            f"| {MALICIOUS_THRESHOLD} or more engines say **malicious** | MALICIOUS |\n"
            "| Any engine says **suspicious** | SUSPICIOUS |\n"
            f"| 1-{MALICIOUS_THRESHOLD - 1} say malicious, none suspicious | LOW RISK |\n"
            "| No engine rated it | UNKNOWN |\n"
            "| Everything else | CLEAN |\n\n"
            f"The threshold of {MALICIOUS_THRESHOLD} requires agreement between "
            "several independent engines, because a single engine sometimes "
            "flags a legitimate service, even well-known DNS resolvers."
        )


# ------------------------------------------------- local system scan (local)
def run_scan(max_api):
    """Scan this machine's live connections and return a DataFrame."""
    conns = get_public_connections()
    if not conns:
        return None

    ips = get_unique_ips(conns)

    ip_procs, ip_ports = {}, {}
    for c in conns:
        name = get_process_name(c["pid"])
        ip_procs.setdefault(c["remote_ip"], set()).add(name)
        ip_ports.setdefault(c["remote_ip"], set()).add(c["remote_port"])

    rows = []
    api_calls = 0
    progress = st.progress(0.0, text="Starting scan...")

    for i, ip in enumerate(ips):
        progress.progress(i / len(ips),
                          text=f"Analyzing {ip} ({i + 1}/{len(ips)})")

        result = get_cached(ip)
        source = "cache"

        if result is None:
            if api_calls >= max_api:
                result, source = {}, "skipped"
            else:
                if api_calls > 0:
                    time.sleep(DELAY)  # respect the API rate limit
                result = check_ip(ip)
                save_cache(ip, result)
                api_calls += 1
                source = "api"

        verdict = get_verdict(result) if result else "NOT CHECKED"

        rows.append({
            "ip": ip,
            "verdict": verdict,
            "malicious": result.get("malicious", ""),
            "suspicious": result.get("suspicious", ""),
            "harmless": result.get("harmless", ""),
            "country": result.get("country", ""),
            "owner": result.get("owner", result.get("error", "")),
            "processes": ", ".join(sorted(ip_procs[ip])),
            "ports": ", ".join(sorted(ip_ports[ip])),
            "source": source,
        })

    progress.empty()
    return build_table(rows)


def render_scan():
    st.write("Analyze the live network connections of this machine. "
             "Remote public IPs are mapped to their processes and checked "
             "against VirusTotal.")

    max_api = st.number_input(
        "Maximum new VirusTotal lookups per scan", min_value=1, max_value=50,
        value=30, help="The free API tier allows 4 requests per minute "
                       "(about 16 seconds per new IP). Cached IPs do not count.")

    if st.button("Run scan", type="primary"):
        df = run_scan(int(max_api))
        if df is None:
            st.info("No active connections to public IP addresses were found.")
            st.session_state.pop("scan_df", None)
        else:
            st.session_state["scan_df"] = df

    df = st.session_state.get("scan_df")
    if df is not None:
        render_results(df, "scan")


# ------------------------------------------- analyze pasted netstat output
def analyze_pasted(raw):
    """Analyze user-supplied `netstat -ano` text. Returns (DataFrame, message)."""
    try:
        conns = parse_connections(raw)
    except (ValueError, IndexError):
        return None, "The text could not be parsed as `netstat -ano` output."

    public = [c for c in conns if is_public_ip(c["remote_ip"])]
    if not public:
        return None, ("No connections to public IP addresses were found. "
                      "Make sure you pasted the full output of `netstat -ano`.")

    ip_ports, ip_states = {}, {}
    for c in public:
        ip_ports.setdefault(c["remote_ip"], set()).add(c["remote_port"])
        ip_states.setdefault(c["remote_ip"], set()).add(c["state"])

    ips = sorted(ip_ports)[:MAX_PASTE_IPS]

    rows = []
    new_lookups = 0
    progress = st.progress(0.0, text="Analyzing...")

    for i, ip in enumerate(ips):
        progress.progress(i / len(ips),
                          text=f"Analyzing {ip} ({i + 1}/{len(ips)})")

        result = get_cached(ip)
        source = "cache"

        if result is None:
            if new_lookups >= MAX_PASTE_LOOKUPS or not get_limiter().allow():
                result, source = {}, "skipped"
            else:
                result = check_ip(ip)
                save_cache(ip, result)
                new_lookups += 1
                source = "api"

        verdict = get_verdict(result) if result else "NOT CHECKED"

        rows.append({
            "ip": ip,
            "verdict": verdict,
            "malicious": result.get("malicious", ""),
            "suspicious": result.get("suspicious", ""),
            "harmless": result.get("harmless", ""),
            "country": result.get("country", ""),
            "owner": result.get("owner", result.get("error", "")),
            "ports": ", ".join(sorted(ip_ports[ip])),
            "states": ", ".join(sorted(ip_states[ip])),
            "source": source,
        })

    progress.empty()
    return build_table(rows), None


def render_paste():
    st.write("Run `netstat -ano` in Command Prompt on your own Windows machine, "
             "copy the output and paste it below. ConnTriage extracts the public "
             "remote IPs and checks their reputation. On a phone, tap the "
             "sample button instead.")
    st.caption("Pasted text is processed in memory and is not stored. "
               "Process names are not available in this mode, because process "
               "IDs belong to your machine.")

    st.button("Load sample netstat output", on_click=load_sample)

    raw = st.text_area("netstat -ano output", height=220, key="paste_input",
                       placeholder="  Proto  Local Address  Foreign Address  State  PID")

    if st.button("Analyze output", type="primary"):
        if not raw.strip():
            st.warning("Please paste some `netstat -ano` output first.")
        elif len(raw) > MAX_PASTE_CHARS:
            st.error("The input is too large. Please paste a shorter output.")
        else:
            df, message = analyze_pasted(raw)
            if df is None:
                st.error(message)
                st.session_state.pop("paste_df", None)
            else:
                st.session_state["paste_df"] = df

    df = st.session_state.get("paste_df")
    if df is not None:
        if (df["verdict"] == "NOT CHECKED").any():
            st.info(f"At most {MAX_PASTE_LOOKUPS} new VirusTotal lookups run per "
                    "analysis. Rows marked NOT CHECKED can be completed by "
                    "analyzing the same output again after a minute.")
        render_results(df, "paste")


# ------------------------------------------------------------- how it works
def render_about():
    st.subheader("How ConnTriage works")
    st.markdown(
        "ConnTriage automates network connection triage. Instead of copying "
        "IPs one by one into VirusTotal, it collects them from the system, "
        "maps them to programs, and checks them in one run."
    )

    st.markdown("#### Pipeline")
    st.code(
        "netstat -ano\n"
        "  -> parse connections (IPv4 and IPv6)\n"
        "  -> keep public IPs only\n"
        "  -> map PID to process name (psutil)\n"
        "  -> cache lookup (SQLite, 24 hours)\n"
        "  -> VirusTotal API v3 (cache miss only)\n"
        "  -> rule-based verdict\n"
        "  -> table, CSV report",
        language="text",
    )

    st.markdown("#### How to read a result")
    st.markdown(
        "VirusTotal asks dozens of independent engines about an IP. The "
        "engines include antivirus vendors and threat-intelligence feeds, "
        "and each one votes on its own:\n\n"
        "- **Malicious:** engines that say the IP is dangerous\n"
        "- **Suspicious:** engines that are unsure but see warning signs\n"
        "- **Harmless:** engines that checked it and found it safe\n"
        "- **Undetected:** engines that checked but gave no opinion\n\n"
        "The verdict is not provided by VirusTotal. ConnTriage derives it "
        "from these vote counts using the rules below. The IP Lookup view "
        "also lists which engines flagged the IP and the label each one gave."
    )

    st.markdown("#### Verdict rules (checked in this order)")
    st.table(pd.DataFrame({
        "Condition": [
            "Request failed",
            "No engine rated the IP",
            f"{MALICIOUS_THRESHOLD} or more engines say malicious",
            "Any engine says suspicious",
            f"1-{MALICIOUS_THRESHOLD - 1} say malicious, none suspicious",
            "Otherwise",
        ],
        "Verdict": ["ERROR", "UNKNOWN", "MALICIOUS", "SUSPICIOUS",
                    "LOW RISK", "CLEAN"],
    }))

    st.markdown("#### Design decisions")
    st.markdown(
        "- **Public IPs only:** private addresses have no global reputation.\n"
        f"- **Threshold of {MALICIOUS_THRESHOLD}:** a tunable heuristic, not "
        "an official standard. A single engine occasionally flags a "
        "legitimate service, for example well-known public DNS resolvers.\n"
        "- **LOW RISK tier:** isolated detections are reported without "
        "raising a false alarm.\n"
        "- **UNKNOWN is not CLEAN:** an unrated IP is not proven safe.\n"
        "- **Caching:** the free API allows 4 requests per minute.\n"
        "- **Read-only:** the tool reports findings and changes nothing "
        "on the system."
    )

    st.markdown("#### Limitations")
    st.markdown(
        "- `netstat` is a snapshot, short-lived connections can be missed.\n"
        "- Windows output format only.\n"
        "- IP reputation only, no domains, URLs or file hashes.\n"
        "- Private (internal) traffic is out of scope for reputation checks.\n"
        "- All engines are weighted equally, though their accuracy differs.\n"
        "- Shared CDN/cloud IPs can give misleading results.\n"
        "- Zero detections does not guarantee an IP is safe."
    )


# ---------------------------------------------------------------------- UI
st.title("🛡️ ConnTriage")
st.caption("Automated network connection triage with process mapping "
           "and VirusTotal reputation")

if PUBLIC_MODE:
    # Hosted demo: a server cannot read the visitor's connections, so the
    # live system scan is replaced by analysis of pasted netstat output.
    tab_lookup, tab_paste, tab_about = st.tabs(
        ["IP Lookup", "Analyze netstat output", "How it works"])
    with tab_lookup:
        render_lookup()
    with tab_paste:
        render_paste()
    with tab_about:
        render_about()
else:
    tab_lookup, tab_scan, tab_paste, tab_about = st.tabs(
        ["IP Lookup", "Scan My System", "Analyze netstat output",
         "How it works"])
    with tab_lookup:
        render_lookup()
    with tab_scan:
        render_scan()
    with tab_paste:
        render_paste()
    with tab_about:
        render_about()