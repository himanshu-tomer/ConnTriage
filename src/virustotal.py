import os
import time

import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
MALICIOUS_THRESHOLD = 3  # detections needed for MALICIOUS (tunable heuristic)


def check_ip(ip):
    """Fetch the reputation of a single IP from the VirusTotal API."""
    headers = {"x-apikey": API_KEY}

    r = None
    for attempt in range(2):  # one retry on transient network errors
        try:
            r = requests.get(VT_URL + ip, headers=headers, timeout=(5, 15))
            break
        except requests.RequestException as e:
            if attempt == 1:
                return {"ip": ip, "error": f"Network error ({type(e).__name__})"}
            time.sleep(2)

    if r.status_code != 200:
        return {"ip": ip, "error": f"HTTP {r.status_code}"}

    attr = r.json()["data"]["attributes"]
    stats = attr["last_analysis_stats"]

    # Names of the engines that flagged this IP (malicious first, then suspicious)
    engine_results = attr.get("last_analysis_results", {})
    flagged_by = sorted(
        (
            {
                "engine": name,
                "category": info.get("category"),
                "label": info.get("result") or "",
            }
            for name, info in engine_results.items()
            if info.get("category") in ("malicious", "suspicious")
        ),
        key=lambda e: (e["category"] != "malicious", e["engine"].lower()),
    )

    return {
        "ip": ip,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "country": attr.get("country", "N/A"),
        "owner": attr.get("as_owner", "N/A"),
        "flagged_by": flagged_by,
    }


def get_verdict(result):
    """Derive a verdict from the engine vote counts."""
    if "error" in result:
        return "ERROR"

    total = result["malicious"] + result["suspicious"] + result["harmless"]
    if total == 0:
        return "UNKNOWN"  # no engine rated this IP as malicious, suspicious or harmless

    if result["malicious"] >= MALICIOUS_THRESHOLD:
        return "MALICIOUS"
    if result["suspicious"] >= 1:
        return "SUSPICIOUS"
    if result["malicious"] >= 1:
        return "LOW RISK"  # isolated detection, often a false positive
    return "CLEAN"