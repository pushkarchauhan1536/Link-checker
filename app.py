"""
Link Safety Checker – Single input, result page (no alert).
"""
import os
import re
import time
import base64
import ipaddress
from urllib.parse import urlparse

import requests
from flask import Flask, render_template, request
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)

VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()
VT_BASE_URL = "https://www.virustotal.com/api/v3"
FLASK_DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"
FLASK_PORT = int(os.environ.get("FLASK_PORT", 5000))

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
BLOCKLIST_PATH = os.path.join(DATA_DIR, "malicious_domains.txt")

# ----------------------------------------------------------------------
# Heuristic data
# ----------------------------------------------------------------------
DANGEROUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".xyz", ".top", ".club", ".work", ".click",
    ".loan", ".win", ".bid", ".vip", ".live",
}

SUSPICIOUS_KEYWORDS = [
    "secure", "login", "verify", "account", "update",
    "confirm", "signin", "auth", "password", "billing",
    "wallet", "support", "service", "alert", "suspend",
]

TRUSTED_DOMAINS = {
    "google.com", "github.com", "microsoft.com", "apple.com",
    "amazon.com", "wikipedia.org", "mozilla.org", "cloudflare.com",
    "stackoverflow.com", "anthropic.com", "python.org",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly",
}

# ----------------------------------------------------------------------
# VirusTotal rate limiter
# ----------------------------------------------------------------------
_vt_request_log = []
VT_PER_MINUTE_LIMIT = 4
VT_PER_DAY_LIMIT = 500

def _vt_rate_limit_ok():
    global _vt_request_log
    now = time.time()
    _vt_request_log = [t for t in _vt_request_log if now - t < 86400]
    per_day = len(_vt_request_log)
    per_minute = len([t for t in _vt_request_log if now - t < 60])
    return per_day < VT_PER_DAY_LIMIT and per_minute < VT_PER_MINUTE_LIMIT

def _vt_record_request():
    global _vt_request_log
    _vt_request_log.append(time.time())

# ----------------------------------------------------------------------
# URL helpers
# ----------------------------------------------------------------------
def normalize_url(raw_url):
    raw_url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url):
        raw_url = "https://" + raw_url
    return raw_url

def is_valid_url(url):
    try:
        parsed = urlparse(url)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc)
    except ValueError:
        return False

def get_domain(url):
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    if "@" in host:
        host = host.split("@")[-1]
    if ":" in host:
        host = host.split(":")[0]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host

def get_apex_domain(domain):
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain

def is_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

# ----------------------------------------------------------------------
# Local blocklist (loaded once)
# ----------------------------------------------------------------------
def load_blocklist():
    domains = set()
    try:
        with open(BLOCKLIST_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    domains.add(line)
    except FileNotFoundError:
        pass
    return domains

BLOCKLIST = load_blocklist()

# ----------------------------------------------------------------------
# Heuristic checks (domain + path)
# ----------------------------------------------------------------------
def run_heuristic_checks(url):
    domain = get_domain(url)
    apex = get_apex_domain(domain)

    if apex in TRUSTED_DOMAINS:
        return False, [], True

    reasons = []

    if is_ip_address(domain):
        reasons.append(f"Uses a raw IP address ({domain}) instead of a domain name")

    for tld in DANGEROUS_TLDS:
        if domain.endswith(tld):
            reasons.append(f"Uses '{tld}' TLD (commonly used for phishing/spam)")
            break

    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in domain]
    if found_keywords:
        shown = ", ".join(f"'{k}'" for k in found_keywords[:3])
        reasons.append(f"Domain contains {shown} (possible impersonation)")

    hyphen_count = domain.count("-")
    if hyphen_count >= 2:
        reasons.append("Domain has multiple hyphens (possible typosquatting)")

    if re.search(r"[0o]{1}[0-9]|[a-z][0-9][a-z]", domain) and hyphen_count >= 1:
        reasons.append("Domain mixes letters/numbers in a typosquatting style")

    if domain in BLOCKLIST or apex in BLOCKLIST:
        reasons.append(f"Domain '{domain}' matches a known malicious-domain blocklist entry")

    if domain.count(".") >= 4:
        reasons.append("Unusually long subdomain chain (possible obfuscation)")

    # Check path/query/fragment for suspicious keywords
    if not reasons:
        parsed = urlparse(url)
        full_path = parsed.path + (parsed.query or '') + (parsed.fragment or '')
        full_path_lower = full_path.lower()
        path_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_path_lower]
        if path_keywords:
            reasons.append(f"Path contains suspicious keywords: {', '.join(path_keywords[:3])}")

    is_dangerous = len(reasons) > 0
    return is_dangerous, reasons, False

def is_shortened_url(domain):
    return domain in URL_SHORTENERS or get_apex_domain(domain) in URL_SHORTENERS

# ----------------------------------------------------------------------
# VirusTotal integration
# ----------------------------------------------------------------------
def vt_url_id(url):
    encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    return encoded

def check_virustotal(url):
    result = {
        "available": False,
        "status": "Not checked",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "error": None,
        "submitted": False,
    }
    if not VT_API_KEY:
        result["error"] = "VirusTotal API key not configured"
        result["status"] = "API key missing"
        return result
    if not _vt_rate_limit_ok():
        result["error"] = "VirusTotal rate limit reached"
        result["status"] = "Rate limited"
        return result

    headers = {"x-apikey": VT_API_KEY}
    try:
        url_id = vt_url_id(url)
        _vt_record_request()
        resp = requests.get(f"{VT_BASE_URL}/urls/{url_id}", headers=headers, timeout=10)
        if resp.status_code == 404:
            _vt_record_request()
            submit_resp = requests.post(
                f"{VT_BASE_URL}/urls",
                headers=headers,
                data={"url": url},
                timeout=10,
            )
            if submit_resp.status_code in (200, 201):
                result["available"] = True
                result["submitted"] = True
                result["status"] = "Submitted for analysis (results not ready yet)"
                return result
            else:
                result["error"] = f"Submission failed (HTTP {submit_resp.status_code})"
                result["status"] = "Submission failed"
                return result
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            result["available"] = True
            result["malicious"] = stats.get("malicious", 0)
            result["suspicious"] = stats.get("suspicious", 0)
            result["harmless"] = stats.get("harmless", 0)
            result["undetected"] = stats.get("undetected", 0)
            if result["malicious"] > 0:
                result["status"] = f"Flagged malicious by {result['malicious']} vendor(s)"
            elif result["suspicious"] > 0:
                result["status"] = f"Flagged suspicious by {result['suspicious']} vendor(s)"
            else:
                result["status"] = "No vendors flagged this URL as malicious"
            return result
        result["error"] = f"Unexpected HTTP {resp.status_code}"
        result["status"] = "Error"
        return result
    except Exception as e:
        result["error"] = str(e)
        result["status"] = "Error"
        return result

# ----------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/check", methods=["POST"])
def check():
    raw_link = request.form.get("link_to_check", "")
    if not raw_link.strip():
        return render_template("index.html", error="Please enter a link to check.")

    link = normalize_url(raw_link)
    if not is_valid_url(link):
        return render_template("index.html", error=f"'{raw_link}' doesn't look like a valid URL.")

    # Local heuristics
    is_dangerous, reasons, is_trusted = run_heuristic_checks(link)

    # VirusTotal (if not trusted)
    vt_result = None
    if not is_trusted:
        vt_result = check_virustotal(link)
        if vt_result.get("available") and vt_result.get("malicious", 0) > 0:
            is_dangerous = True
            reasons.append(f"VirusTotal: flagged malicious by {vt_result['malicious']} vendor(s)")
        elif vt_result.get("available") and vt_result.get("suspicious", 0) > 0:
            is_dangerous = True
            reasons.append(f"VirusTotal: flagged suspicious by {vt_result['suspicious']} vendor(s)")

    return render_template(
        "result.html",
        link=link,
        is_dangerous=is_dangerous,
        reasons=reasons,
        is_trusted=is_trusted,
        vt_result=vt_result
    )

if __name__ == "__main__":
    app.run(debug=FLASK_DEBUG, port=FLASK_PORT)