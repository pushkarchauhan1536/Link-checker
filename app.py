"""
Link Safety Checker
====================
A Flask web app that lets a user paste a link, checks it against a set of
heuristics (dangerous TLDs, suspicious keywords, typosquatting patterns,
raw IP addresses, a local blocklist, a trusted whitelist) and, optionally,
the VirusTotal v3 API. If the link looks safe, the user is redirected to
their chosen destination. If it looks dangerous, a warning page explains
why and lets the user decide whether to proceed anyway.

Run:
    pip install -r requirements.txt
    cp .env.example .env   # then add your VirusTotal API key
    python app.py
"""

import os
import re
import time
import base64
import ipaddress
from urllib.parse import urlparse

import requests
from flask import Flask, render_template, request, redirect, abort
from dotenv import load_dotenv


load_dotenv()  # reads .env into os.environ

app = Flask(__name__)

VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()
VT_BASE_URL = "https://www.virustotal.com/api/v3"
FLASK_DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"
FLASK_PORT = int(os.environ.get("FLASK_PORT", 5000))

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
BLOCKLIST_PATH = os.path.join(DATA_DIR, "malicious_domains.txt")

# ---------------------------------------------------------------------------
# Static heuristic data
# ---------------------------------------------------------------------------

# TLDs that are frequently abused for phishing/spam because they are free
# or extremely cheap to register, making them attractive to throwaway
# malicious campaigns.
DANGEROUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",   # Freenom free domains
    ".xyz", ".top", ".club", ".work", ".click",
    ".loan", ".win", ".bid", ".vip", ".live",
}

# Keywords commonly used in phishing domains to impersonate login or
# account-verification flows for legitimate brands/services.
SUSPICIOUS_KEYWORDS = [
    "secure", "login", "verify", "account", "update",
    "confirm", "signin", "auth", "password", "billing",
    "wallet", "support", "service", "alert", "suspend",
]

# Well-known, broadly trusted domains. Apex domain match only (so
# "google.com" matches "mail.google.com" too) — this list is intentionally
# short; extend as needed for your use case.
TRUSTED_DOMAINS = {
    "google.com", "github.com", "microsoft.com", "apple.com",
    "amazon.com", "wikipedia.org", "mozilla.org", "cloudflare.com",
    "stackoverflow.com", "anthropic.com", "python.org",
}

# Known URL shorteners — these get flagged for VirusTotal scanning because
# the real destination is hidden until expanded.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly",
}

# ---------------------------------------------------------------------------
# In-memory VirusTotal rate limiter (4 requests/minute, 500/day — free tier)
# ---------------------------------------------------------------------------

_vt_request_log = []  # list of unix timestamps of recent VT requests

VT_PER_MINUTE_LIMIT = 4
VT_PER_DAY_LIMIT = 500


def _vt_rate_limit_ok():
    """Return True if we're still within VirusTotal's free-tier limits."""
    now = time.time()
    # Drop anything older than 24h
    global _vt_request_log
    _vt_request_log = [t for t in _vt_request_log if now - t < 86400]

    per_day = len(_vt_request_log)
    per_minute = len([t for t in _vt_request_log if now - t < 60])

    return per_day < VT_PER_DAY_LIMIT and per_minute < VT_PER_MINUTE_LIMIT


def _vt_record_request():
    _vt_request_log.append(time.time())


# ---------------------------------------------------------------------------
# Helpers: URL parsing & validation
# ---------------------------------------------------------------------------

def normalize_url(raw_url):
    """Ensure the URL has a scheme; default to https:// if missing."""
    raw_url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url):
        raw_url = "https://" + raw_url
    return raw_url


def is_valid_url(url):
    """Basic structural validation — has a scheme and a non-empty host."""
    try:
        parsed = urlparse(url)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc)
    except ValueError:
        return False


def get_domain(url):
    """Return the lowercase hostname (without port) of a URL."""
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    if "@" in host:  # strip any userinfo like user:pass@host
        host = host.split("@")[-1]
    if ":" in host:  # strip port
        host = host.split(":")[0]
    return host


def get_apex_domain(domain):
    """
    Very rough apex-domain extraction (last two labels), good enough for
    matching against our small trusted/blocklist sets. Not a full public-
    suffix-list implementation.
    """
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


# ---------------------------------------------------------------------------
# Local blocklist
# ---------------------------------------------------------------------------

def load_blocklist():
    """Load the local malicious-domain blocklist from disk."""
    domains = set()
    try:
        with open(BLOCKLIST_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    domains.add(line)
    except FileNotFoundError:
        # Fail open on missing file — just means no local entries loaded.
        pass
    return domains


# ---------------------------------------------------------------------------
# Heuristic checks (all local, no network calls)
# ---------------------------------------------------------------------------

def run_heuristic_checks(url):
    """
    Run all local (non-VirusTotal) checks on a URL.
    Returns (is_dangerous: bool, reasons: list[str], is_trusted: bool)
    """
    reasons = []
    domain = get_domain(url)
    apex = get_apex_domain(domain)

    # 1. Whitelist short-circuit — trusted domains skip further heuristics.
    if apex in TRUSTED_DOMAINS:
        return False, [], True

    # 2. IP address instead of domain name.
    if is_ip_address(domain):
        reasons.append(f"Uses a raw IP address ({domain}) instead of a domain name")

    # 3. Dangerous TLD.
    for tld in DANGEROUS_TLDS:
        if domain.endswith(tld):
            reasons.append(f"Uses '{tld}' TLD (commonly used for phishing/spam)")
            break

    # 4. Suspicious keywords in the domain.
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in domain]
    if found_keywords:
        shown = ", ".join(f"'{k}'" for k in found_keywords[:3])
        reasons.append(f"Contains {shown} (possible impersonation attempt)")

    # 5. Typosquatting signals — excessive hyphens or digit-for-letter swaps.
    hyphen_count = domain.count("-")
    if hyphen_count >= 2:
        reasons.append("Domain has multiple hyphens (possible typosquatting)")

    if re.search(r"[0o]{1}[0-9]|[a-z][0-9][a-z]", domain) and hyphen_count >= 1:
        reasons.append("Domain mixes letters/numbers in a way typical of typosquatting")

    # 6. Local blocklist match.
    blocklist = load_blocklist()
    if domain in blocklist or apex in blocklist:
        reasons.append(f"Domain '{domain}' matches a known malicious-domain blocklist entry")

    # 7. Excessively long subdomain chains (common in obfuscated phishing links).
    if domain.count(".") >= 4:
        reasons.append("Unusually long subdomain chain (possible obfuscation)")

    is_dangerous = len(reasons) > 0
    return is_dangerous, reasons, False


def is_shortened_url(domain):
    return domain in URL_SHORTENERS or get_apex_domain(domain) in URL_SHORTENERS


# ---------------------------------------------------------------------------
# VirusTotal integration
# ---------------------------------------------------------------------------

def vt_url_id(url):
    """VirusTotal identifies URLs by base64-urlsafe-no-padding of the URL."""
    encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    return encoded


def check_virustotal(url):
    """
    Query VirusTotal for a URL's reputation.

    Returns a dict:
        {
            "available": bool,       # did we get a usable result?
            "status": str,           # human-readable status
            "malicious": int,
            "suspicious": int,
            "harmless": int,
            "undetected": int,
            "error": str | None,
        }
    """
    result = {
        "available": False,
        "status": "Not checked",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "error": None,
    }

    if not VT_API_KEY:
        result["error"] = "VirusTotal API key not configured (set VT_API_KEY in .env)"
        result["status"] = "API key missing"
        return result

    if not _vt_rate_limit_ok():
        result["error"] = "VirusTotal rate limit reached (4/min or 500/day) — falling back to local checks only"
        result["status"] = "Rate limited"
        return result

    headers = {"x-apikey": VT_API_KEY}

    try:
        # Step 1: try to fetch an existing analysis report for this URL.
        url_id = vt_url_id(url)
        _vt_record_request()
        resp = requests.get(f"{VT_BASE_URL}/urls/{url_id}", headers=headers, timeout=10)

        if resp.status_code == 404:
            # Not previously analyzed — submit it for a fresh scan.
            _vt_record_request()
            submit_resp = requests.post(
                f"{VT_BASE_URL}/urls",
                headers=headers,
                data={"url": url},
                timeout=10,
            )
            if submit_resp.status_code in (200, 201):
                result["available"] = True
                result["status"] = "Submitted for analysis (results not yet ready — try again shortly)"
                return result
            else:
                result["error"] = f"VirusTotal submission failed (HTTP {submit_resp.status_code})"
                result["status"] = "Submission failed"
                return result

        if resp.status_code == 200:
            data = resp.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            result["available"] = True
            result["malicious"] = stats.get("malicious", 0)
            result["suspicious"] = stats.get("suspicious", 0)
            result["harmless"] = stats.get("harmless", 0)
            result["undetected"] = stats.get("undetected", 0)

            if result["malicious"] > 0:
                result["status"] = f"Flagged malicious by {result['malicious']} security vendor(s)"
            elif result["suspicious"] > 0:
                result["status"] = f"Flagged suspicious by {result['suspicious']} security vendor(s)"
            else:
                result["status"] = "No vendors flagged this URL as malicious"
            return result

        if resp.status_code == 401:
            result["error"] = "VirusTotal API key invalid or unauthorized"
            result["status"] = "Authentication failed"
            return result

        result["error"] = f"Unexpected VirusTotal response (HTTP {resp.status_code})"
        result["status"] = "Error"
        return result

    except requests.exceptions.Timeout:
        result["error"] = "VirusTotal request timed out"
        result["status"] = "Timeout"
        return result
    except requests.exceptions.RequestException as exc:
        result["error"] = f"VirusTotal request failed: {exc}"
        result["status"] = "Connection error"
        return result


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/check", methods=["POST"])
def check():
    raw_link = request.form.get("link_to_check", "")
    raw_destination = request.form.get("destination", "")

    if not raw_link.strip() or not raw_destination.strip():
        return render_template(
            "index.html",
            error="Both fields are required — please enter a link and a destination.",
        )

    link = normalize_url(raw_link)
    destination = normalize_url(raw_destination)

    if not is_valid_url(link):
        return render_template(
            "index.html",
            error=f"'{raw_link}' doesn't look like a valid URL.",
        )
    if not is_valid_url(destination):
        return render_template(
            "index.html",
            error=f"'{raw_destination}' doesn't look like a valid destination URL.",
        )

    # 1. Local heuristics first (fast, free, always available).
    is_dangerous, reasons, is_trusted = run_heuristic_checks(link)

    # 2. VirusTotal — run it for anything not already explicitly trusted,
    #    and especially for shorteners where the real target is hidden.
    domain = get_domain(link)
    vt_result = None
    if not is_trusted:
        vt_result = check_virustotal(link)
        if vt_result["available"] and vt_result["malicious"] > 0:
            is_dangerous = True
            reasons.append(
                f"VirusTotal: flagged malicious by {vt_result['malicious']} security vendor(s)"
            )
        elif vt_result["available"] and vt_result["suspicious"] > 0:
            is_dangerous = True
            reasons.append(
                f"VirusTotal: flagged suspicious by {vt_result['suspicious']} security vendor(s)"
            )

    if is_trusted and not reasons:
        # Explicitly whitelisted — go straight through.
        return redirect(destination)

    if not is_dangerous:
        return redirect(destination)

    return render_template(
        "warning.html",
        link=link,
        destination=destination,
        reasons=reasons,
        vt_result=vt_result,
        is_shortener=is_shortened_url(domain),
    )


@app.route("/proceed", methods=["POST"])
def proceed():
    """User explicitly chose to proceed despite the warning."""
    destination = request.form.get("destination", "")
    destination = normalize_url(destination)
    if not is_valid_url(destination):
        abort(400)
    return redirect(destination)


if __name__ == "__main__":
    app.run(debug=FLASK_DEBUG, port=FLASK_PORT)
