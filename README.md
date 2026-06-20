# Link Safety Checker

A Flask web app that checks a link for common danger signals before
redirecting you to a destination of your choice.

## How it works

1. You enter **a link to check** and **where to go if it's safe**.
2. The app runs local heuristics on the link:
   - Dangerous TLDs (`.tk`, `.ml`, `.ga`, `.cf`, `.xyz`, `.top`, ...)
   - Suspicious keywords in the domain (`secure`, `login`, `verify`, `account`, ...)
   - Typosquatting signals (multiple hyphens, odd letter/number mixes)
   - Raw IP addresses used instead of a domain name
   - A local blocklist (`data/malicious_domains.txt`)
   - A trusted-domain whitelist (Google, GitHub, etc. — skips further checks)
3. Unless the domain is whitelisted, it also queries **VirusTotal v3** for
   a reputation check, respecting the free tier's rate limit (4/min, 500/day).
4. **Safe** → you're redirected straight to your destination.
   **Dangerous** → you see a warning page listing every reason, plus
   VirusTotal's verdict, with "Go Back" and "Proceed Anyway" buttons.

If VirusTotal is unavailable (no key, rate-limited, network error), the
app falls back to the local heuristic checks only and tells you so.

## Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure your VirusTotal API key
cp .env.example .env
# then edit .env and paste your free key from
# https://www.virustotal.com/gui/join-us

# 3. Run it
python app.py
```

Open **http://localhost:5000** in your browser.

The app works without a VirusTotal key too — it just relies on the local
heuristics and tells you VirusTotal wasn't checked.

## Project structure

```
link-checker/
├── app.py                      # Flask app: routes, checks, VT integration
├── requirements.txt
├── .env.example                # Copy to .env and fill in your VT_API_KEY
├── .gitignore
├── templates/
│   ├── index.html              # Two-input form
│   └── warning.html            # Danger warning page
└── data/
    └── malicious_domains.txt   # Local blocklist (one domain per line)
```

## Test URLs

| Type | URL | Expected |
|---|---|---|
| Safe | `google.com` | Redirects |
| Safe | `github.com` | Redirects |
| Dangerous | `secure-login.tk` | Warning (TLD + keyword) |
| Dangerous | `verify-account.ml` | Warning (TLD + keyword + blocklist) |
| Dangerous | `fake-paypal.xyz` | Warning (TLD + blocklist) |
| Shortened | `bit.ly/3xyz` | VirusTotal-scanned result |
| Edge case | `192.168.1.1/login` | Warning (raw IP) |
| Edge case | (empty field) | Validation error on the form |

## Notes on the heuristics

- `DANGEROUS_TLDS`, `SUSPICIOUS_KEYWORDS`, `TRUSTED_DOMAINS`, and
  `URL_SHORTENERS` are simple Python sets/lists in `app.py` — easy to
  extend.
- The blocklist in `data/malicious_domains.txt` is a tiny illustrative
  sample. For real use, sync it from a feed like PhishTank, OpenPhish,
  or URLhaus.
- Apex-domain matching is a simplified "last two labels" approach, not a
  full public-suffix-list implementation — fine for `.com`/`.org`/etc.,
  but won't be fully correct for domains like `.co.uk`.

## Security notes

- The VirusTotal API key is read only from the environment (`.env`),
  never hardcoded.
- `.env` is git-ignored.
- All user input is normalized and validated (`is_valid_url`) before any
  redirect or external request is made.
