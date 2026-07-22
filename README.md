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


