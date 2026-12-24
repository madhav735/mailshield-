"""URL analysis of the email body."""
import re
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
BAD_TLDS = {"xyz", "top", "click", "gq", "tk", "ml", "cf", "ga", "work", "loan", "zip"}
KEYWORDS = ["login", "verify", "secure", "account", "update", "confirm", "banking", "password"]


def analyze_urls(content):
    urls = URL_RE.findall(content or "")
    if not urls:
        return {"available": True, "score": 0, "urls": [],
                "findings": []}

    findings, worst, total = [], 0, 0
    for url in dict.fromkeys(urls):
        s, notes = 0, []
        p = urlparse(url)
        host = (p.hostname or "").lower()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            s += 45; notes.append("Link uses an IP address")
        if host in SHORTENERS:
            s += 30; notes.append("URL shortener (real destination hidden)")
        if "@" in p.netloc:
            s += 40; notes.append("URL contains '@' (misleading)")
        if p.scheme == "http":
            s += 15; notes.append("Not using HTTPS")
        if host.split(".")[-1] in BAD_TLDS:
            s += 25; notes.append("Suspicious TLD")
        if host.startswith("xn--") or ".xn--" in host:
            s += 30; notes.append("Punycode domain")
        if host.count(".") >= 4:
            s += 15; notes.append("Too many subdomains")
        if host.count("-") >= 3:
            s += 10; notes.append("Domain contains many hyphens")
        kw = [k for k in KEYWORDS if k in url.lower()]
        if kw and s > 0:
            s += 10; notes.append(f"Sensitive keywords: {', '.join(kw[:3])}")
        s = min(s, 100)
        worst = max(worst, s)
        total += s
        if notes:
            findings.append(f"{url[:60]}: " + "; ".join(notes))

    score = round(0.7 * worst + 0.3 * (total / len(set(urls))))
    return {"available": True, "score": min(score, 100), "urls": list(dict.fromkeys(urls)),
            "findings": findings}
