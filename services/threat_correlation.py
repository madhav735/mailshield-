"""Removes duplicate findings and detects multi-signal patterns."""


def _dedupe(items):
    seen, out = set(), []
    for it in items:
        key = " ".join(it.lower().split())
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out


def _high(r, t=40):
    return r.get("available") and (r.get("score") or 0) >= t


def correlate_threats(ai, header, auth, domain, url, attachment):
    findings = []
    for r in (header, auth, domain, url, attachment):
        findings += r.get("findings", [])
    findings = _dedupe(findings)

    ai_high = ai.get("risk_score", 0) >= 40
    patterns, bonus = [], 0

    def add(text, pts):
        nonlocal bonus
        patterns.append(text)
        bonus += pts

    if ai_high and _high(url):
        add("Urgent/credential language + suspicious link", 6)
    if _high(domain) and _high(auth):
        add("Lookalike/suspicious domain + authentication failure", 7)
    if _high(domain) and _high(header, 30):
        add("Suspicious domain + header mismatch (spoofing signal)", 5)
    if _high(attachment) and ai_high:
        add("Dangerous attachment + manipulative content", 7)
    if _high(url) and _high(domain):
        add("Suspicious domain and suspicious link both present", 4)
    if sum(1 for r in (header, auth, domain, url, attachment) if _high(r, 30)) >= 3:
        add("3 or more independent checks flagged together", 5)

    return {"findings": findings, "patterns": patterns, "bonus": bonus}
