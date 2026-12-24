"""SPF / DKIM / DMARC verdicts from the Authentication-Results header.
Only a header with a trusted authserv-id is accepted, otherwise verified=False."""
import re
from email.parser import HeaderParser


def _trusted(authserv, trusted_ids):
    authserv = authserv.lower()
    for t in trusted_ids:
        t = t.lower().strip()
        if t and (authserv == t or authserv.endswith("." + t)):
            return True
    return False


def analyze_email_auth(raw_headers, trusted_authserv_ids):
    base = {"available": False, "verified": False, "score": None, "findings": [],
            "spf": None, "dkim": None, "dmarc": None}
    if not raw_headers or not raw_headers.strip():
        return base

    msg = HeaderParser().parsestr(raw_headers)
    headers = msg.get_all("Authentication-Results") or []
    if not headers:
        base["findings"].append("Authentication-Results header not found")
        return base

    chosen = None
    for h in headers:
        h = " ".join(h.split())
        authserv = h.split(";")[0].strip().split(" ")[0]
        if _trusted(authserv, trusted_authserv_ids):
            chosen = h
            break
    if chosen is None:
        base["findings"].append(
            "Authentication-Results did not come from a trusted server, so it was ignored "
            "(any sender can fake this header)")
        return base

    verdicts = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", chosen, re.I)
        verdicts[mech] = m.group(1).lower() if m else None

    score, findings = 0, []
    pts = {"spf": 25, "dkim": 25, "dmarc": 35}
    for mech, v in verdicts.items():
        if v is None:
            score += pts[mech] // 2
            findings.append(f"{mech.upper()} result not found")
        elif v == "pass":
            continue
        elif v in ("softfail", "neutral", "none"):
            score += pts[mech] // 2 + 5
            findings.append(f"{mech.upper()} weak result: {v}")
        else:
            score += pts[mech] + 5
            findings.append(f"{mech.upper()} failed ({v})")

    return {"available": True, "verified": True, "score": min(score, 100),
            "findings": findings, **verdicts}
