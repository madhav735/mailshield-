"""Raw email header analysis."""
from email.parser import HeaderParser
from email.utils import parseaddr

SUSPICIOUS_MAILERS = ["phpmailer", "mass mailer", "bulk", "the bat", "atomic mail"]


def _domain(addr):
    addr = parseaddr(addr or "")[1]
    return addr.split("@")[-1].lower() if "@" in addr else ""


def analyze_headers(raw_headers):
    if not raw_headers or not raw_headers.strip():
        return {"available": False, "score": None, "findings": []}

    msg = HeaderParser().parsestr(raw_headers)
    findings, score = [], 0

    from_d = _domain(msg.get("From"))
    reply_d = _domain(msg.get("Reply-To"))
    return_d = _domain(msg.get("Return-Path"))

    if not from_d:
        score += 20
        findings.append("From header is missing or invalid")
    if reply_d and from_d and reply_d != from_d:
        score += 30
        findings.append(f"Reply-To domain ({reply_d}) differs from From domain ({from_d})")
    if return_d and from_d and return_d != from_d:
        score += 20
        findings.append(f"Return-Path domain ({return_d}) does not match the From domain")
    if not msg.get("Message-ID"):
        score += 15
        findings.append("Message-ID header is missing")
    hops = len(msg.get_all("Received") or [])
    if hops == 0:
        score += 10
        findings.append("No Received headers found (routing info missing)")
    elif hops > 8:
        score += 10
        findings.append(f"Unusually many mail hops ({hops})")
    mailer = (msg.get("X-Mailer") or "").lower()
    if any(m in mailer for m in SUSPICIOUS_MAILERS):
        score += 15
        findings.append(f"Suspicious bulk mailer used: {msg.get('X-Mailer')}")
    if (msg.get("X-Priority") or "").strip().startswith("1"):
        score += 5
        findings.append("Email is marked high priority")

    return {"available": True, "score": min(score, 100), "findings": findings}
