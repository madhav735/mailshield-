"""Simple sender domain checks (no DNS lookup)."""
from email.utils import parseaddr

BRANDS = ["paypal", "google", "amazon", "microsoft", "apple", "netflix", "facebook",
          "instagram", "sbi", "hdfc", "icici", "paytm", "flipkart", "linkedin", "whatsapp"]
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "rediffmail.com"}
BAD_TLDS = {"xyz", "top", "click", "gq", "tk", "ml", "cf", "ga", "work", "loan", "zip", "country"}
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


def _domain(addr):
    addr = parseaddr(addr or "")[1]
    return addr.split("@")[-1].lower().strip() if "@" in addr else ""


def analyze_domain(sender, reply_to=""):
    domain = _domain(sender)
    if not domain:
        return {"available": False, "score": None, "findings": []}

    findings, score = [], 0
    labels = domain.split(".")
    tld = labels[-1]
    name = labels[-2] if len(labels) >= 2 else labels[0]

    if tld in BAD_TLDS:
        score += 25
        findings.append(f"Suspicious TLD used: .{tld}")
    if domain.startswith("xn--") or ".xn--" in domain:
        score += 30
        findings.append("Punycode domain (may contain lookalike characters)")
    if name.count("-") >= 2:
        score += 15
        findings.append("Domain contains many hyphens")
    if len(labels) > 3:
        score += 10
        findings.append("Too many subdomains")

    decoded = name.translate(LEET)
    for brand in BRANDS:
        if brand in name and domain not in {f"{brand}.com", f"{brand}.in", f"{brand}.co.in"}:
            if domain in FREE_MAIL:
                break
            score += 35
            findings.append(f"Domain contains brand '{brand}' but does not look like the official domain")
            break
        if brand in decoded and brand not in name:
            score += 40
            findings.append(f"Lookalike domain: '{name}' appears to imitate brand '{brand}'")
            break

    if domain in FREE_MAIL:
        score += 10
        findings.append("Sent from a free email service (unusual for an official company)")

    rd = _domain(reply_to)
    if rd and rd != domain:
        score += 25
        findings.append(f"Reply-To domain ({rd}) differs from sender domain ({domain})")

    return {"available": True, "score": min(score, 100), "findings": findings}
