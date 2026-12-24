"""Content/AI detection layer (keyword + pattern model).
If you have your own ML model, just replace analyze_email() with it.
Contract: dict with result, risk_score (0-100), reasons (list)."""
import re

URGENT = ["urgent", "immediately", "act now", "within 24 hours", "final notice",
          "last warning", "expires today", "suspended", "limited time", "right away"]
CREDENTIALS = ["password", "otp", "pin", "cvv", "card number", "login", "verify your",
               "confirm your", "update your account", "security code", "bank details"]
MONEY = ["lottery", "winner", "prize", "claim your", "refund", "inheritance",
         "crypto", "gift card", "wire transfer", "payment failed"]
THREAT = ["account will be closed", "account has been locked", "unauthorized",
          "suspicious activity", "legal action", "blocked"]
GENERIC_GREETING = ["dear customer", "dear user", "dear sir/madam", "dear account holder"]


def analyze_email(content, sender="", subject=""):
    text = f"{subject}\n{content}".lower()
    score = 0
    reasons = []

    def hits(words):
        return [w for w in words if w in text]

    groups = [
        (URGENT, 12, "Urgent or pressuring language found"),
        (CREDENTIALS, 16, "Asks you to share a password/OTP or verify your account"),
        (MONEY, 12, "Money or prize bait content"),
        (THREAT, 12, "Threats of account closure or legal action"),
        (GENERIC_GREETING, 8, "Generic greeting (your name is not used)"),
    ]
    for words, weight, reason in groups:
        found = hits(words)
        if found:
            score += min(weight + 3 * (len(found) - 1), weight + 9)
            reasons.append(f"{reason}: {', '.join(found[:3])}")

    if re.search(r"https?://", text):
        score += 6
        reasons.append("Email contains a link")
    letters = [c for c in content if c.isalpha()]
    if len(letters) > 20 and sum(c.isupper() for c in letters) / len(letters) > 0.35:
        score += 8
        reasons.append("Excessive capital letters")
    if content.count("!") >= 3:
        score += 5
        reasons.append("Too many exclamation marks")

    score = max(0, min(100, score))
    result = "Phishing" if score >= 60 else "Suspicious" if score >= 30 else "Safe"
    if not reasons:
        reasons.append("No suspicious pattern found in the content")
    return {"result": result, "risk_score": score, "reasons": reasons}
