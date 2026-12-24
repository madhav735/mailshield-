"""Final risk score. Weights 40/10/15/10/15/10.
A check with no data is not treated as zero risk; the remaining weights are re-normalized."""

WEIGHTS = {
    "ai": 40,
    "header": 10,
    "auth": 15,
    "domain": 10,
    "url": 15,
    "attachment": 10,
}
LABELS = {
    "ai": "AI / Content",
    "header": "Headers",
    "auth": "SPF/DKIM/DMARC",
    "domain": "Domain",
    "url": "URLs",
    "attachment": "Attachments",
}
MAX_CORRELATION_BONUS = 15


def level_for(score):
    return "High" if score >= 60 else "Medium" if score >= 30 else "Low"


def label_for(score):
    return "Phishing" if score >= 60 else "Suspicious" if score >= 30 else "Safe"


def compute_risk(scores, correlation_bonus=0):
    """scores: {name: 0-100 or None (no data)}"""
    available = {k: v for k, v in scores.items() if v is not None and k in WEIGHTS}
    missing = [k for k in WEIGHTS if scores.get(k) is None]
    total_w = sum(WEIGHTS[k] for k in available) or 1

    breakdown = []
    base = 0.0
    for k in WEIGHTS:
        if k in available:
            eff = WEIGHTS[k] / total_w * 100
            contrib = available[k] * eff / 100
            base += contrib
            breakdown.append({"key": k, "label": LABELS[k], "score": round(available[k]),
                              "weight": round(eff, 1), "contribution": round(contrib, 1),
                              "available": True})
        else:
            breakdown.append({"key": k, "label": LABELS[k], "score": None, "weight": 0,
                              "contribution": 0, "available": False})

    bonus = min(max(correlation_bonus, 0), MAX_CORRELATION_BONUS)
    final = int(round(min(100, base + bonus)))
    return {
        "risk_score": final,
        "level": level_for(final),
        "result": label_for(final),
        "breakdown": breakdown,
        "missing": [LABELS[k] for k in missing],
        "bonus": bonus,
    }
