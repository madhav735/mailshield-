"""MailShield - phishing email detector.
To run:  pip install -r requirements.txt  ->  python app.py  ->  http://127.0.0.1:5001
"""
import email
import io
import os
from email import policy

from flask import Flask, abort, flash, redirect, render_template, request, send_file, url_for

from database.db import get_all_scans, get_scan, get_statistics, init_db, save_scan
from ml.predict import analyze_email
from ml.risk_engine import compute_risk
from security.attachment_scanner import scan_attachment
from security.domain_checker import analyze_domain
from security.email_auth import analyze_email_auth
from security.header_analyzer import analyze_headers
from security.url_analyzer import analyze_urls
from services.threat_correlation import correlate_threats

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "mailshield-dev-key-change-me")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB upload limit

# Only the Authentication-Results header from these servers is trusted.
# Add your mail provider's authserv-id here (or via env var, comma separated).
TRUSTED_AUTHSERV_IDS = [
    s.strip() for s in os.environ.get(
        "TRUSTED_AUTHSERV_IDS",
        "mx.google.com,google.com,protection.outlook.com,mailshield.local").split(",") if s.strip()
]

init_db()


def parse_eml(data):
    """Extracts headers, sender, subject, body and attachments from .eml bytes."""
    msg = email.message_from_bytes(data, policy=policy.default)
    raw_headers = "\n".join(f"{k}: {v}" for k, v in msg.items())
    body = ""
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is not None:
        body = part.get_content()
    attachments = []
    for att in msg.iter_attachments():
        name = att.get_filename()
        if name:
            attachments.append((name, att.get_payload(decode=True) or b""))
    return {
        "raw_headers": raw_headers,
        "sender": msg.get("From", ""),
        "reply_to": msg.get("Reply-To", ""),
        "subject": msg.get("Subject", ""),
        "body": body,
        "attachments": attachments,
    }


def run_analysis(sender, reply_to, subject, content, raw_headers, attachments):
    ai = analyze_email(content, sender, subject)
    header = analyze_headers(raw_headers)
    auth = analyze_email_auth(raw_headers, TRUSTED_AUTHSERV_IDS)
    domain = analyze_domain(sender, reply_to)
    urls = analyze_urls(content)

    # Multiple attachments: the riskiest one decides the score
    att_results = [scan_attachment(n, d) for n, d in attachments]
    if att_results:
        worst = max(att_results, key=lambda r: r["score"] or 0)
        attachment = {"available": True, "score": worst["score"],
                      "findings": [f for r in att_results for f in r["findings"]]}
    else:
        attachment = {"available": False, "score": None, "findings": []}

    corr = correlate_threats(ai, header, auth, domain, urls, attachment)
    scores = {
        "ai": ai["risk_score"],
        "header": header["score"],
        "auth": auth["score"],
        "domain": domain["score"],
        "url": urls["score"],
        "attachment": attachment["score"],
    }
    risk = compute_risk(scores, corr["bonus"])

    reasons = list(dict.fromkeys(ai["reasons"] + corr["findings"]))
    details = {
        "level": risk["level"],
        "breakdown": risk["breakdown"],
        "missing": risk["missing"],
        "bonus": risk["bonus"],
        "patterns": corr["patterns"],
        "findings": corr["findings"],
        "ai_reasons": ai["reasons"],
        "urls": urls.get("urls", []),
        "auth": {k: auth.get(k) for k in ("verified", "spf", "dkim", "dmarc")},
    }
    return risk, reasons, details


def report_findings(scan):
    d = scan["details"]
    if d.get("ai_reasons") is not None:
        return list(dict.fromkeys(d["ai_reasons"] + d.get("findings", [])))
    return [r for r in (scan.get("reasons") or "").split("; ") if r]


@app.route("/")
def index():
    return render_template("index.html", stats=get_statistics())


@app.route("/analyze", methods=["GET", "POST"])
def analyze():
    if request.method == "GET":
        return render_template("analyze.html")

    sender = request.form.get("sender", "").strip()
    reply_to = request.form.get("reply_to", "").strip()
    subject = request.form.get("subject", "").strip()
    content = request.form.get("content", "").strip()
    raw_headers = request.form.get("raw_headers", "").strip()
    attachments = []

    eml = request.files.get("eml_file")
    if eml and eml.filename:
        try:
            parsed = parse_eml(eml.read())
        except Exception:
            flash("Could not read this .eml file. Please upload a valid file.", "error")
            return redirect(url_for("analyze"))
        raw_headers = raw_headers or parsed["raw_headers"]
        sender = sender or parsed["sender"]
        reply_to = reply_to or parsed["reply_to"]
        subject = subject or parsed["subject"]
        content = content or parsed["body"]
        attachments += parsed["attachments"]

    att = request.files.get("attachment")
    if att and att.filename:
        attachments.append((att.filename, att.read()))

    if not content:
        flash("Email content is empty. Paste the text or upload an .eml file.", "error")
        return redirect(url_for("analyze"))

    risk, reasons, details = run_analysis(sender, reply_to, subject, content,
                                          raw_headers, attachments)
    scan_id = save_scan(sender, subject, content, risk["result"], risk["risk_score"],
                        "; ".join(reasons), reply_to=reply_to, details=details)
    return redirect(url_for("results", scan_id=scan_id))


@app.route("/results/<int:scan_id>")
def results(scan_id):
    scan = get_scan(scan_id) or abort(404)
    return render_template("results.html", scan=scan, details=scan["details"])


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", stats=get_statistics(),
                           recent=get_all_scans(limit=5))


@app.route("/history")
def history():
    return render_template("history.html", scans=get_all_scans())


@app.route("/simulator")
def simulator():
    return render_template("simulator.html")


@app.route("/report/<int:scan_id>")
def report(scan_id):
    scan = get_scan(scan_id) or abort(404)
    return render_template("report.html", scan=scan, details=scan["details"],
                           findings=report_findings(scan))


@app.route("/report/<int:scan_id>/download")
def download_report(scan_id):
    scan = get_scan(scan_id) or abort(404)
    try:
        from services.report_generator import generate_security_report
    except ImportError:
        flash("Run 'pip install reportlab' to enable PDF reports.", "error")
        return redirect(url_for("report", scan_id=scan_id))
    pdf = generate_security_report(scan, report_findings(scan))
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name=f"MailShield_Report_{scan_id}.pdf")


@app.errorhandler(404)
def not_found(_):
    return render_template("404.html"), 404


if __name__ == "__main__":
    app.run(debug=True, port=5001)
