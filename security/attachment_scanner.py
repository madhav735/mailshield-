"""Attachment scan (filename + file bytes). The file is never executed."""
import os

DANGEROUS = {".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js", ".jse", ".wsf",
             ".ps1", ".jar", ".msi", ".lnk", ".hta", ".dll", ".reg"}
MACRO = {".docm", ".xlsm", ".pptm", ".xlam"}
RISKY = {".zip", ".rar", ".7z", ".iso", ".img", ".html", ".htm", ".svg"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt"}


def scan_attachment(filename, file_data=b""):
    if not filename:
        return {"available": False, "score": None, "findings": []}

    name = os.path.basename(filename).lower()
    parts = name.split(".")
    ext = "." + parts[-1] if len(parts) > 1 else ""
    findings, score = [], 0

    if ext in DANGEROUS:
        score += 85; findings.append(f"Executable/script file type ({ext}), {filename}")
    elif ext in MACRO:
        score += 60; findings.append(f"Macro-enabled Office file ({ext}), {filename}")
    elif ext in RISKY:
        score += 30; findings.append(f"Risky file type ({ext}), {filename}")

    if len(parts) > 2 and ext in DANGEROUS | MACRO and ("." + parts[-2]) in DOC_EXT:
        score += 15; findings.append("Double extension (tries to look like a document)")

    head = (file_data or b"")[:8]
    if head.startswith(b"MZ") and ext not in DANGEROUS:
        score += 60; findings.append("File is actually an executable but has a different extension")
    if ext == ".pdf" and file_data and not head.startswith(b"%PDF"):
        score += 40; findings.append("Has a .pdf extension but the content is not a PDF")
    if not file_data:
        findings.append("File content unavailable, checked by name only")
    return {"available": True, "score": min(score, 100), "findings": findings}
