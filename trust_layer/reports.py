import re

PENALTY = {"high": 30, "medium": 15, "low": 5}
LABELS = {"identity": "هویت", "permissions": "مجوزها", "schema": "کیفیت Schema",
          "safety": "نشانه‌های خطر", "behavior": "رفتار در اجرا"}


def score(findings, assessed):
    """Each category starts at 100; any high finding caps the total at 49."""
    scores = {}
    for cat in LABELS:
        rules = sorted((PENALTY[f["severity"]], f["fix"]) for f in findings if f["category"] == cat)
        lost = sum({fix: points for points, fix in rules}.values())
        scores[cat] = max(0, 100 - lost) if cat in assessed or lost else None
    values = [v for v in scores.values() if v is not None]
    total = round(sum(values) / len(values))
    if any(f["severity"] == "high" for f in findings):
        total = min(total, 49)
    return total, scores


def clean(text):
    """Inspected text is untrusted: strip anything that could alter the report."""
    return re.sub(r"[^\w\s.,:;=/()\-؀-ۿ\u200c]", "_", " ".join(str(text).split()))[:120]


def render(source, findings, assessed):
    total, scores = score(findings, assessed)
    lines = ["# NOVA Trust Report", "", f"فایل: {clean(source)}", f"**امتیاز ایستا: {total}/100**",
             "", "این گزارش گواهی امنیتی نیست. هیچ ابزاری اجرا نشده است.", ""]
    for cat, value in scores.items():
        lines.append(f"- {LABELS[cat]}: {'ارزیابی نشده' if value is None else value}")
    lines += ["", f"## یافته‌ها ({len(findings)})", ""]
    groups = {}
    for f in sorted(findings, key=lambda f: -PENALTY[f["severity"]]):
        key = (f["severity"], f["message"], f["fix"], f.get("evidence", ""), f.get("confidence", "medium"))
        groups.setdefault(key, []).append(clean(f["target"]))
    for (severity, message, fix, evidence, confidence), targets in groups.items():
        lines.append(
            f"- [{severity.upper()}] {', '.join(targets)}: "
            f"{clean(message)}. Fix: {clean(fix)}. "
            f"Evidence: {clean(evidence or 'not specified')}. "
            f"Confidence: {clean(confidence)}"
        )
    return "\n".join(lines) + "\n"
