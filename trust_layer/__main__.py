from .en import to_english
import argparse
import hashlib
import sys

from . import inspector, registry, reports


def main():
    ap = argparse.ArgumentParser(prog="trust_layer")
    ap.add_argument("action", choices=["inspect", "list"])
    ap.add_argument("file", nargs="?")
    ap.add_argument("-o", "--output")
    ap.add_argument("--registry", default="registry.json")
    ap.add_argument("--lang", choices=["fa", "en"], default="fa")
    args = ap.parse_args()
    try:
        if args.action == "list":
            for e in registry.read(args.registry):
                print(e["time"], e["score"], e["file"], e["sha256"][:12])
            return 0
        if not args.file:
            ap.error("مسیر فایل JSON لازم است")
        data = inspector.load(args.file)
        findings, assessed = inspector.inspect(data)
        report = reports.render(args.file, findings, assessed)
        if args.lang == "en":
            report = to_english(report)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(report)
        print(report)
        with open(args.file, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        registry.add(args.registry, {"file": args.file, "sha256": digest,
                                     "score": reports.score(findings, assessed)[0]})
    except (OSError, ValueError, TypeError, AttributeError) as err:
        print("خطا:", err, file=sys.stderr)
        return 2
    return 1 if any(f["severity"] == "high" for f in findings) else 0


sys.exit(main())
