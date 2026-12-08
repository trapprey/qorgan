"""Command line: ``qorgan scan``, ``qorgan serve``, ``qorgan rules``, ``qorgan check``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qorgan import __version__

COLORS = {"malicious": "\033[1;31m", "suspicious": "\033[1;33m", "clean": "\033[1;32m", "incomplete": "\033[1;33m"}
RESET = "\033[0m"


def _color(level: str, text: str, enabled: bool) -> str:
    return f"{COLORS.get(level, '')}{text}{RESET}" if enabled else text


def cmd_scan(args: argparse.Namespace) -> int:
    from qorgan.ai import explain
    from qorgan.core.pipeline import analyze_bytes
    from qorgan.i18n import localize_report

    path = Path(args.file)
    data = path.read_bytes()
    report = analyze_bytes(data, path.name)
    if args.ai:
        report.ai = explain(report, lang=args.lang)
    d = localize_report(report.to_dict(), args.lang)
    if args.json:
        print(json.dumps(d, ensure_ascii=False, indent=2, default=str))
    else:
        kk = args.lang == "kk"
        tty = sys.stdout.isatty() and not args.no_color
        v = d["verdict"]
        print(f"\n  {path.name}  ·  {d['file']['type_label']}  ·  {report.file.size} байт")
        print(f"  sha256 {report.file.sha256}\n")
        risk = "тәуекел" if kk else "риск"
        print("  " + _color(v["level"], f"{v['label'].upper()}  ·  {risk} {v['score']}/100", tty))
        print(f"  {v['headline']}\n")
        ev = {e["id"]: e for e in d["evidence"]}
        for f in d["findings"]:
            att = ", ".join(t["id"] for t in f["techniques"])
            print(f"  [{f['severity']:8}] {f['title']}  ({f['rule_id']}{'; ' + att if att else ''})")
            for eid in f["evidence_ids"][:3]:
                e = ev[eid]
                print(f"      {eid:>4}  {e['location']} → {e['value'][:100]}")
        if report.ai:
            print(("\n  ЖИ (" if kk else "\n  ИИ (") + report.ai.get("provider", "") + "):\n")
            for line in str(report.ai.get("text", "")).splitlines():
                print("  " + line)
        print()
    if (
        args.fail_on
        and report.verdict
        and (
            (args.fail_on == "suspicious" and report.verdict.level.value != "clean")
            or (args.fail_on == "malicious" and report.verdict.level.value == "malicious")
        )
    ):
        return 2
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from qorgan.api import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


def cmd_rules(_: argparse.Namespace) -> int:
    from qorgan.verdict.rules import RULES

    for r in RULES:
        att = ", ".join(t.id for t in r.techniques)
        print(f"{r.id:13} {r.severity.value:8} w={r.weight:.2f}  {r.title}  [{att}]")
    print(f"\n{len(RULES)} rules")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    from qorgan.bench import run_check

    return run_check(verbose=args.verbose)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="qorgan", description="Static reverse-engineering of suspicious files with AI-explained verdicts. Never executes the file."
    )
    p.add_argument("--version", action="version", version=f"qorgan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="analyse one file")
    s.add_argument("file")
    s.add_argument("--json", action="store_true", help="print the full JSON report")
    s.add_argument("--ai", action="store_true", help="add the AI explanation (offline mode without API key)")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--lang", choices=["ru", "kk"], default="ru", help="report language: ru (default) or kk")
    s.add_argument("--fail-on", choices=["suspicious", "malicious"], help="exit with code 2 at this level (for CI/mail)")
    s.set_defaults(func=cmd_scan)
    v = sub.add_parser("serve", help="run the web app and API")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    v.set_defaults(func=cmd_serve)
    r = sub.add_parser("rules", help="list detection rules")
    r.set_defaults(func=cmd_rules)
    c = sub.add_parser("check", help="run the test suite and the detection benchmark")
    c.add_argument("-v", "--verbose", action="store_true")
    c.set_defaults(func=cmd_check)
    args = p.parse_args(argv)
    try:
        return int(args.func(args))
    except BrokenPipeError:  # e.g. `qorgan scan x | head`
        sys.stderr.close()
        return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
