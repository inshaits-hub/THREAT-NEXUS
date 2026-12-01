"""Standalone CLI entry point - full analysis without Flask running.

Examples
--------
    python src/main.py --log /path/to/auth.log --export html
    python src/main.py --log samples/demo.log --export both --threshold 5
    python src/main.py --log a.log b.log --export json --output reports --no-save
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from datetime import datetime
from typing import Any

try:  # package import (``python -m src.main`` / pytest)
    from . import (
        alert_manager,
        auth_analyzer,
        database,
        log_parser,
        report_generator,
        threat_detector,
    )
except ImportError:  # script import (``python src/main.py``)
    import alert_manager
    import auth_analyzer
    import database
    import log_parser
    import report_generator
    import threat_detector

RULE_WIDTH = 76

<<<<<<< Updated upstream
=======
<<<<<<< Updated upstream
=======

@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Data produced by one CLI analysis run."""

    files: list[str]
    events: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    summary: dict[str, Any]
    auth_stats: dict[str, Any]

>>>>>>> Stashed changes

def decay_lambda_arg(value: str) -> float:
    """argparse ``type=`` adapter around ``threat_detector.validate_decay_lambda``."""
    try:
        return threat_detector.validate_decay_lambda(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc))


<<<<<<< Updated upstream
=======
>>>>>>> Stashed changes
>>>>>>> Stashed changes
# --------------------------------------------------------------------------- #
# Terminal colors
#
# Off by default when stdout is not a TTY (pipes, files, pytest capture), so
# redirected output stays clean. Force it with FORCE_COLOR=1, kill it with
# NO_COLOR=1. Same convention as ripgrep/ls/fzf.
# --------------------------------------------------------------------------- #
_RESET = "\033[0m"
_STYLES = {
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[1;31m",
    "orange": "\033[38;5;208m",
    "yellow": "\033[38;5;220m",
    "blue": "\033[38;5;39m",
    "cyan": "\033[36m",
    "green": "\033[1;32m",
}
SEVERITY_STYLES = {
    "CRITICAL": "red",
    "HIGH": "orange",
    "MEDIUM": "yellow",
    "LOW": "blue",
}


def color_enabled() -> bool:
    """Return whether terminal output should include ANSI colors."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def _paint(text: str, style: str, color: bool) -> str:
    if not color or not style:
        return text
    return f"{_STYLES[style]}{text}{_RESET}"


def _severity_style(severity: str) -> str:
    return SEVERITY_STYLES.get(str(severity or "").strip().upper(), "bold")


def _risk_style(score: int) -> str:
    try:
        value = int(score)
    except (TypeError, ValueError):
        return ""
    if value >= 80:
        return "red"
    if value >= 60:
        return "orange"
    if value >= 30:
        return "yellow"
    return "dim"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the standalone command-line interface."""
    parser = argparse.ArgumentParser(
        prog="cyber-log-analyzer",
        description="THREAT-NEXUS- standalone CLI (no Flask needed).",
    )
    parser.add_argument(
        "--log",
        "-l",
        nargs="+",
        required=True,
        metavar="FILE",
        help="One or more log files (auth.log, nginx/apache access logs, syslog).",
    )
    parser.add_argument(
        "--export",
        choices=("html", "json", "both", "none"),
        default="both",
        help="Report format to generate: html, json, both or none (default: both).",
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Report output directory (default: reports/).",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=int(os.environ.get("ANALYSIS_THRESHOLD", "5")),
        help="Brute-force threshold: alert when failures exceed this within 60s "
        "(default: 5).",
    )
    parser.add_argument(
        "--decay-lambda",
        type=decay_lambda_arg,
        # A string default is run through type by argparse, so an invalid
        # RISK_DECAY_LAMBDA is reported as a clean usage error (exit 2) too.
        default=os.environ.get("RISK_DECAY_LAMBDA")
        or str(threat_detector.DEFAULT_DECAY_LAMBDA),
        help="Risk score decay per hour (default: ln2/24, a 24h half-life; 0 = no decay).",
    )
    parser.add_argument(
        "--honeypot-ips",
        default=os.environ.get("HONEYPOT_IPS", ""),
        help="Comma separated honeypot destination IPs;"
        "sources targeting them get +20 risk (default: HONEYPOT_IPS or none).",
    )
    parser.add_argument(
        "--db", default=None, help="SQLite path (default: DB_PATH from .env)."
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Skip writing results to the database.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of alerts to print (default: 10).",
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true", help="Only print generated report paths."
    )
    colors = parser.add_mutually_exclusive_group()
    colors.add_argument(
        "--color",
        dest="color",
        action="store_true",
        default=None,
        help="Force colored badges even when stdout is not a terminal.",
    )
    colors.add_argument(
        "--no-color",
        dest="color",
        action="store_false",
        help="Disable colored output (same as NO_COLOR=1).",
    )
    return parser


def _row(label: str, value: str, color: bool, value_style: str = "") -> None:
    """Aligned ``label    : value`` line with an optionally colored value."""
    key = _paint(f"{label:<20}: ", "dim", color)
    styled_value = _paint(value, value_style, color) if value_style else value
    print(f"  {key}{styled_value}")


def _print_summary(
    analysis: AnalysisResult,
    top: int,
    color: bool = False,
) -> None:
    """Print the human-readable summary and highest-priority alerts."""
    severity = analysis.summary.get("severity_counts", {})
    riskiest = (analysis.summary.get("top_risk_ips") or [{}])[0]
    rule = _paint("=" * RULE_WIDTH, "cyan", color)

    print(rule)
    print(_paint("  THREAT-NEXUS - EXECUTIVE SUMMARY", "bold", color))
    print(rule)
    _row("Log files", ", ".join(analysis.files), color)
    _row(
        "Parsed events",
        str(analysis.summary.get("total_events", len(analysis.events))),
        color,
        "bold",
    )
    _row("Unique IPs", str(analysis.summary.get("unique_ips", 0)), color)

    rate = analysis.auth_stats["success_rate"]
    rate_style = "green" if rate >= 0.9 else ("yellow" if rate >= 0.5 else "red")
    _row(
        "Auth success/fail",
        f"{analysis.auth_stats['successful_logins']}/"
        f"{analysis.auth_stats['failed_logins']} "
        f"(rate {rate:.0%})",
        color,
        rate_style,
    )

    breakdown = " | ".join(
        f"{_paint(name, _severity_style(name), color)} {severity.get(name, 0)}"
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )
    _row(
        "Threats detected",
        f"{analysis.summary.get('total_threats', len(analysis.alerts))}  ({breakdown})",
        color,
        "bold",
    )

    if riskiest.get("ip"):
        score = riskiest.get("risk_score", 0)
        _row(
            "Riskiest IP",
            f"{riskiest['ip']} ({_paint(str(score), _risk_style(score), color)}/100)",
            color,
        )
    if analysis.auth_stats["high_risk_accounts"]:
        names = ", ".join(
            account["user"] for account in analysis.auth_stats["high_risk_accounts"][:5]
        )
        _row("High-risk accounts", names, color, "red")

    print(_paint("-" * RULE_WIDTH, "cyan", color))
    print(
        _paint(
            f"  TOP ALERTS (showing {min(top, len(analysis.alerts))} "
            f"of {len(analysis.alerts)})",
            "bold",
            color,
        )
    )
    if not analysis.alerts:
        print("  No threats detected.")
    for alert in analysis.alerts[:top]:
        # Truncate the plain text first so escape codes never eat the budget.
        details = alert["details"]
        if len(details) > RULE_WIDTH - 8:
            details = details[: RULE_WIDTH - 11] + "..."
        badge = _paint(
            f"[{alert['severity']:<8}]",
            _severity_style(alert["severity"]),
            color,
        )
        risk = _paint(str(alert["risk_score"]), _risk_style(alert["risk_score"]), color)
        print(f"  {badge} {alert['title']} - {alert['ip']} (risk {risk})")
        print(f"      {_paint(details, 'dim', color)}")
    print(rule)


def _print_report_paths(paths: list[str], color: bool) -> None:
    """Print generated report paths, applying color only when requested."""
    print(_paint("  Report(s) written:", "bold", color))
    for path in paths:
        print(f"    {_paint(path, 'green', color)}")
    print(_paint("=" * RULE_WIDTH, "cyan", color))


def _load_log_files(
    filepaths: list[str],
) -> tuple[list[str], list[dict[str, Any]], list[str]]:
    """Load readable logs and collect failures without discarding valid inputs."""
    events: list[dict[str, Any]] = []
    loaded: list[str] = []
    failures: list[str] = []
    for filepath in filepaths:
        try:
            events.extend(log_parser.parse_file(filepath))
            loaded.append(filepath)
        except OSError as exc:
            failures.append(f"{filepath} ({exc.strerror or exc})")
    return loaded, events, failures


<<<<<<< Updated upstream
=======
<<<<<<< Updated upstream
    threats = threat_detector.detect_threats(events, threshold=args.threshold)
=======
def _analyze_logs(
    files: list[str], events: list[dict[str, Any]], args: argparse.Namespace
) -> AnalysisResult:
    """Run detection, scoring, reporting summary, and auth analysis."""
>>>>>>> Stashed changes
    threats = threat_detector.detect_threats(
        events,
        threshold=args.threshold,
        decay_lambda=args.decay_lambda,
        honeypot_ips=args.honeypot_ips,
    )
<<<<<<< Updated upstream
=======
>>>>>>> Stashed changes
>>>>>>> Stashed changes
    alerts = alert_manager.process_alerts(threats)
    summary = report_generator.build_summary(events, alerts)
    auth_stats = auth_analyzer.analyze_authentication(events)
    return AnalysisResult(files, events, alerts, summary, auth_stats)


def _persist_analysis(analysis: AnalysisResult, database_path: str | None) -> None:
    """Persist all results atomically so partial analysis cannot be stored."""
    if database_path:
        database.set_db_path(database_path)
    database.init_db()
    database.store_analysis(analysis.events, analysis.alerts, analysis.summary)


def _write_reports(
    analysis: AnalysisResult, args: argparse.Namespace, color: bool
) -> None:
    """Generate requested report formats and print paths according to mode."""
    output_dir = database.resolve_path(
        args.output or os.environ.get("REPORTS_DIR", "reports")
    )
    basename = datetime.now().strftime("report_%Y%m%d_%H%M%S")
    formats = ("html", "json") if args.export == "both" else (args.export,)
    written = [
        report_generator.generate_report(
            analysis.summary,
            analysis.alerts,
            output_dir=str(output_dir),
            fmt=fmt,
            basename=basename,
        )
        for fmt in formats
    ]
    if args.quiet:
        for path in written:
            print(path)
    else:
        _print_report_paths(written, color)


def main(argv: list[str] | None = None) -> int:
    """Run the standalone log-analysis command."""
    args = build_arg_parser().parse_args(argv)
    color = color_enabled() if args.color is None else args.color
    loaded, events, failures = _load_log_files(args.log)
    for failure in failures:
        print(f"[error] cannot read log file: {failure}", file=sys.stderr)
    if failures and not loaded:
        return 1

    analysis = _analyze_logs(loaded, events, args)
    if not args.no_save:
        _persist_analysis(analysis, args.db)
    if not args.quiet:
        _print_summary(analysis, args.top, color)
    if args.export != "none":
        _write_reports(analysis, args, color)
    return 0


if __name__ == "__main__":
    sys.exit(main())
