from __future__ import annotations

import argparse
import sys
import urllib.error
from pathlib import Path

from bounty_scout.enumerators.subdomains import enumerate_subdomains
from bounty_scout.http_client import HttpClient, normalize_url
from bounty_scout.rate_limit import RateLimiter
from bounty_scout.reporting import write_json_report, write_lines
from bounty_scout.scanners import ALL_SCANNERS
from bounty_scout.scope import Scope


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not getattr(args, "i_have_authorization", False):
        parser.error("network commands require --i-have-authorization")

    try:
        if args.command == "enumerate":
            return run_enumerate(args)
        if args.command == "scan":
            return run_scan(args)
        if args.command == "run":
            return run_pipeline(args)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    parser.print_help()
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bounty-scout",
        description="Authorized bug bounty reconnaissance and non-destructive web checks.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    enumerate_parser = subparsers.add_parser("enumerate", help="Resolve subdomains from a wordlist.")
    add_common_network_args(enumerate_parser)
    enumerate_parser.add_argument("--domain", required=True, help="Root domain to enumerate.")
    enumerate_parser.add_argument("--wordlist", required=True, help="Path to a subdomain wordlist.")
    enumerate_parser.add_argument("--out", required=True, help="Output path for discovered hosts.")

    scan_parser = subparsers.add_parser("scan", help="Run safe web checks against targets.")
    add_common_network_args(scan_parser)
    scan_parser.add_argument("--targets", required=True, help="File containing hostnames or URLs.")
    scan_parser.add_argument("--out", required=True, help="JSON report output path.")
    scan_parser.add_argument(
        "--checks",
        default="all",
        help=f"Comma-separated checks or 'all'. Available: {', '.join(sorted(ALL_SCANNERS))}.",
    )

    run_parser = subparsers.add_parser("run", help="Enumerate subdomains and scan the results.")
    add_common_network_args(run_parser)
    run_parser.add_argument("--domain", required=True, help="Root domain to enumerate.")
    run_parser.add_argument("--wordlist", required=True, help="Path to a subdomain wordlist.")
    run_parser.add_argument("--out", required=True, help="JSON report output path.")
    run_parser.add_argument(
        "--checks",
        default="all",
        help=f"Comma-separated checks or 'all'. Available: {', '.join(sorted(ALL_SCANNERS))}.",
    )
    run_parser.add_argument(
        "--subdomains-out",
        default="reports/subdomains.txt",
        help="Where to write discovered subdomains.",
    )

    return parser


def add_common_network_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--scope", required=True, help="Path to scope file.")
    parser.add_argument("--rps", type=float, default=1.0, help="Maximum requests per second.")
    parser.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds.")
    parser.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="Confirm you have permission to test every target in scope.",
    )


def run_enumerate(args: argparse.Namespace) -> int:
    scope = Scope.from_file(args.scope)
    limiter = RateLimiter(args.rps)
    discovered = enumerate_subdomains(args.domain, args.wordlist, scope, limiter)
    write_lines(args.out, discovered)
    print(f"discovered={len(discovered)} out={args.out}")
    return 0


def run_scan(args: argparse.Namespace) -> int:
    scope = Scope.from_file(args.scope)
    limiter = RateLimiter(args.rps)
    client = HttpClient(limiter=limiter, timeout=args.timeout)
    targets = load_targets(args.targets, scope)
    findings = scan_targets(targets, client, selected_checks(args.checks))
    write_json_report(args.out, findings)
    print(f"targets={len(targets)} findings={len(findings)} out={args.out}")
    return 0


def run_pipeline(args: argparse.Namespace) -> int:
    scope = Scope.from_file(args.scope)
    limiter = RateLimiter(args.rps)
    discovered = enumerate_subdomains(args.domain, args.wordlist, scope, limiter)
    write_lines(args.subdomains_out, discovered)

    client = HttpClient(limiter=limiter, timeout=args.timeout)
    targets = [normalize_url(host) for host in discovered]
    findings = scan_targets(targets, client, selected_checks(args.checks))
    write_json_report(args.out, findings)
    print(
        f"discovered={len(discovered)} targets={len(targets)} "
        f"findings={len(findings)} out={args.out}"
    )
    return 0


def load_targets(path: str | Path, scope: Scope) -> list[str]:
    targets: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        scope.require(value)
        targets.append(normalize_url(value))
    return sorted(set(targets))


def selected_checks(value: str) -> list[str]:
    if value == "all":
        return sorted(ALL_SCANNERS)
    checks = [check.strip().lower() for check in value.split(",") if check.strip()]
    unknown = sorted(set(checks).difference(ALL_SCANNERS))
    if unknown:
        raise ValueError(f"unknown checks: {', '.join(unknown)}")
    return checks


def scan_targets(targets: list[str], client: HttpClient, checks: list[str]):
    findings = []
    for target in targets:
        for check in checks:
            scanner = ALL_SCANNERS[check](client)
            try:
                findings.extend(scanner.scan(target))
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                print(f"warning: {check} failed for {target}: {error}", file=sys.stderr)
    return findings


if __name__ == "__main__":
    raise SystemExit(main())
