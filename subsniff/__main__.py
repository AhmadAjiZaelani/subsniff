#!/usr/bin/env python3
"""
SubSniff - Passive Subdomain Scanner
Enumerate subdomains from public sources without active probing.

Usage:
    subsniff example.com
    subsniff example.com -o results.txt
    subsniff example.com -s crt.sh hackertarget
    subsniff example.com --json
    subsniff --list-sources
"""

import argparse
import json
import sys
import os

# Allow running as module or script
if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from subsniff.scanner import scan, SOURCES


BANNER = r"""
  _____           _       _ _
 / ____|         | |     (_) |
| (___  _   _  __| |_   _ _| |_   _
 \___ \| | | |/ _` | | | | | | | | |
 ____) | |_| | (_| | |_| | | | |_| |
|_____/ \__,_|\__,_|\__,_|_|_|\__, |
                              __/ |
                             |___/  v1.0.0
   Passive Subdomain Scanner
   by bluzeaj
"""

RESET = "\033[0m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RED = "\033[31m"
DIM = "\033[2m"


def colorize(text: str, color: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{color}{text}{RESET}"


def main():
    parser = argparse.ArgumentParser(
        description="SubSniff - Passive Subdomain Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
sources: crt.sh, hackertarget, alienvault, certspotter, anubis, rapiddns

examples:
  subsniff example.com
  subsniff example.com -o subs.txt
  subsniff example.com -s crt.sh hackertarget --json
  subsniff --list-sources
        """,
    )
    parser.add_argument("domain", nargs="?", help="Target domain to scan")
    parser.add_argument("-s", "--sources", nargs="+", help="Specific sources to use")
    parser.add_argument("-o", "--output", help="Save results to file")
    parser.add_argument("--json", action="store_true", dest="json_out", help="Output as JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show per-source results")
    parser.add_argument("--list-sources", action="store_true", help="List available sources")
    parser.add_argument("--no-banner", action="store_true", help="Hide banner")
    parser.add_argument("--version", action="version", version="SubSniff v1.0.0")

    args = parser.parse_args()

    if args.list_sources:
        print(colorize("Available sources:", CYAN))
        for name in SOURCES:
            print(f"  - {name}")
        return

    if not args.domain:
        parser.print_help()
        sys.exit(1)

    if not args.no_banner and not args.json_out:
        print(colorize(BANNER, CYAN))

    # Validate sources
    if args.sources:
        for s in args.sources:
            if s not in SOURCES:
                print(colorize(f"[!] Unknown source: {s}", RED))
                print(f"    Available: {', '.join(SOURCES.keys())}")
                sys.exit(1)

    # Run scan
    if not args.json_out:
        print(colorize(f"[*] Target: {args.domain}", YELLOW))
        src_list = args.sources or list(SOURCES.keys())
        print(colorize(f"[*] Sources: {', '.join(src_list)}", DIM))
        print()

    import asyncio
    from subsniff.scanner import scan_domain

    result = asyncio.run(scan_domain(args.domain, args.sources, args.verbose))

    # Print per-source stats if verbose
    if args.verbose:
        print()
        for src, stat in result["stats"].items():
            status_char = "+" if stat["status"] == "ok" else "!"
            color = GREEN if stat["status"] == "ok" else RED
            print(colorize(f"  [{status_char}] {src}: {stat['count']} found", color))
        print()

    # Output
    if args.json_out:
        output = json.dumps(result, indent=2)
        print(output)
    elif result["subdomains"]:
        output = "\n".join(result["subdomains"])
        print(colorize(f"[+] {result['total']} subdomains found\n", GREEN))
        for sub in result["subdomains"]:
            print(sub)
    else:
        output = ""
        print(colorize("[-] No subdomains found.", RED))

    # Save to file
    if args.output and output:
        with open(args.output, "w") as f:
            f.write(output + "\n")
        print(colorize(f"\n[*] Saved to {args.output}", DIM))


if __name__ == "__main__":
    main()
