"""
Cloudflare Radar URL Scanner
-----------------------------

Author: Aaron Dutton
License: MIT

--------------------------------------------------------------------------------
Setup
--------------------------------------------------------------------------------
Install dependencies:
    pip install requests python-dotenv

Create a .env file in the same directory as this script:
    CF_API_TOKEN=your_cloudflare_api_token
    CF_ACCOUNT_ID=your_account_id

Finding your Account ID:
    Log into Cloudflare — your Account ID is in the URL:
        dash.cloudflare.com/<account_id>
    It also appears in the right sidebar of the main dashboard.

Creating your API token:
    Cloudflare dashboard → My Profile → API Tokens → Create Custom Token
    Set permission: Account > URL Scanner > Edit
    Optionally set a TTL (expiry date) for the token.

--------------------------------------------------------------------------------
Usage
--------------------------------------------------------------------------------
Single URL:
    python cloudflare_url_scanner.py --url https://example.com

Batch mode (one URL per line; lines starting with # are ignored as comments):
    python cloudflare_url_scanner.py --file urls.txt

Export results to JSON (works with both --url and --file):
    python cloudflare_url_scanner.py --url https://example.com --output results.json
    python cloudflare_url_scanner.py --file urls.txt --output results.json

Control scan visibility (default: unlisted):
    python cloudflare_url_scanner.py --url https://example.com --visibility public
    Options:
        public   — scan appears in Cloudflare Radar public search
        unlisted — accessible by UUID but not publicly searchable (default)
        private  — only accessible by your account

Adjust polling and timeout:
    python cloudflare_url_scanner.py --url https://example.com --poll-interval 15 --timeout 180
    --poll-interval  seconds between status checks (default: 10)
    --timeout        max seconds to wait per scan before giving up (default: 300)
                     heavy sites (CNN, NYT, Reuters) may need the full 300s

Dump raw API response for troubleshooting:
    python cloudflare_url_scanner.py --url https://example.com --debug

--------------------------------------------------------------------------------
Behavior notes
--------------------------------------------------------------------------------
- If a URL was recently scanned, Cloudflare returns 409 with the existing scan
  UUID. This script automatically reuses that result instead of failing.

- Some major platforms (GitHub, Google, etc.) are blocked by Cloudflare and
  return 400 "Unsupported hostname". This is a Cloudflare policy restriction,
  not a bug in this script.

- Scans run sequentially in batch mode. Expect 20-120 seconds per URL
  depending on site complexity.

- Radar Rank shows an exact rank (#1,234) or a bucket (top 1,000 sites /
  top 200,000 sites) depending on what the API returns. Low-traffic sites
  show "(unranked)".

- Malicious verdicts come from two independent Cloudflare subsystems:
    * Security Risks / Malicious YES — from domain/URL category intelligence
    * Phishing / Malware / Spam booleans — from a separate verdict engine
  Both are displayed; it is normal for one to flag while the other does not.

--------------------------------------------------------------------------------
JSON output schema (--output results.json)
--------------------------------------------------------------------------------
    {
      "scan_started":   "<ISO timestamp>",
      "scan_completed": "<ISO timestamp>",
      "visibility":     "unlisted",
      "total":          1,
      "succeeded":      1,
      "failed":         0,
      "results": [
        {
          "url":                  "<submitted URL>",
          "scanned_url":          "<final URL after redirects>",
          "scan_id":              "<UUID>",
          "scan_time":            "<ISO timestamp>",
          "status":               "finished",
          "title":                "<page title>",
          "domain":               "<apex domain>",
          "apex_domain":          "<apex domain>",
          "ip":                   "<resolved IP>",
          "asn":                  "<ASN number>",
          "asn_name":             "<ASN org name>",
          "country":              "<country>",
          "city":                 "<city or null>",
          "server":               "<server header>",
          "http_status":          "<HTTP status code>",
          "content_categories":   ["<category>", ...],
          "security_categories":  ["<category>", ...],
          "technologies":         ["<tech>", ...],
          "malicious":            true/false,
          "malicious_categories": ["<category>", ...],
          "phishing":             true/false,
          "malware":              true/false,
          "spam":                 true/false,
          "radar_rank":           <int or null>,
          "radar_bucket":         "<string or null>",
          "report_url":           "https://radar.cloudflare.com/scan/<UUID>"
        }
      ],
      "errors": [
        { "url": "<url>", "error": "<error message>" }
      ]
    }
"""

import argparse
import re
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

load_dotenv()

CF_API_TOKEN  = os.getenv("CF_API_TOKEN")
CF_ACCOUNT_ID = os.getenv("CF_ACCOUNT_ID")

BASE_URL = "https://api.cloudflare.com/client/v4/accounts/{account_id}/urlscanner/v2"

DEFAULT_VISIBILITY    = "unlisted"
DEFAULT_POLL_INTERVAL = 10
DEFAULT_TIMEOUT       = 300


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------

def _headers() -> dict:
    return {
        "Authorization": f"Bearer {CF_API_TOKEN}",
        "Content-Type": "application/json",
    }


def _base() -> str:
    return BASE_URL.format(account_id=CF_ACCOUNT_ID)


def submit_scan(url: str, visibility: str = DEFAULT_VISIBILITY) -> str:
    """Submit a URL for scanning. Returns the scan UUID."""
    endpoint = f"{_base()}/scan"
    payload  = {"url": url, "visibility": visibility}

    resp = requests.post(endpoint, headers=_headers(), json=payload, timeout=30)

    data = resp.json()

    if resp.status_code == 200:
        # v2 submit returns the envelope directly at top level
        inner = data.get("result", data)
        uuid  = inner.get("uuid") if isinstance(inner, dict) else None
        if not uuid:
            uuid = data.get("uuid")
        if not uuid:
            raise ValueError(f"No UUID in response: {data}")
        return uuid

    if resp.status_code == 409:
        # URL was recently scanned — Cloudflare returns existing scan UUID(s)
        # Response shape: { "result": { "tasks": [{ "uuid": "..." }] } }
        try:
            result = data.get("result", {})
            tasks  = result.get("tasks", [])
            if tasks and isinstance(tasks[0], dict):
                uuid = tasks[0].get("uuid")
                if uuid:
                    print(f"  ℹ️   Recently scanned — reusing existing scan: {uuid}")
                    return uuid
        except Exception:
            pass
        raise RuntimeError(f"409 conflict and could not extract existing UUID: {data}")

    raise RuntimeError(
        f"Scan submission failed [{resp.status_code}]: {resp.text[:300]}"
    )


def poll_result(
    uuid: str,
    poll_interval: int = DEFAULT_POLL_INTERVAL,
    timeout: int = DEFAULT_TIMEOUT,
    debug: bool = False,
) -> dict:
    """Poll until scan completes. Returns the unwrapped result dict."""
    endpoint = f"{_base()}/result/{uuid}"
    deadline = time.time() + timeout

    while time.time() < deadline:
        resp = requests.get(endpoint, headers=_headers(), timeout=30)

        if resp.status_code == 200:
            envelope = resp.json()
            if debug:
                print("\n[DEBUG] Raw API response (truncated to 4000 chars):")
                print(json.dumps(envelope, indent=2)[:4000])
            # Unwrap Cloudflare v4 envelope: { success, result, errors, messages }
            if isinstance(envelope, dict) and "result" in envelope:
                return envelope["result"]
            return envelope

        if resp.status_code == 404:
            remaining = int(deadline - time.time())
            print(f"  ⏳  Scan in progress… (polling every {poll_interval}s, "
                  f"~{remaining}s remaining)")
            time.sleep(poll_interval)
            continue

        raise RuntimeError(
            f"Unexpected status [{resp.status_code}] for scan {uuid}: {resp.text[:200]}"
        )

    raise TimeoutError(
        f"Scan {uuid} did not complete within {timeout}s. "
        f"Check manually: https://radar.cloudflare.com/scan/{uuid}"
    )


# ---------------------------------------------------------------------------
# Result parsing
# ---------------------------------------------------------------------------
# Actual v2 response shape (confirmed from live API):
#
#   result.meta.processors.domainCategories.data[]
#       → find entry where isPrimary=True
#       → .content[] has { id, name, super_category_id? }
#       → .risks[]   has security risk categories
#
#   result.meta.processors.urlCategories.data[]
#       → .content[] and .risks[] for the specific URL
#
#   result.meta.processors.wappa.data[]
#       → { app, description, categories[{ name }] }
#
#   result.meta.processors.radarRank.data[]
#       → { hostname, rank, bucket }
#
#   result.page
#       → { url, domain, apexDomain, ip, asn, asnname, country, city,
#           server, title, status }
#
#   result.task
#       → { uuid, time, status, url, visibility }
#
#   result.verdicts.overall
#       → { malicious, phishing, malware, spam, categories[], hasVerdicts }
# ---------------------------------------------------------------------------

def _safe_dict(val) -> dict:
    return val if isinstance(val, dict) else {}

def _safe_list(val) -> list:
    return val if isinstance(val, list) else []

def _strip_md_link(val: str) -> str:
    """Strip markdown hyperlink formatting: [text](url) -> text"""
    if not isinstance(val, str):
        return val
    # [text](url) -> text  (regex approach)
    val = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', val)
    # Fallback: if a "](" still present, split and take the part before it
    # e.g. "[www.cnn.com](https://www.cnn.com)" -> "www.cnn.com"
    if "](" in val and val.startswith("["):
        val = val[1:].split("](")[0]
    # bare <url> -> url
    val = re.sub(r'<(https?://[^>]+)>', r'\1', val)
    return val.strip()


def extract_summary(url: str, result: dict) -> dict:
    """Pull the most useful fields from a completed scan result."""
    task     = _safe_dict(result.get("task"))
    page     = _safe_dict(result.get("page"))
    meta     = _safe_dict(result.get("meta"))
    verdicts = _safe_dict(result.get("verdicts"))
    proc     = _safe_dict(meta.get("processors"))

    # --- Domain categories (find isPrimary entry) ---
    domain_cats_data = _safe_list(_safe_dict(proc.get("domainCategories")).get("data"))
    primary_entry    = next(
        (e for e in domain_cats_data if isinstance(e, dict) and e.get("isPrimary")),
        {}
    )
    content_categories  = [
        c.get("name", "") for c in _safe_list(primary_entry.get("content"))
        if isinstance(c, dict)
    ]
    # Deduplicate while preserving order
    seen = set()
    content_categories = [
        c for c in content_categories if c and not (c in seen or seen.add(c))
    ]

    security_categories = [
        c.get("name", "") for c in _safe_list(primary_entry.get("risks"))
        if isinstance(c, dict) and c.get("name")
    ]

    # Also check urlCategories for any additional security risks
    url_cats_data = _safe_list(_safe_dict(proc.get("urlCategories")).get("data"))
    for entry in url_cats_data:
        if not isinstance(entry, dict):
            continue
        for rc in _safe_list(entry.get("risks")):
            name = rc.get("name", "") if isinstance(rc, dict) else ""
            if name and name not in security_categories:
                security_categories.append(name)

    # --- Technologies (wappa.data[]) ---
    wappa_data   = _safe_list(_safe_dict(proc.get("wappa")).get("data"))
    technologies = [
        t.get("app", "") for t in wappa_data
        if isinstance(t, dict) and t.get("app")
    ]

    # --- Radar rank (radarRank.data[0]) ---
    radar_data  = _safe_list(_safe_dict(proc.get("radarRank")).get("data"))
    radar_entry = radar_data[0] if radar_data and isinstance(radar_data[0], dict) else {}
    rank_value  = radar_entry.get("rank")
    rank_bucket = radar_entry.get("bucket")   # e.g. "1000" = top 1k sites

    # --- Verdicts ---
    overall              = _safe_dict(verdicts.get("overall"))
    is_malicious         = overall.get("malicious", False)
    malicious_categories = _safe_list(overall.get("categories"))
    phishing             = overall.get("phishing", False)
    malware              = overall.get("malware", False)
    spam                 = overall.get("spam", False)

    return {
        "url":                  url,
        "scanned_url":          _strip_md_link(page.get("url", url)),
        "scan_id":              task.get("uuid", ""),
        "scan_time":            task.get("time", ""),
        "status":               task.get("status", ""),
        "title":                page.get("title", ""),
        "domain":               _strip_md_link(page.get("apexDomain") or page.get("domain", "")),
        "apex_domain":          _strip_md_link(page.get("apexDomain", "")),
        "ip":                   page.get("ip", ""),
        "asn":                  page.get("asn", ""),
        "asn_name":             page.get("asnname", ""),
        "country":              page.get("country", ""),
        "city":                 page.get("city", ""),
        "server":               page.get("server", ""),
        "http_status":          page.get("status", ""),
        "content_categories":   content_categories,
        "security_categories":  security_categories,
        "technologies":         technologies[:15],
        "malicious":            is_malicious,
        "malicious_categories": malicious_categories,
        "phishing":             phishing,
        "malware":              malware,
        "spam":                 spam,
        "radar_rank":           rank_value,
        "radar_bucket":         rank_bucket,
        "report_url":           f"https://radar.cloudflare.com/scan/{task.get('uuid', '')}",
    }


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

RESET   = "\033[0m"
BOLD    = "\033[1m"
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
MAGENTA = "\033[95m"
DIM     = "\033[2m"


def _flag(val: bool) -> str:
    return f"{RED}YES{RESET}" if val else f"{GREEN}no{RESET}"


def _rank_str(summary: dict) -> str:
    rank   = summary.get("radar_rank")
    bucket = summary.get("radar_bucket")
    if rank:
        return f"#{rank:,}"
    if bucket:
        bucket = str(bucket).lstrip(">").strip()
        try:
            return f"top {int(bucket):,} sites"
        except ValueError:
            return f"top {bucket} sites"
    return "(unranked)"


def print_summary(summary: dict, index: int = 1, total: int = 1) -> None:
    label = f"[{index}/{total}] " if total > 1 else ""
    print()
    print(f"{BOLD}{CYAN}{'─' * 62}{RESET}")
    print(f"{BOLD}  {label}{summary['url']}{RESET}")
    if summary.get("title"):
        print(f"  {DIM}{summary['title']}{RESET}")
    print(f"{CYAN}{'─' * 62}{RESET}")

    print(f"  {'Scan ID':<22} {summary['scan_id']}")
    print(f"  {'Final URL':<22} {summary['scanned_url']}")
    print(f"  {'Domain':<22} {_strip_md_link(str(summary['domain']))}")
    print(f"  {'IP':<22} {summary['ip']}")
    print(f"  {'ASN':<22} AS{summary['asn']} {summary['asn_name']}")
    loc = ", ".join(filter(None, [summary.get("city"), summary.get("country")]))
    print(f"  {'Location':<22} {loc or '(unknown)'}")
    if summary.get("server"):
        print(f"  {'Server':<22} {summary['server']}")
    print(f"  {'Radar Rank':<22} {_rank_str(summary)}")

    print()
    cats = ", ".join(summary["content_categories"]) or "(none)"
    print(f"  {BOLD}Content Categories:{RESET}  {MAGENTA}{cats}{RESET}")

    sec = ", ".join(summary["security_categories"]) or "(none)"
    print(f"  {BOLD}Security Risks:{RESET}      {YELLOW}{sec}{RESET}")

    techs = ", ".join(summary["technologies"]) or "(none)"
    print(f"  {BOLD}Technologies:{RESET}        {techs}")

    print()
    mal_line = f"  {'Malicious':<22} {_flag(summary['malicious'])}"
    if summary["malicious_categories"]:
        mal_line += f"  {DIM}({', '.join(str(c) for c in summary['malicious_categories'])}){RESET}"
    print(mal_line)
    print(f"  {'Phishing':<22} {_flag(summary['phishing'])}")
    print(f"  {'Malware':<22} {_flag(summary['malware'])}")
    print(f"  {'Spam':<22} {_flag(summary['spam'])}")

    print()
    print(f"  {BOLD}Full report:{RESET} {summary['report_url']}")
    print(f"{CYAN}{'─' * 62}{RESET}")


# ---------------------------------------------------------------------------
# Core scan logic
# ---------------------------------------------------------------------------

def scan_url(
    url: str,
    visibility: str,
    poll_interval: int,
    timeout: int,
    index: int = 1,
    total: int = 1,
    debug: bool = False,
) -> dict:
    print(f"\n🔍  Submitting [{index}/{total}]: {url}")
    uuid = submit_scan(url, visibility=visibility)
    print(f"  ✅  Submitted. Scan ID: {uuid}")

    result  = poll_result(uuid, poll_interval=poll_interval, timeout=timeout, debug=debug)
    summary = extract_summary(url, result)
    print_summary(summary, index=index, total=total)
    return summary


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Cloudflare Radar URL Scanner — categorize URLs via API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url",  metavar="URL",  help="Single URL to scan")
    group.add_argument("--file", metavar="FILE", help="Text file with one URL per line")

    parser.add_argument(
        "--visibility",
        choices=["public", "unlisted", "private"],
        default=DEFAULT_VISIBILITY,
        help=f"Scan visibility (default: {DEFAULT_VISIBILITY})",
    )
    parser.add_argument(
        "--output", metavar="FILE",
        help="Write results as JSON to this file",
    )
    parser.add_argument(
        "--poll-interval", type=int, default=DEFAULT_POLL_INTERVAL, metavar="SECONDS",
        help=f"Seconds between status polls (default: {DEFAULT_POLL_INTERVAL})",
    )
    parser.add_argument(
        "--timeout", type=int, default=DEFAULT_TIMEOUT, metavar="SECONDS",
        help=f"Max seconds to wait per scan (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Dump raw API response JSON for troubleshooting",
    )

    args = parser.parse_args()

    if not CF_API_TOKEN or not CF_ACCOUNT_ID:
        print(
            "❌  CF_API_TOKEN and CF_ACCOUNT_ID must be set in your .env file.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Build URL list
    if args.url:
        urls = [args.url.strip()]
    else:
        path = Path(args.file)
        if not path.exists():
            print(f"❌  File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        urls = [
            line.strip()
            for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        if not urls:
            print("❌  No URLs found in file.", file=sys.stderr)
            sys.exit(1)
        print(f"📄  Loaded {len(urls)} URL(s) from {args.file}")

    total   = len(urls)
    results = []
    errors  = []
    started = datetime.now(timezone.utc).isoformat()

    for i, url in enumerate(urls, start=1):
        try:
            summary = scan_url(
                url,
                visibility=args.visibility,
                poll_interval=args.poll_interval,
                timeout=args.timeout,
                index=i,
                total=total,
                debug=args.debug,
            )
            results.append(summary)
        except Exception as exc:
            print(f"\n  ⚠️   Error scanning {url}: {exc}", file=sys.stderr)
            errors.append({"url": url, "error": str(exc)})

    if total > 1:
        print(f"\n{'═' * 62}")
        print(f"  Batch complete: {len(results)} succeeded, {len(errors)} failed")
        malicious_count = sum(1 for r in results if r.get("malicious"))
        if malicious_count:
            print(f"  ⚠️   {malicious_count} URL(s) flagged as MALICIOUS")
        print(f"{'═' * 62}")

    if args.output:
        output = {
            "scan_started":   started,
            "scan_completed": datetime.now(timezone.utc).isoformat(),
            "visibility":     args.visibility,
            "total":          total,
            "succeeded":      len(results),
            "failed":         len(errors),
            "results":        results,
            "errors":         errors,
        }
        out_path = Path(args.output)
        out_path.write_text(json.dumps(output, indent=2))
        print(f"\n💾  Results saved to: {out_path.resolve()}")


if __name__ == "__main__":
    main()