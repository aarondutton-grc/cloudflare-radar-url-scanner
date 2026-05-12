# Cloudflare Radar URL Scanner

A Python command-line tool that submits URLs to the [Cloudflare Radar URL Scanner API](https://developers.cloudflare.com/radar/investigate/url-scanner/) and returns categorization, threat verdicts, infrastructure details, and detected technologies. Supports single URL and batch mode with optional JSON export.

---

## Skills Demonstrated

- REST API integration with authentication (Bearer token)
- Polling pattern for async job completion
- HTTP error handling including 409 conflict reuse and 400 policy restrictions
- Batch processing from file input with error isolation per URL
- JSON data export with structured schema
- Response parsing across nested, inconsistently typed API payloads
- Environment variable management with `python-dotenv`
- CLI design with `argparse` (mutually exclusive args, typed inputs, defaults)

---

## Features

- **URL categorization** — content categories (News & Media, Entertainment, etc.) and security risk categories (Phishing, Malware, etc.)
- **Threat verdicts** — malicious, phishing, malware, and spam flags from Cloudflare's intelligence systems
- **Infrastructure details** — resolved IP, ASN, ASN name, country, city, server header, HTTP status
- **Technology detection** — Wappalyzer-powered stack fingerprinting (CDN, CMS, analytics, ad tech, frameworks)
- **Radar Rank** — Cloudflare's global domain rank or rank bucket
- **Batch mode** — scan a list of URLs from a text file; errors on individual URLs don't stop the run
- **JSON export** — structured output for downstream use (SIEM, dashboards, reporting)
- **409 handling** — automatically reuses an existing scan when Cloudflare rate-limits resubmission
- **Debug mode** — dumps raw API response for inspection

---

## Requirements

- Python 3.8+
- Cloudflare account with URL Scanner API access

```
pip install requests python-dotenv
```

---

## Setup

### 1. Get your Cloudflare Account ID

Log into Cloudflare. Your Account ID is visible in the URL:
```
dash.cloudflare.com/<account_id>
```
It also appears in the right sidebar of the main dashboard.

### 2. Create an API Token

Cloudflare dashboard → **My Profile** → **API Tokens** → **Create Custom Token**

Set the following permission:
```
Account > URL Scanner > Edit
```

Optionally set a TTL (expiry date) for the token.

### 3. Create a `.env` file

In the same directory as the script:
```
CF_API_TOKEN=your_cloudflare_api_token
CF_ACCOUNT_ID=your_account_id
```

---

## Usage

### Single URL

```bash
python cloudflare_url_scanner.py --url https://example.com
```

### Batch mode

Create a `urls.txt` file with one URL per line. Lines starting with `#` are treated as comments and skipped.

```
# News sites
https://bbc.com
https://reuters.com

# Suspicious
https://example-phishing-site.com
```

```bash
python cloudflare_url_scanner.py --file urls.txt
```

### Export to JSON

Works with both `--url` and `--file`:

```bash
python cloudflare_url_scanner.py --url https://example.com --output results.json
python cloudflare_url_scanner.py --file urls.txt --output results.json
```

### Control scan visibility

```bash
python cloudflare_url_scanner.py --url https://example.com --visibility unlisted
```

| Option | Description |
|--------|-------------|
| `public` | Scan appears in Cloudflare Radar public search |
| `unlisted` | Accessible by UUID but not publicly searchable (default) |
| `private` | Only accessible by your account |

### Adjust polling and timeout

```bash
python cloudflare_url_scanner.py --url https://example.com --poll-interval 15 --timeout 180
```

| Flag | Default | Description |
|------|---------|-------------|
| `--poll-interval` | `10` | Seconds between status checks |
| `--timeout` | `300` | Max seconds to wait per scan before giving up |

Heavy sites (major news, streaming, e-commerce) may require the full 300s.

### Debug mode

Dumps the raw API JSON response — useful when diagnosing unexpected output:

```bash
python cloudflare_url_scanner.py --url https://example.com --debug
```

---

## Sample Output

```
🔍  Submitting [1/1]: https://bbc.com
  ✅  Submitted. Scan ID: 41c8ea46-acb8-4a04-ab90-a12092a539cb
  ⏳  Scan in progress… (polling every 10s, ~299s remaining)

──────────────────────────────────────────────────────────────
  https://bbc.com
  BBC Home - Breaking News, World News, US News...
──────────────────────────────────────────────────────────────
  Scan ID                41c8ea46-acb8-4a04-ab90-a12092a539cb
  Final URL              https://www.bbc.com/
  Domain                 bbc.com
  IP                     151.101.64.81
  ASN                    AS54113 FASTLY
  Location               City and County of San Francisco, United States
  Server                 BBC-GTM
  Radar Rank             top 5,000 sites

  Content Categories:  News & Media, Entertainment, Video Streaming
  Security Risks:      (none)
  Technologies:        Varnish, RequireJS, Piano, Optimizely, HSTS, HTTP/3

  Malicious              no
  Phishing               no
  Malware                no
  Spam                   no

  Full report: https://radar.cloudflare.com/scan/41c8ea46-acb8-4a04-ab90-a12092a539cb
──────────────────────────────────────────────────────────────
```

### Malicious site example

```
  Content Categories:  (none)
  Security Risks:      Phishing
  Technologies:        HSTS, Cloudflare, HTTP/3

  Malicious              YES  (phishing)
  Phishing               no
  Malware                no
  Spam                   no
```

---

## JSON Output Schema

```json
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
      "content_categories":   ["<category>"],
      "security_categories":  ["<category>"],
      "technologies":         ["<technology>"],
      "malicious":            true,
      "malicious_categories": ["phishing"],
      "phishing":             false,
      "malware":              false,
      "spam":                 false,
      "radar_rank":           null,
      "radar_bucket":         ">200000",
      "report_url":           "https://radar.cloudflare.com/scan/<UUID>"
    }
  ],
  "errors": [
    { "url": "<url>", "error": "<error message>" }
  ]
}
```

---

## Behavior Notes

**409 — Recently scanned:** Cloudflare rate-limits resubmission of recently scanned URLs and returns 409 with the existing scan UUID. This script automatically extracts and reuses that UUID rather than failing.

**400 — Unsupported hostname:** Some major platforms (GitHub, Google, etc.) are blocked by Cloudflare's scanner as a policy restriction. This returns a 400 error and is not a bug in the script.

**Dual verdict systems:** Cloudflare uses two independent systems for threat detection. `Security Risks` and `Malicious: YES` come from domain/URL category intelligence. The `Phishing`, `Malware`, and `Spam` boolean fields come from a separate verdict engine. It is normal for one system to flag a URL while the other does not — both are shown.

**Batch error isolation:** In batch mode, a failed scan on one URL is logged and the run continues. Final summary shows succeeded/failed counts, with a warning if any URLs were flagged as malicious.

---

## API Reference

- [Cloudflare Radar URL Scanner](https://developers.cloudflare.com/radar/investigate/url-scanner/)
- [API Docs — Submit Scan](https://developers.cloudflare.com/api/operations/urlscanner-create-url-scan)
- [API Docs — Get Result](https://developers.cloudflare.com/api/operations/urlscanner-get-url-scan)

---

## License

MIT — see script header for full license terms.
