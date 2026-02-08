# Email Threat Scorer — Gmail Add-on

A Gmail Add-on that analyzes emails for phishing and malicious indicators. When you open an email, it runs a series of checks and shows a risk score with a breakdown of what triggered it.

## What it does

Opens as a sidebar in Gmail. When you click on an email, it:
1. Parses the email's headers, body, links, and attachments
2. Runs heuristic checks (SPF/DKIM/DMARC, urgency keywords, suspicious links, etc.)
3. Queries VirusTotal for the sender's domain and any URLs in the email
4. Combines everything into a 0-100 risk score with a verdict
5. Shows exactly which signals contributed and how many points each added

## Features

- **Email analysis** — checks authentication headers (SPF, DKIM, DMARC), Reply-To mismatches, display name spoofing, urgency keywords, HTML forms, shortened/IP-based URLs, dangerous attachment types
- **VirusTotal integration** — checks sender domain and up to 3 URLs against VT's database. Results are cached for 10 minutes to stay within the free tier rate limits
- **Risk scoring** — weighted sum of all signals, capped at 100. Mapped to Safe (0-29), Suspicious (30-59), or Malicious (60-100)
- **Explainability** — every signal shows its category, label, detail, and point contribution
- **User blacklist** — add domains or emails to a personal blacklist via the Settings card. Blacklisted senders automatically get +40 points
- **Scan history** — stores the last 50 scans with scores, accessible from the sidebar

## Architecture

```
Gmail Add-on (Google Apps Script)
├── Code.gs          — entry points (trigger handlers)
├── Analyzer.gs      — heuristic email analysis
├── Enrichment.gs    — VirusTotal API calls
├── Scorer.gs        — combines signals → score + verdict
├── Blacklist.gs     — per-user blacklist (PropertiesService)
├── History.gs       — scan history (PropertiesService)
├── Cards.gs         — sidebar UI (CardService widgets)
└── appsscript.json  — manifest (scopes, triggers)
```

No external backend — everything runs in Apps Script. User data (blacklist, history) is stored via `PropertiesService.getUserProperties()` which is per-user and per-script.

## APIs used

- **Gmail API** (via `GmailApp`) — read the currently opened email's headers, body, and attachments
- **VirusTotal API v3** — domain reputation and URL scanning
  - `GET /api/v3/domains/{domain}` — check sender domain
  - `GET /api/v3/urls/{id}` — check URLs found in the email body
  - Free tier: 4 requests/min, 500/day
- **CardService** — build the sidebar UI
- **PropertiesService** — store user blacklist and scan history
- **CacheService** — cache VirusTotal results to avoid hitting rate limits
- **UrlFetchApp** — make HTTP requests to external APIs

## Scoring weights

| Signal | Points | Category |
|--------|--------|----------|
| Sender on user blacklist | +40 | Blacklist |
| VirusTotal: domain flagged | +30 | Enrichment |
| VirusTotal: URL flagged | +30 | Enrichment |
| SPF fail/softfail | +20 | Authentication |
| DKIM fail | +15 | Authentication |
| DMARC fail | +15 | Authentication |
| No SPF record | +10 | Authentication |
| Reply-To domain mismatch | +15 | Headers |
| Display name spoofing | +10 | Headers |
| Shortened URLs | +10-25 | Links |
| IP-based URLs | +10-20 | Links |
| Dangerous attachment type | +15 | Attachments |
| Urgency keywords in subject | +10 | Content |
| Urgency keywords in body | +5 | Content |
| HTML form in email | +15 | Content |

Score is capped at 100. Verdict thresholds: Safe < 30, Suspicious < 60, Malicious >= 60.

## Setup & deployment

### Prerequisites
- A Google account
- A GCP project (free tier is fine)
- A VirusTotal account for the API key (optional but recommended) — sign up at https://www.virustotal.com

### Steps

1. **Create the Apps Script project**
   - Go to https://script.google.com → New project
   - Name it "Email Threat Scorer"

2. **Set up the GCP project**
   - Go to https://console.cloud.google.com → create a new project
   - Go to APIs & Services → OAuth consent screen → configure it (External, add your email as a test user)
   - Enable the Gmail API: APIs & Services → Library → search "Gmail API" → Enable
   - Copy the project number from IAM & Admin → Settings

3. **Link GCP to Apps Script**
   - In the Apps Script editor → Project Settings → Change project → paste the GCP project number

4. **Add the code**
   - In the Apps Script editor, show the manifest: Project Settings → check "Show appsscript.json manifest file"
   - Replace the contents of `appsscript.json` with the one from this repo
   - Create new script files (Code.gs, Analyzer.gs, etc.) and paste the code from each file

5. **Set the VirusTotal API key** (optional)
   - In the Apps Script editor, run the function: `setVtApiKey("YOUR_API_KEY_HERE")`
   - Or go to Project Settings → Script Properties → add `VT_API_KEY` = your key

6. **Install the add-on**
   - Deploy → Test deployments → Install → Done
   - Open Gmail (refresh if it's already open)
   - The add-on icon appears in the right sidebar

## Limitations

- **No attachment content scanning** — we only check file extensions, not the actual file contents. Real content scanning would need an external service (e.g., uploading to VT, which burns through the free tier quickly).
- **VirusTotal rate limits** — the free tier only allows 4 requests/minute. We check the sender domain + up to 3 URLs per scan. Caching helps but heavy usage could still hit limits.
- **No machine learning** — scoring is rule-based with fixed weights. This is simpler to explain and debug, but won't catch novel attack patterns.
- **PropertiesService storage limits** — user data is capped at 500KB total, so scan history is limited to the last 50 entries.
- **Can only read the currently opened email** — the add-on can't bulk-scan your inbox. This is a Gmail Add-on API limitation (scoped permissions).
- **Self-signed/test deployment only** — not published to the Marketplace. Only works for the account that installed it via test deployment.
