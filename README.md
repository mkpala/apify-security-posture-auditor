# Enterprise Web & TLS Security Posture Auditor

Fast, lightweight HTTP and TLS security posture scanner designed for **security teams, digital agencies, compliance audits, and AI agents (MCP / n8n)**. Runs on pure Python standard library networking—no headless browser overhead, ultra-low compute cost, and structured JSON output ready for automation.

## What It Checks

- **TLS & Certificate Health:** Protocol version (`TLSv1.2` / `TLSv1.3`), issuer, subject, SAN count, expiration date, and days until expiry (`< 30` days warning, `< 7` days / expired critical).
- **HTTPS Enforcement:** Flags HTTP endpoints that fail to redirect to HTTPS.
- **Security Headers:** `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Information Leakage:** Exposing version tokens in `Server` or framework details in `X-Powered-By`.
- **CORS & Cookie Hygiene:** Flags `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`, plus `Set-Cookie` headers missing `Secure`, `HttpOnly`, or `SameSite`.
- **RFC 9116 `security.txt`:** Optional check for `/.well-known/security.txt`.
- **SSRF Protection:** Rejects private, loopback, link-local, and non-routable IP targets automatically.

## Billing Model (Pay-Per-Event)

You are charged **only for completed, valid domain audits** via the `domain-audit` event (suggested Store pricing: **$0.03 per domain**). Failed DNS lookups or blocked non-public targets are logged in the dataset without triggering a charge.

## Sample Input

```json
{
  "urls": ["https://example.com", "https://example.org"],
  "checkSecurityTxt": true,
  "timeoutSeconds": 10,
  "maxConcurrency": 5
}
```

## Sample Output

```json
{
  "inputUrl": "https://example.com",
  "finalUrl": "https://example.com",
  "statusCode": 200,
  "score": 86,
  "grade": "B",
  "securityTxtPresent": false,
  "tls": {
    "protocol_version": "TLSv1.3",
    "days_until_expiry": 142
  },
  "summary": { "high": 0, "medium": 1, "low": 1 },
  "findings": [
    {
      "severity": "medium",
      "rule": "leaky-server-header",
      "message": "Server header exposes version details: 'nginx/1.24.0'.",
      "remediation": "Suppress version tokens (e.g., server_tokens off in nginx)."
    }
  ]
}
```

## AI Agent / MCP & Automation Use Cases

- Feed a list of B2B prospect domains to generate instant security-gap scores before sales or compliance reviews.
- Schedule weekly monitoring runs for client portfolios and alert Slack/Teams when a grade drops or a certificate nears expiry.
- Call directly from n8n, Make, or MCP-enabled AI agents as a deterministic posture-scoring tool.
