# v2 Usage (Copy/Paste Ready)

This file is designed for direct copy-paste usage from terminal and API clients.

Online mode is the default. Do not send `"offline": true` if you want live OSINT sources.

## 0) Start Backend

```bash
cd /home/cooker/code/college/btp
/home/cooker/code/college/btp/venv/bin/python app.py
```

In another terminal:

```bash
export BASE_URL="http://localhost:5000"
```

Optional but recommended (for online enrichers):

```bash
export VIRUSTOTAL_API_KEY="your_key_here"
export ABUSEIPDB_API_KEY="your_key_here"
```

Configure which IOC type uses which tool (optional):

```bash
export V2_IOC_TOOL_MAP='{"ipv4":["ipinfo","virustotal"],"domain":["whois","crtsh","virustotal"],"url":["urlscan"],"email":["emailrep"],"hash":[]}'
```

Example: disable VirusTotal for domain only

```bash
export V2_IOC_TOOL_MAP='{"domain":["whois","crtsh"]}'
```

If you use `.env`, restart `app.py` after changing keys.

Open dashboard in browser:

```bash
xdg-open "$BASE_URL/dashboard"
```

---

## 1) Health + Platform Info

```bash
curl -s "$BASE_URL/health" | jq
```

```bash
curl -s "$BASE_URL/api/v2/health" | jq
```

```bash
curl -s "$BASE_URL/api/v2/platform/info" | jq
```

---

## 2) Extract IoCs from Text

```bash
curl -s -X POST "$BASE_URL/api/v2/extract" \
  -H "Content-Type: application/json" \
  -d '{"text":"Check https://example.com/login and user@example.com and 8.8.8.8"}' | jq
```

---

## 3) Full Analyze (Pipeline)

```bash
curl -s -X POST "$BASE_URL/api/v2/analyze" \
  -H "Content-Type: application/json" \
  -d '{"text":"Urgent verify at https://secure-login-bonus-update.live"}' | jq
```

---

## 4) IOC Lookup Endpoints (Extension-friendly)

### 4.1 Domain lookup

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup/domain" \
  -H "Content-Type: application/json" \
  -d '{"value":"example.com"}' | jq
```

### 4.2 Email lookup

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup/email" \
  -H "Content-Type: application/json" \
  -d '{"value":"user@example.com"}' | jq
```

### 4.3 URL lookup

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup/url" \
  -H "Content-Type: application/json" \
  -d '{"value":"https://example.com/login"}' | jq
```

### 4.4 Hash lookup (downloaded file hash)

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup/hash" \
  -H "Content-Type: application/json" \
  -d '{"value":"d41d8cd98f00b204e9800998ecf8427e"}' | jq
```

### 4.5 Hash lookup alias

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup/file-hash" \
  -H "Content-Type: application/json" \
  -d '{"value":"d41d8cd98f00b204e9800998ecf8427e"}' | jq
```

---

## 5) Generic Lookup Endpoint

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup" \
  -H "Content-Type: application/json" \
  -d '{"type":"domain","value":"example.com"}' | jq
```

Accepted `type`: `domain`, `email`, `url`, `hash`

---

## 6) Batch Lookup

```bash
curl -s -X POST "$BASE_URL/api/v2/lookup/batch" \
  -H "Content-Type: application/json" \
  -d '{
    "items": [
      {"type":"domain","value":"example.com"},
      {"type":"email","value":"user@example.com"},
      {"type":"url","value":"https://example.com/login"},
      {"type":"hash","value":"d41d8cd98f00b204e9800998ecf8427e"}
    ]
  }' | jq
```

---

## 7) Threat Intel Metrics + History

### 7.1 Overview metrics

```bash
curl -s "$BASE_URL/api/v2/metrics/overview" | jq
```

### 7.2 Source confidence metrics

```bash
curl -s "$BASE_URL/api/v2/metrics/sources" | jq
```

### 7.3 Recent runs

```bash
curl -s "$BASE_URL/api/v2/runs/recent?limit=20" | jq
```

### 7.4 Run details

```bash
curl -s "$BASE_URL/api/v2/runs/1" | jq
```

---

## 8) API Usage from Python (requests)

```python
import requests

BASE_URL = "http://localhost:5000"

payload = {
    "type": "domain",
    "value": "example.com",
}

response = requests.post(f"{BASE_URL}/api/v2/lookup", json=payload, timeout=20)
response.raise_for_status()
print(response.json())
```

---

## 9) API Usage from Browser Extension / JS (fetch)

```javascript
const BASE_URL = "http://localhost:5000";

async function lookupDomain(domain) {
  const response = await fetch(`${BASE_URL}/api/v2/lookup/domain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: domain })
  });

  if (!response.ok) {
    throw new Error(`Lookup failed: ${response.status}`);
  }

  return response.json();
}

lookupDomain("example.com")
  .then((result) => console.log(result))
  .catch((err) => console.error(err));
```

---

## 10) Quick Result Fields to Use in Extension UI

Use these fields from lookup response:

- `malicious` (boolean)
- `risk` (0.0 to 1.0)
- `severity` (`low` / `medium` / `high`)
- `value` (normalized IOC value)
- `explanation` (source + heuristic details)
- `run_id` (for drill-down via `/api/v2/runs/<run_id>`)

---

## Notes

- Use `"offline": true` only for local simulation/testing.
- Online collection is default when `offline` is omitted.
- For domain lookups, online source breakdown should typically include `whois`, `crtsh`, and (if key works) `virustotal`.
- Tool selection per IOC type is controlled by `V2_IOC_TOOL_MAP`.
- If `jq` is not installed, remove `| jq` from commands.
