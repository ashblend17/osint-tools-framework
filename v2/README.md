# OSINT Threat Analysis Framework v2

Fresh modular implementation with adaptive source confidence and persistence.

## Pipeline

`Input -> IoC Extraction -> Source Collection -> Normalization -> Heuristic Scoring -> Confidence Update -> Storage -> JSON/STIX Output`

## Key Features

- Modular source collectors (`ipinfo`, `whois`, `crtsh`, `urlscan`, `abuseipdb`, `virustotal`, `emailrep`)
- Unified source observation schema
- Centralized risk scoring with explainable breakdown
- Adaptive confidence update:
  - $A_S = \frac{\#\text{agreeing sources}}{\#\text{total source votes}}$
  - $C_{new} = \alpha A_S + (1 - \alpha) C_{old} - \beta |A_S - C_{old}|$
- SQLite persistence (`runs`, `ioc_results`, `observations`, confidence history/current)
- STIX 2.1 bundle export
- Tiny benchmark harness with Accuracy/Precision/Recall/FPR

## Quick Run

```bash
python v2_run.py --text "Check 8.8.8.8 and http://secure-login-bonus-update.live" --offline
```

## Optional API Keys

- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`

## Benchmark

```bash
python -m v2.eval.benchmark
```

To execute benchmark programmatically:

```python
from v2.config import DEFAULT_SETTINGS
from v2.eval.benchmark import run_benchmark

result = run_benchmark(DEFAULT_SETTINGS)
print(result)
```

## API Endpoints (Browser Extension + Platform)

Base server: `http://localhost:5000`

- `GET /health`
- `GET /api/v2/health`
- `POST /api/v2/extract`
- `POST /api/v2/analyze`
- `POST /api/v2/lookup` (generic: type + value)
- `POST /api/v2/lookup/domain`
- `POST /api/v2/lookup/email`
- `POST /api/v2/lookup/url`
- `POST /api/v2/lookup/hash`
- `POST /api/v2/lookup/file-hash` (alias for hash)
- `POST /api/v2/lookup/file_hash` (alias for hash)
- `POST /api/v2/lookup/batch`
- `GET /api/v2/metrics/overview`
- `GET /api/v2/metrics/sources`
- `GET /api/v2/runs/recent?limit=20`
- `GET /api/v2/runs/<run_id>`
- `GET /api/v2/platform/info`

### Extension Lookup Examples

```bash
curl -X POST http://localhost:5000/api/v2/lookup/domain \
  -H "Content-Type: application/json" \
  -d '{"value":"example.com"}'
```

```bash
curl -X POST http://localhost:5000/api/v2/lookup/email \
  -H "Content-Type: application/json" \
  -d '{"value":"user@example.com"}'
```

```bash
curl -X POST http://localhost:5000/api/v2/lookup/url \
  -H "Content-Type: application/json" \
  -d '{"value":"https://example.com/login"}'
```

```bash
curl -X POST http://localhost:5000/api/v2/lookup/file-hash \
  -H "Content-Type: application/json" \
  -d '{"value":"d41d8cd98f00b204e9800998ecf8427e"}'
```

### Generic Lookup Example

```bash
curl -X POST http://localhost:5000/api/v2/lookup \
  -H "Content-Type: application/json" \
  -d '{"type":"domain","value":"example.com"}'
```

### Batch Lookup Example

```bash
curl -X POST http://localhost:5000/api/v2/lookup/batch \
  -H "Content-Type: application/json" \
  -d '{
    "items": [
      {"type": "domain", "value": "example.com"},
      {"type": "url", "value": "https://example.com/login"},
      {"type": "hash", "value": "d41d8cd98f00b204e9800998ecf8427e"}
    ]
  }'
```
