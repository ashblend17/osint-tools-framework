## OSINT Tools Framework

This repository now includes a clean implementation in `v2/`.

### Recommended path

Use the fresh v2 pipeline instead of legacy modules.

### Quick start

```bash
python v2_run.py --text "Check 8.8.8.8 and http://secure-login-bonus-update.live" --offline
```

### What v2 includes

- Modular IoC extraction and per-source OSINT collectors
- Unified normalization and centralized risk scoring
- Adaptive source confidence update based on source agreement
- SQLite storage for runs/results/confidence history
- JSON + STIX 2.1 export
- Small evaluation harness in `v2/eval/benchmark.py`

See `v2/README.md` for architecture and details.
