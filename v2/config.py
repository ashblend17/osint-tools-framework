from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = os.getenv("V2_DB_PATH", "v2/data/osint_v2.db")
    request_timeout_seconds: int = int(os.getenv("V2_REQUEST_TIMEOUT", "6"))
    alpha: float = float(os.getenv("V2_CONF_ALPHA", "0.7"))
    beta: float = float(os.getenv("V2_CONF_BETA", "0.15"))
    malicious_threshold: float = float(os.getenv("V2_MALICIOUS_THRESHOLD", "0.6"))
    offline_mode: bool = os.getenv("V2_OFFLINE", "0") in {"1", "true", "True"}


DEFAULT_SETTINGS = Settings()
