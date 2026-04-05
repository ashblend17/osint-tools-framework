from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


DEFAULT_IOC_TOOL_MAP: Dict[str, Tuple[str, ...]] = {
    "ipv4": ("ipinfo", "abuseipdb", "virustotal"),
    "domain": ("whois", "crtsh", "virustotal"),
    "url": ("urlscan",),
    "email": ("emailrep",),
    "hash": ("virustotal",),
}


def _parse_ioc_tool_map(raw: str | None) -> Dict[str, Tuple[str, ...]]:
    if not raw:
        return {key: tuple(value) for key, value in DEFAULT_IOC_TOOL_MAP.items()}

    try:
        loaded = json.loads(raw)
    except Exception:
        return {key: tuple(value) for key, value in DEFAULT_IOC_TOOL_MAP.items()}

    if not isinstance(loaded, dict):
        return {key: tuple(value) for key, value in DEFAULT_IOC_TOOL_MAP.items()}

    result = {key: tuple(value) for key, value in DEFAULT_IOC_TOOL_MAP.items()}
    for ioc_type, tools in loaded.items():
        if ioc_type not in result:
            continue
        if not isinstance(tools, list):
            continue

        parsed_tools: List[str] = []
        for tool in tools:
            if isinstance(tool, str) and tool.strip():
                parsed_tools.append(tool.strip().lower())
        result[ioc_type] = tuple(parsed_tools)

    return result


@dataclass(frozen=True)
class Settings:
    db_path: str = os.getenv("V2_DB_PATH", "v2/data/osint_v2.db")
    request_timeout_seconds: int = int(os.getenv("V2_REQUEST_TIMEOUT", "6"))
    alpha: float = float(os.getenv("V2_CONF_ALPHA", "0.7"))
    beta: float = float(os.getenv("V2_CONF_BETA", "0.15"))
    malicious_threshold: float = float(os.getenv("V2_MALICIOUS_THRESHOLD", "0.6"))
    offline_mode: bool = os.getenv("V2_OFFLINE", "0") in {"1", "true", "True"}
    ioc_tool_map: Dict[str, Tuple[str, ...]] = field(
        default_factory=lambda: _parse_ioc_tool_map(os.getenv("V2_IOC_TOOL_MAP"))
    )


DEFAULT_SETTINGS = Settings()
