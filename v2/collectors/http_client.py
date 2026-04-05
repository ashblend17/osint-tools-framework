from __future__ import annotations

from typing import Any, Dict, Optional

import requests


def safe_get_json(
    url: str,
    *,
    timeout: int,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any] | list[Any] | None:
    try:
        response = requests.get(url, timeout=timeout, headers=headers or {}, params=params or {})
        if response.status_code != 200:
            return None
        return response.json()
    except Exception:
        return None
