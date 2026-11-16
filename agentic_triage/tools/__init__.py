"""Non-oracle grounding tools for the agentic BGP triage agent (Phase 2).

Each tool provides two explicit data-source modes:
``use_live=True`` queries live public network endpoints (failing explicitly
when unreachable or malformed without silent local downgrade), while
``use_live=False`` performs deterministic local dataset evaluation against
standalone, unlabeled benchmark artifacts and real CAIDA relationship data:

  * :mod:`agentic_triage.tools.rpki_tool`          -> ``RPKIValidationFact``
  * :mod:`agentic_triage.tools.peeringdb_tool`     -> ``PeeringDBFact``
  * :mod:`agentic_triage.tools.looking_glass_tool` -> ``LookingGlassFact``
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import socket
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_REPO_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_BENCHMARK_DIR: Path = _REPO_ROOT / "benchmarks" / "routellm_232"
DEFAULT_CAIDA_PATH: Path = (
    _REPO_ROOT / "benchmarks" / "data" / "20261101.as-rel2.txt.bz2"
)


def validate_noise_rate(rate: float, name: str = "noise_rate") -> float:
    """Validate that a noise/dropout probability lies in ``[0.0, 1.0]``."""
    val = float(rate)
    if not 0.0 <= val <= 1.0:
        raise ValueError(f"{name} must be in [0.0, 1.0], got {rate!r}")
    return val


def deterministic_rng(
    noise_seed: int | None,
    namespace: str,
    *parts: object,
) -> random.Random:
    """Derive a repeatable, query-order-independent RNG from seed and key parts."""
    effective_seed = 0 if noise_seed is None else int(noise_seed)
    payload = "|".join([str(effective_seed), namespace, *(str(p) for p in parts)])
    digest = hashlib.sha256(payload.encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))


def is_subnet_of(child: IPNetwork, parent: IPNetwork) -> bool:
    """Type-narrowed ``child.subnet_of(parent)`` across IPv4 and IPv6 networks."""
    if isinstance(child, ipaddress.IPv4Network) and isinstance(
        parent, ipaddress.IPv4Network
    ):
        return child.subnet_of(parent)
    if isinstance(child, ipaddress.IPv6Network) and isinstance(
        parent, ipaddress.IPv6Network
    ):
        return child.subnet_of(parent)
    return False


@lru_cache(maxsize=8)
def load_json_cached(path: Path) -> Any:
    """Load and cache a JSON file by resolved path, returning ``None`` if missing."""
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def live_endpoint_reachable(url: str, timeout: float = 2.0) -> bool:
    """Best-effort TCP reachability probe for optional live grounding endpoints."""
    try:
        parsed = httpx.URL(url)
        host = parsed.host
        if not host:
            return False
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:  # noqa: BLE001 - treat any network/parse error as unreachable
        return False


def require_json_dict(value: Any, context: str) -> dict[str, Any]:
    """Return ``value`` as a dict or raise ``RuntimeError`` with ``context``."""
    if isinstance(value, dict):
        return value
    raise RuntimeError(context)


def require_json_list(value: Any, context: str) -> list[Any]:
    """Return ``value`` as a list or raise ``RuntimeError`` with ``context``."""
    if isinstance(value, list):
        return value
    raise RuntimeError(context)


def fetch_live_json(
    url: str,
    *,
    service_name: str,
    params: dict[str, str] | None = None,
    timeout: float = 3.0,
    reachability_fn: Callable[[str, float], bool] = live_endpoint_reachable,
) -> dict[str, Any]:
    """Fetch a JSON object from a live endpoint, raising explicitly on failure."""
    if not reachability_fn(url, timeout):
        raise RuntimeError(f"Live {service_name} endpoint unreachable: {url}")
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(url, params=params, headers={"Accept": "application/json"})
        resp.raise_for_status()
        try:
            payload = resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"Invalid JSON from live {service_name} endpoint: {exc}"
            ) from exc
    return require_json_dict(
        payload, f"Malformed live {service_name} payload: expected JSON object"
    )


from agentic_triage.tools.looking_glass_tool import LookingGlassTool
from agentic_triage.tools.peeringdb_tool import PeeringDBTool
from agentic_triage.tools.rpki_tool import RPKITool

__all__ = [
    "LookingGlassTool",
    "PeeringDBTool",
    "RPKITool",
]
