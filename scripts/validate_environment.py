#!/usr/bin/env python3
"""Quick environment validation for the RouteAegis core pipeline.

Verifies that the Python environment, core project modules, and required
third-party dependencies import cleanly. Exits non-zero on any failure.

Usage:
    .venv/bin/python scripts/validate_environment.py
"""

import sys

REQUIRED_MODULES = [
    # Project modules
    ("core.schema", "project schema (BGPUpdate, AlertEnvelope, ...)"),
    # Core third-party dependencies
    ("pydantic", "pydantic"),
    ("numpy", "numpy"),
    ("scipy", "scipy"),
    ("httpx", "httpx"),
    ("dotenv", "python-dotenv"),
]


def main() -> int:
    print(f"Python {sys.version.split()[0]} @ {sys.executable}")
    failures = 0
    for module_name, description in REQUIRED_MODULES:
        try:
            __import__(module_name)
            print(f"  OK   {module_name:12s} ({description})")
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            failures += 1
            print(f"  FAIL {module_name:12s} ({description}): {exc}")

    # Smoke-check the core schema contract actually works, not just imports.
    if not failures:
        from core.schema import AlertEnvelope

        _ = AlertEnvelope.model_fields
        print("  OK   core.schema.AlertEnvelope instantiable contract")

    if failures:
        print(f"\nEnvironment validation FAILED ({failures} module(s) missing/broken).")
        return 1
    print("\nEnvironment validation PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
