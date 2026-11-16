"""
Batfish digital-twin topology manager.

Loads the baseline router configuration fixtures (Cisco IOS-XR enterprise
edge, Juniper JunOS tier-2 transit), identifies the active vendor formats,
validates their structural integrity, and provides configuration templates
for injecting candidate mitigation policies (route-maps, prefix-lists,
community filters) ahead of pre-commit Batfish verification.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

TOPOLOGY_ROOT = Path(__file__).parent
MANIFEST_PATH = TOPOLOGY_ROOT / "manifest.json"

# Minimum structural tokens every fixture must exhibit to be considered a
# syntactically valid router configuration of the declared vendor.
_VENDOR_SIGNATURES: dict[str, list[str]] = {
    "cisco_iosxr": [
        "!! IOS XR",
        "hostname",
        "router bgp",
        "prefix-set",
        "route-policy",
        "end-policy",
        "neighbor",
        "ipv4 address",
    ],
    "cisco_ios": [
        "hostname",
        "router bgp",
        "route-map",
        "prefix-list",
        "neighbor",
        "ip address",
    ],
    "juniper_junos": [
        "system {",
        "protocols {",
        "bgp {",
        "policy-options {",
        "policy-statement",
        "term",
        "route-filter",
        "group",
    ],
}


class TopologyManager:
    """Access layer for the Batfish digital-twin topology fixtures."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root) if root else TOPOLOGY_ROOT
        self._manifest: dict | None = None

    # ------------------------------------------------------------------ #
    # Manifest & configs
    # ------------------------------------------------------------------ #
    def load_manifest(self) -> dict:
        if self._manifest is None:
            with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
                self._manifest = json.load(fh)
        return self._manifest

    def config_path(self, topology_name: str) -> Path:
        topo = self.load_manifest()["topologies"][topology_name]
        return self.root / topo["config_path"]

    def load_config(self, topology_name: str) -> str:
        """Return the raw configuration text of the named topology fixture."""
        path = self.config_path(topology_name)
        if not path.is_file():
            raise FileNotFoundError(f"missing fixture: {path}")
        text = path.read_text(encoding="utf-8")
        if not text.strip():
            raise ValueError(f"empty configuration fixture: {path}")
        return text

    def load_all_configs(self) -> dict[str, str]:
        return {
            name: self.load_config(name) for name in self.load_manifest()["topologies"]
        }

    # ------------------------------------------------------------------ #
    # Vendor identification & validation
    # ------------------------------------------------------------------ #
    def identify_vendor(self, config_text: str) -> str:
        """Detect the active vendor format of a raw configuration.

        JunOS is detected by its brace-delimited hierarchical style; Cisco
        IOS-XR is distinguished from classic IOS by the multi-line
        ``interface ... / unit`` style address lines and IOS-XR-only
        keywords (e.g. ``community-set``).
        """
        if re.search(r"^\s*system\s*\{", config_text, re.MULTILINE):
            return "juniper_junos"
        if (
            re.search(r"^\s*!!\s*IOS\s+XR", config_text, re.MULTILINE)
            or "route-policy" in config_text
            or "prefix-set" in config_text
            or "community-set" in config_text
            or re.search(r"^interface\s+\w+\d", config_text, re.MULTILINE)
        ):
            return "cisco_iosxr"
        if "router bgp" in config_text:
            return "cisco_ios"
        raise ValueError("unrecognized configuration vendor format")

    def validate_config(self, topology_name: str) -> list[str]:
        """Structural validation of a fixture against its declared vendor.

        Returns the list of signature tokens that are *missing* (empty list
        == valid). Raises ``ValueError`` when the detected vendor disagrees
        with the manifest declaration.
        """
        manifest = self.load_manifest()
        declared = manifest["topologies"][topology_name]["vendor"]
        text = self.load_config(topology_name)
        detected = self.identify_vendor(text)
        if detected != declared:
            raise ValueError(
                f"vendor mismatch for {topology_name}: manifest={declared}, detected={detected}"
            )
        missing = [tok for tok in _VENDOR_SIGNATURES[declared] if tok not in text]
        return missing

    def validate_all(self) -> dict[str, list[str]]:
        return {
            name: self.validate_config(name)
            for name in self.load_manifest()["topologies"]
        }

    # ------------------------------------------------------------------ #
    # Mitigation-injection templates
    # ------------------------------------------------------------------ #
    def mitigation_template(
        self,
        vendor: str,
        policy_type: str,
        intended_action: str,
        prefix: str,
        rogue_as: int | None = None,
    ) -> str:
        """Render a vendor-compliant configuration template for mitigation
        injection into the digital twin (to be verified by Batfish)."""
        if vendor == "cisco_iosxr":
            if policy_type == "prefix_list":
                return (
                    f"prefix-list PL-MITIGATE-001 deny {prefix}\n"
                    f"route-map RM-OUT-ISP1\n"
                    f" deny 5\n"
                    f"  match address ipv4 prefix-list PL-MITIGATE-001\n"
                )
            if policy_type == "route_map":
                return (
                    "route-map RM-QUARANTINE-001\n"
                    f" description quarantine {prefix}\n"
                    f" deny 10\n"
                    f"  match address ipv4 prefix-list PL-QUARANTINE\n"
                    f"  match as-path AS-PATH-ROGUE-{rogue_as or 'X'}\n"
                    " permit 100\n"
                )
            if policy_type == "community_filter":
                return (
                    f"community-set CS-ROGUE-{rogue_as or 'X'}\n"
                    f"  65001:66{rogue_as or 0:03d}\n"
                    "route-map RM-QUARANTINE-001\n"
                    " deny 20\n"
                    f"  match community CS-ROGUE-{rogue_as or 'X'}\n"
                )
        elif vendor == "juniper_junos":
            if policy_type == "prefix_list":
                return (
                    "policy-options {\n"
                    "  route-filter-list RF-MITIGATE-001 {\n"
                    f"    {prefix} exact;\n"
                    "  }\n"
                    "  policy-statement IMPORT-TRANSIT {\n"
                    "    term deny-rogue-prefix {\n"
                    "      from {\n"
                    "        route-filter-list RF-MITIGATE-001;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "  }\n"
                    "}"
                )
            if policy_type == "route_map":
                return (
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term as-path-rogue {\n"
                    "      from {\n"
                    f'        as-path path-regexp "^{rogue_as or 0}";\n'
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "  }\n"
                    "}"
                )
            if policy_type == "community_filter":
                return (
                    "policy-options {\n"
                    "  community ROGUE-660 members 65100:660;\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term community-rogue {\n"
                    "      from {\n"
                    "        community ROGUE-660;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "  }\n"
                    "}"
                )
        elif vendor == "cisco_ios":
            if policy_type == "prefix_list":
                return (
                    f"ip prefix-list PL-MITIGATE-001 deny {prefix}\n"
                    "route-map RM-OUT-001 deny 5\n"
                    " match ip address prefix-list PL-MITIGATE-001\n"
                )
            if policy_type == "route_map":
                return (
                    "route-map RM-QUARANTINE-001 deny 10\n"
                    " match as-path AS-PATH-ROGUE\n"
                    "route-map RM-QUARANTINE-001 permit 100\n"
                )
            if policy_type == "community_filter":
                return (
                    f"ip community-list std 200 deny 65001:66{rogue_as or 0:03d}\n"
                    "route-map RM-QUARANTINE-001 deny 20\n"
                    " match community 200\n"
                )
        raise ValueError(
            f"unsupported vendor/policy combination: {vendor}/{policy_type}"
        )

    def legit_prefix_sets(self) -> dict[str, list[str]]:
        """The legitimate prefix sets used by the Batfish invariants."""
        return self.load_manifest()["legitimate_prefix_sets"]


if __name__ == "__main__":
    tm = TopologyManager()
    print("manifest:", list(tm.load_manifest()["topologies"]))
    for name, missing in tm.validate_all().items():
        print(f"{name}: {'OK' if not missing else 'MISSING ' + str(missing)}")
    print(
        tm.mitigation_template(
            "juniper_junos", "route_map", "drop", "203.0.113.0/24", 39326
        )
    )
