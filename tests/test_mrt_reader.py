"""Tests for streaming MRT BGP4MP decoding and CAIDA AS-relationship parsing."""

from __future__ import annotations

import gzip
import random
import socket
import struct
import time
from pathlib import Path

import mrtparse
import pytest

from cnet_engine.embeddings.gao_rexford import validate_valley_free
from cnet_engine.telemetry import (
    CAIDARelationships,
    collapse_consecutive_prepends,
    has_non_contiguous_loop,
    stream_mrt_updates,
)

CAIDA_FILE = Path("benchmarks/data/20261101.as-rel2.txt.bz2")
MRT_2021_FILE = Path("benchmarks/data/updates.20211101.0000.gz")


def _encode_prefix_v4(cidr: str) -> bytes:
    ip_str, plen_str = cidr.split("/")
    plen = int(plen_str)
    n_octets = (plen + 7) // 8
    raw = socket.inet_pton(socket.AF_INET, ip_str)
    return bytes([plen]) + raw[:n_octets]


def _build_synthetic_mrt_2byte_with_as4(path: Path) -> None:
    """Construct a gzipped BGP4MP MESSAGE (subtype=1) record carrying AS4_PATH."""
    # 2-byte AS_PATH: AS_SEQUENCE [174, 23456, 23456] (where 23456 = AS_TRANS)
    as2_val = struct.pack("!BBHHH", 2, 3, 174, 23456, 23456)
    attr_as_path = struct.pack("!BBB", 0x40, 2, len(as2_val)) + as2_val

    # 4-byte AS4_PATH: AS_SEQUENCE [209400, 396982]
    as4_val = struct.pack("!BBII", 2, 2, 209400, 396982)
    attr_as4_path = struct.pack("!BBB", 0xC0, 17, len(as4_val)) + as4_val

    # STANDARD COMMUNITY: 174:100
    comm_val = struct.pack("!HH", 174, 100)
    attr_comm = struct.pack("!BBB", 0xC0, 8, len(comm_val)) + comm_val

    attrs = attr_as_path + attr_as4_path + attr_comm
    nlri = _encode_prefix_v4("198.51.100.0/24")
    withdrawn = _encode_prefix_v4("203.0.113.0/24")

    bgp_body = (
        struct.pack("!H", len(withdrawn))
        + withdrawn
        + struct.pack("!H", len(attrs))
        + attrs
        + nlri
    )
    bgp_msg = b"\xff" * 16 + struct.pack("!HB", 19 + len(bgp_body), 2) + bgp_body

    peer_hdr = (
        struct.pack("!HHHH", 174, 65000, 0, 1)
        + socket.inet_pton(socket.AF_INET, "193.0.4.28")
        + socket.inet_pton(socket.AF_INET, "193.0.4.1")
    )
    payload = peer_hdr + bgp_msg
    mrt_hdr = struct.pack("!IHHI", 1700000000, 16, 1, len(payload))
    with gzip.open(path, "wb") as fh:
        fh.write(mrt_hdr + payload)


class TestASPathPrimitives:
    def test_collapse_consecutive_prepends(self) -> None:
        assert collapse_consecutive_prepends([]) == []
        assert collapse_consecutive_prepends([174]) == [174]
        assert collapse_consecutive_prepends([174, 3356, 13335, 13335, 13335]) == [
            174,
            3356,
            13335,
        ]

    def test_has_non_contiguous_loop_discriminates_prepends(self) -> None:
        assert has_non_contiguous_loop([]) is False
        assert has_non_contiguous_loop([174, 3356, 13335, 13335, 13335]) is False
        assert has_non_contiguous_loop([174, 174, 3356, 3356, 13335]) is False
        assert has_non_contiguous_loop([174, 3356, 174, 13335]) is True
        assert has_non_contiguous_loop([174, 3356, 3356, 1299, 174]) is True


class TestCAIDARelationships:
    def test_synthetic_caida_directions_and_degrees(self, tmp_path: Path) -> None:
        rel_file = tmp_path / "toy.as-rel2.txt"
        rel_file.write_text(
            "# comment line\n3356|174|0|bgp\n174|6939|-1|bgp\n6939|64500|-1|bgp\n",
            encoding="utf-8",
        )
        caida = CAIDARelationships.from_file(rel_file)
        assert caida.num_edges == 3
        assert caida.edge_direction(64500, 6939) == "c2p"
        assert caida.edge_direction(6939, 64500) == "p2c"
        assert caida.edge_direction(3356, 174) == "p2p"
        assert caida.edge_direction(174, 3356) == "p2p"
        assert caida.edge_direction(3356, 64500) == "unknown"
        assert caida.providers_of(6939) == frozenset({174})
        assert caida.customers_of(6939) == frozenset({64500})
        assert caida.peers_of(174) == frozenset({3356})
        assert caida.degree(6939) == 2

    def test_real_caida_sampling_invariants(self) -> None:
        if not CAIDA_FILE.exists():
            pytest.skip("CAIDA as-rel2 file not present")
        caida = CAIDARelationships.from_file(CAIDA_FILE)
        assert caida.num_edges > 600_000
        assert caida.num_asns > 70_000

        rng = random.Random(42)
        for _ in range(25):
            vf = caida.sample_valley_free_path(rng)
            rep = validate_valley_free(vf, caida)
            assert rep.is_valley_free and rep.unknown_edges == 0
            assert not has_non_contiguous_loop(vf)

        for _ in range(25):
            leak = caida.sample_route_leak_path(rng)
            rep = validate_valley_free(leak, caida)
            assert not rep.is_valley_free and rep.valley_count >= 1
            assert rep.unknown_edges == 0
            assert not has_non_contiguous_loop(leak)


class TestMRTReader:
    def test_synthetic_2byte_and_as4_path_merge(self, tmp_path: Path) -> None:
        mrt_gz = tmp_path / "synthetic.gz"
        _build_synthetic_mrt_2byte_with_as4(mrt_gz)

        all_upds = list(
            stream_mrt_updates(mrt_gz, collector="rrc00", include_withdrawals=True)
        )
        assert len(all_upds) == 2
        ann, wd = all_upds[0], all_upds[1]
        assert ann.update_type == "A"
        assert ann.prefix == "198.51.100.0/24"
        assert ann.as_path == [174, 209400, 396982]
        assert ann.origin_as == 396982
        assert ann.communities == ["174:100"]

        assert wd.update_type == "W"
        assert wd.prefix == "203.0.113.0/24"
        assert wd.as_path == []
        assert wd.origin_as is None

        ann_only = list(stream_mrt_updates(mrt_gz, include_withdrawals=False))
        assert len(ann_only) == 1 and ann_only[0].update_type == "A"

    def test_real_mrt_2021_1000_fast_and_matches_mrtparse(self) -> None:
        if not MRT_2021_FILE.exists():
            pytest.skip("Real MRT 2021 archive not present")
        t0 = time.perf_counter()
        updates = list(
            stream_mrt_updates(MRT_2021_FILE, collector="rrc00", max_updates=1000)
        )
        elapsed = time.perf_counter() - t0
        assert len(updates) == 1000
        assert elapsed < 2.0

        ours_ann = [u for u in updates if u.update_type == "A"][:25]
        mp_ann: list[tuple[str, list[int], int, str]] = []
        for entry in mrtparse.Reader(str(MRT_2021_FILE)):
            data = entry.data
            if 16 in data.get("type", {}):
                bgp = data.get("bgp_message", {})
                if 2 in bgp.get("type", {}):
                    as_path: list[int] = []
                    for attr in bgp.get("path_attributes", []):
                        if 2 in attr.get("type", {}):
                            for seg in attr.get("value", []):
                                as_path.extend(int(x) for x in seg.get("value", []))
                    for nlri in bgp.get("nlri", []):
                        mp_ann.append(
                            (
                                f"{nlri['prefix']}/{nlri['length']}",
                                as_path,
                                int(data["peer_as"]),
                                str(data["peer_ip"]),
                            )
                        )
                        if len(mp_ann) >= 25:
                            break
            if len(mp_ann) >= 25:
                break

        assert len(ours_ann) == 25 and len(mp_ann) == 25
        for upd, ref in zip(ours_ann, mp_ann):
            assert (upd.prefix, upd.as_path, upd.peer_asn, upd.peer_ip) == ref
            if upd.as_path:
                assert upd.origin_as == upd.as_path[-1]
