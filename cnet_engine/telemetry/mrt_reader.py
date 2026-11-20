"""Streaming MRT/RIPE-RIS BGP4MP reader and CAIDA AS-relationship parser.

Implements:
- Streaming chunked decompression via ``gzip.GzipFile`` / ``bz2.BZ2File``
  (records are read individually by MRT length prefix; the decompressed stream
  is never loaded wholly into memory).
- RFC 6396 MRT ``BGP4MP`` (type 16, subtypes 1 & 4) and ``BGP4MP_ET`` (type 17)
  decoding for RFC 4271 ``UPDATE`` messages and RFC 6793 ``AS4_PATH`` merging.
- CAIDA ``as-rel2`` parser exposing directed Gao-Rexford edge semantics
  (``c2p``, ``p2p``, ``p2c``, ``unknown``) and topology path-sampling helpers.
"""

from __future__ import annotations

import bz2
import gzip
import random
import socket
import struct
from collections import defaultdict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import IO, Literal

from core.schema import BGPUpdate

EdgeDirection = Literal["c2p", "p2p", "p2c", "unknown"]
ASTier = Literal["tier1", "transit", "stub"]

_EMPTY_SET: frozenset[int] = frozenset()

_MRT_HEADER_STRUCT = struct.Struct("!IHHI")
_BGP_MARKER = b"\xff" * 16

_MRT_TYPE_BGP4MP = 16
_MRT_TYPE_BGP4MP_ET = 17
_BGP4MP_MESSAGE = 1
_BGP4MP_MESSAGE_AS4 = 4
_BGP_TYPE_UPDATE = 2

_ATTR_AS_PATH = 2
_ATTR_COMMUNITY = 8
_ATTR_MP_REACH_NLRI = 14
_ATTR_MP_UNREACH_NLRI = 15
_ATTR_AS4_PATH = 17

_AS_SET = 1
_AS_SEQUENCE = 2
_AS_TRANS = 23456


def collapse_consecutive_prepends(as_path: Sequence[int]) -> list[int]:
    """Collapse consecutive duplicate ASNs (AS-path prepending) while preserving order."""
    collapsed: list[int] = []
    for asn in as_path:
        if not collapsed or collapsed[-1] != asn:
            collapsed.append(int(asn))
    return collapsed


def has_non_contiguous_loop(as_path: Sequence[int]) -> bool:
    """Return True if *as_path* contains an ASN reappearing after leaving that AS.

    Adjacent repetitions (benign AS-path prepending such as ``[O, O, O]``) are
    collapsed first and therefore return ``False``.
    """
    collapsed = collapse_consecutive_prepends(as_path)
    return len(set(collapsed)) < len(collapsed)


class CAIDARelationships:
    """Directed AS-relationship graph loaded from a CAIDA ``as-rel2`` file.

    CAIDA encodes each relationship row as ``AS1|AS2|rel|source`` where:
    - ``rel == -1``: ``AS1`` is the provider of customer ``AS2`` (``p2c`` from
      ``AS1`` to ``AS2``, ``c2p`` from ``AS2`` to ``AS1``).
    - ``rel == 0``: ``AS1`` and ``AS2`` are settlement-free peers (``p2p``).
    """

    def __init__(
        self,
        providers: dict[int, frozenset[int]],
        customers: dict[int, frozenset[int]],
        peers: dict[int, frozenset[int]],
        num_edges: int = 0,
    ) -> None:
        self._providers = providers
        self._customers = customers
        self._peers = peers
        self._num_edges = num_edges
        all_asns = set(providers) | set(customers) | set(peers)
        self._all_asns: frozenset[int] = frozenset(all_asns)
        # CAIDA topological tier definition (Luckie et al., IMC 2013),
        # exact zero-magic-number partition:
        #   stub:   customers == 0                          (ALWAYS)
        #   tier1:  customers > 0 and providers == 0
        #   transit: providers > 0 and customers > 0
        # (an AS whose provider was missed by CAIDA but has customers is a
        #  Tier-1, not a stub; an isolated zero-degree AS is a stub)
        self._tier1_asns: tuple[int, ...] = tuple(
            sorted(
                asn
                for asn in all_asns
                if customers.get(asn) and not providers.get(asn)
            )
        )
        self._transit_asns: tuple[int, ...] = tuple(
            sorted(asn for asn in all_asns if customers.get(asn) and providers.get(asn))
        )
        self._stub_asns: tuple[int, ...] = tuple(
            sorted(asn for asn in all_asns if not customers.get(asn))
        )

    @classmethod
    def from_file(cls, path: str | Path) -> CAIDARelationships:
        """Stream-parse a CAIDA ``as-rel2`` dataset (plain, ``.bz2``, or ``.gz``)."""
        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(f"CAIDA relationship file not found: {file_path}")

        providers_mut: dict[int, set[int]] = defaultdict(set)
        customers_mut: dict[int, set[int]] = defaultdict(set)
        peers_mut: dict[int, set[int]] = defaultdict(set)
        edge_count = 0

        opener = _open_text_stream(file_path)
        with opener as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                fields = line.split("|")
                if len(fields) < 3:
                    continue
                u = int(fields[0])
                v = int(fields[1])
                rel = fields[2]
                if rel == "-1":
                    customers_mut[u].add(v)
                    providers_mut[v].add(u)
                    edge_count += 1
                elif rel == "0":
                    peers_mut[u].add(v)
                    peers_mut[v].add(u)
                    edge_count += 1

        providers = {asn: frozenset(neigh) for asn, neigh in providers_mut.items()}
        customers = {asn: frozenset(neigh) for asn, neigh in customers_mut.items()}
        peers = {asn: frozenset(neigh) for asn, neigh in peers_mut.items()}
        return cls(
            providers=providers, customers=customers, peers=peers, num_edges=edge_count
        )

    @property
    def num_edges(self) -> int:
        """Total number of parsed CAIDA relationships."""
        return self._num_edges

    @property
    def num_asns(self) -> int:
        """Total number of distinct ASNs appearing in the relationship graph."""
        return len(self._all_asns)

    @property
    def all_asns(self) -> frozenset[int]:
        """All ASNs present in the loaded relationship graph."""
        return self._all_asns

    @property
    def tier1_asns(self) -> tuple[int, ...]:
        """Customer-bearing, provider-free ASNs — topological Tier-1 (settlement-free core)."""
        return self._tier1_asns

    @property
    def transit_asns(self) -> tuple[int, ...]:
        """ASNs with both upstream providers and downstream customers (transit sellers)."""
        return self._transit_asns

    @property
    def stub_asns(self) -> tuple[int, ...]:
        """Edge/stub ASes with zero downstream customers (ALWAYS, even if a provider was missed)."""
        return self._stub_asns

    def edge_direction(self, sender_as: int, receiver_as: int) -> EdgeDirection:
        """Return export direction when *sender_as* announces a route to *receiver_as*."""
        if receiver_as in self._providers.get(sender_as, _EMPTY_SET):
            return "c2p"
        if receiver_as in self._customers.get(sender_as, _EMPTY_SET):
            return "p2c"
        if receiver_as in self._peers.get(sender_as, _EMPTY_SET):
            return "p2p"
        return "unknown"

    def providers_of(self, asn: int) -> frozenset[int]:
        """Return known upstream provider ASNs of *asn*."""
        return self._providers.get(asn, _EMPTY_SET)

    def customers_of(self, asn: int) -> frozenset[int]:
        """Return known downstream customer ASNs of *asn*."""
        return self._customers.get(asn, _EMPTY_SET)

    def peers_of(self, asn: int) -> frozenset[int]:
        """Return known settlement-free peer ASNs of *asn*."""
        return self._peers.get(asn, _EMPTY_SET)

    def degree(self, asn: int) -> int:
        """Return total unique CAIDA neighbor count (providers + customers + peers)."""
        provs = self._providers.get(asn, _EMPTY_SET)
        custs = self._customers.get(asn, _EMPTY_SET)
        prs = self._peers.get(asn, _EMPTY_SET)
        return len(provs | custs | prs)

    def tier_of(self, asn: int) -> ASTier:
        """Classify *asn* into ``tier1``, ``transit``, or ``stub`` from CAIDA topology.

        Exact zero-magic-number rule (Luckie et al., IMC 2013):
        ``customers == 0`` -> ``stub`` (always, even when CAIDA missed the
        provider); ``providers == 0`` with customers -> ``tier1``;
        ``providers > 0`` with customers -> ``transit``.
        """
        custs = self._customers.get(asn, _EMPTY_SET)
        if not custs:
            return "stub"
        if not self._providers.get(asn, _EMPTY_SET):
            return "tier1"
        return "transit"

    def sample_valley_free_path(
        self,
        rng: random.Random,
        *,
        origin_as: int | None = None,
        peer_as: int | None = None,
        min_len: int = 3,
        max_len: int = 6,
    ) -> list[int]:
        """Sample a connected, loop-free, valley-free BGP AS_PATH ``[peer, ..., origin]``.

        Walks uphill (``c2p``) from ``origin_as`` across 1–2 provider hops,
        optionally traverses a single ``p2p`` edge or climbs into Tier-1 transit,
        then descends downhill (``p2c``) toward a vantage peer. Every adjacent hop
        is verified against the CAIDA relationship table with zero valley violations.
        """
        min_len = max(min_len, 2)
        max_len = max(max_len, min_len)

        candidate_origins = (
            [origin_as]
            if origin_as is not None
            else (
                list(self._stub_asns)
                or list(self._transit_asns)
                or list(self._all_asns)
            )
        )
        if not candidate_origins:
            raise ValueError("Cannot sample path from an empty CAIDA graph.")

        for _ in range(400):
            o_asn = (
                origin_as if origin_as is not None else rng.choice(candidate_origins)
            )
            uphill: list[int] = [o_asn]
            used: set[int] = {o_asn}

            # 1) Uphill c2p hops from origin
            cur = o_asn
            up_steps = rng.randint(1, 2)
            for _ in range(up_steps):
                provs = [
                    p for p in self._providers.get(cur, _EMPTY_SET) if p not in used
                ]
                if not provs:
                    break
                nxt = rng.choice(provs)
                uphill.append(nxt)
                used.add(nxt)
                cur = nxt

            # Wait: what if origin has no providers and caller asked for >= 2 hops?
            # Allow a single p2p lateral step from origin if no uphill provider exists.
            lateral_used = False
            if len(uphill) == 1 or rng.random() < 0.65:
                prs = [p for p in self._peers.get(cur, _EMPTY_SET) if p not in used]
                if prs:
                    nxt = rng.choice(prs)
                    uphill.append(nxt)
                    used.add(nxt)
                    cur = nxt
                    lateral_used = True

            # If a target peer_as is requested, check direct p2c or 2-hop p2c closure
            if peer_as is not None:
                if peer_as == cur and min_len <= len(uphill) <= max_len:
                    return list(reversed(uphill))
                if peer_as not in used:
                    if peer_as in self._customers.get(cur, _EMPTY_SET):
                        cand = list(reversed([*uphill, peer_as]))
                        if min_len <= len(cand) <= max_len:
                            return cand
                    # Try 2-hop downhill: cur -> mid (customer) -> peer_as (customer of mid)
                    cur_custs = self._customers.get(cur, _EMPTY_SET)
                    peer_provs = self._providers.get(peer_as, _EMPTY_SET)
                    mids = [
                        m
                        for m in (cur_custs & peer_provs)
                        if m not in used and m != peer_as
                    ]
                    if mids:
                        mid = rng.choice(mids)
                        cand = list(reversed([*uphill, mid, peer_as]))
                        if min_len <= len(cand) <= max_len:
                            return cand
                    if not lateral_used and peer_as in self._peers.get(cur, _EMPTY_SET):
                        cand = list(reversed([*uphill, peer_as]))
                        if min_len <= len(cand) <= max_len:
                            return cand
                continue

            # 2) Optional downhill p2c hops
            target_len = rng.randint(min_len, max_len)
            downhill_steps = max(0, target_len - len(uphill))
            for _ in range(downhill_steps):
                custs = [
                    c for c in self._customers.get(cur, _EMPTY_SET) if c not in used
                ]
                if not custs:
                    break
                nxt = rng.choice(custs)
                uphill.append(nxt)
                used.add(nxt)
                cur = nxt

            path = list(reversed(uphill))
            if min_len <= len(path) <= max_len and not has_non_contiguous_loop(path):
                return path

        raise ValueError(
            "Unable to sample a valley-free path satisfying the constraints."
        )

    def sample_route_leak_path(
        self,
        rng: random.Random,
        *,
        origin_as: int | None = None,
        min_len: int = 4,
        max_len: int = 7,
    ) -> list[int]:
        """Sample a connected RFC 4271 route-leak path preserving ``path[-1] == origin_as``.

        Constructs a route propagating from ``origin_as`` up to a provider ``P1``,
        down into a multi-homed customer ``Leaker`` (``p2c``), and then leaked by
        ``Leaker`` back upward to another provider ``P2`` (``c2p``) or lateral peer
        (``p2p``), creating at least one genuine CAIDA valley violation.
        """
        min_len = max(min_len, 4)
        max_len = max(max_len, min_len)

        candidates = (
            [origin_as]
            if origin_as is not None
            else (list(self._stub_asns) or list(self._transit_asns))
        )
        if not candidates:
            raise ValueError("Cannot sample route-leak path from CAIDA graph.")

        for _ in range(800):
            o_asn = origin_as if origin_as is not None else rng.choice(candidates)
            used: set[int] = {o_asn}
            prop_chain: list[int] = [o_asn]

            # Step 1: Climb 1 or 2 valid c2p (or initial p2p) hops from origin
            cur = o_asn
            up_steps = rng.choice([1, 1, 2])
            for step_idx in range(up_steps):
                up_pool = [
                    p for p in self._providers.get(cur, _EMPTY_SET) if p not in used
                ]
                if not up_pool and step_idx == 0:
                    up_pool = [
                        p for p in self._peers.get(cur, _EMPTY_SET) if p not in used
                    ]
                if not up_pool:
                    break
                nxt = rng.choice(up_pool)
                prop_chain.append(nxt)
                used.add(nxt)
                cur = nxt
            if len(prop_chain) < 2:
                continue

            # Step 2: Traverse p2c (or p2p) into a leaker, then leak uphill/laterally (c2p or p2p)
            p1 = cur
            entered_via_p2p = p1 in self._peers.get(prop_chain[-2], _EMPTY_SET)
            down_or_peer = [
                c for c in self._customers.get(p1, _EMPTY_SET) if c not in used
            ]
            if not entered_via_p2p:
                down_or_peer.extend(
                    p for p in self._peers.get(p1, _EMPTY_SET) if p not in used
                )
            if not down_or_peer:
                continue
            rng.shuffle(down_or_peer)
            leaker: int | None = None
            p2: int | None = None
            for cand_leaker in down_or_peer[:60]:
                leak_targets = [
                    t
                    for t in (
                        self._providers.get(cand_leaker, _EMPTY_SET)
                        | self._peers.get(cand_leaker, _EMPTY_SET)
                    )
                    if t not in used and t != cand_leaker
                ]
                if leak_targets:
                    leaker = cand_leaker
                    p2 = rng.choice(leak_targets)
                    break
            if leaker is None or p2 is None:
                continue

            prop_chain.extend([leaker, p2])
            used.update({leaker, p2})

            # Step 3: optionally propagate further from p2 toward vantage collector
            target_len = rng.randint(min_len, max_len)
            cur = p2
            while len(prop_chain) < target_len:
                ext = [
                    n
                    for n in (
                        self._customers.get(cur, _EMPTY_SET)
                        | self._providers.get(cur, _EMPTY_SET)
                        | self._peers.get(cur, _EMPTY_SET)
                    )
                    if n not in used
                ]
                if not ext:
                    break
                nxt = rng.choice(ext)
                prop_chain.append(nxt)
                used.add(nxt)
                cur = nxt

            path = list(reversed(prop_chain))
            if (
                len(path) >= min_len
                and path[-1] == o_asn
                and not has_non_contiguous_loop(path)
            ):
                return path

        raise ValueError("Unable to construct a CAIDA-connected route-leak path.")


def _open_text_stream(path: Path) -> IO[str]:
    suffix = path.suffix.lower()
    if suffix == ".bz2":
        return bz2.open(path, "rt", encoding="utf-8", errors="replace")
    if suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("rt", encoding="utf-8", errors="replace")


def _open_binary_stream(path: Path) -> gzip.GzipFile | bz2.BZ2File | IO[bytes]:
    suffix = path.suffix.lower()
    if suffix == ".gz":
        return gzip.GzipFile(filename=path, mode="rb")
    if suffix == ".bz2":
        return bz2.BZ2File(filename=path, mode="rb")
    return path.open("rb")


def _read_exact(
    stream: gzip.GzipFile | bz2.BZ2File | IO[bytes],
    n: int,
) -> bytes:
    """Read *n* bytes across buffered chunks without calling ``stream.read()``."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _decode_prefixes(buf: bytes, *, ipv6: bool = False) -> list[str]:
    """Decode BGP length-prefixed IPv4 or IPv6 NLRI / withdrawn entries."""
    prefixes: list[str] = []
    pos = 0
    total = len(buf)
    addr_bytes = 16 if ipv6 else 4
    max_plen = 128 if ipv6 else 32
    family = socket.AF_INET6 if ipv6 else socket.AF_INET

    while pos < total:
        plen = buf[pos]
        pos += 1
        if plen > max_plen:
            break
        n_octets = (plen + 7) // 8
        if pos + n_octets > total:
            break
        raw_addr = buf[pos : pos + n_octets]
        pos += n_octets
        padded = raw_addr + b"\x00" * (addr_bytes - n_octets)
        addr_str = socket.inet_ntop(family, padded)
        prefixes.append(f"{addr_str}/{plen}")
    return prefixes


def _parse_as_path_segments(data: bytes, *, as4: bool) -> tuple[list[int], int]:
    """Parse BGP AS_PATH / AS4_PATH attribute value, returning ``(as_list, hop_count)``."""
    asn_size = 4 if as4 else 2
    asn_fmt = "!I" if as4 else "!H"
    pos = 0
    total = len(data)
    path: list[int] = []
    hop_count = 0

    while pos + 2 <= total:
        seg_type = data[pos]
        seg_len = data[pos + 1]
        pos += 2
        byte_len = seg_len * asn_size
        if pos + byte_len > total:
            break
        asns: list[int] = []
        for idx in range(seg_len):
            offset = pos + idx * asn_size
            (asn_val,) = struct.unpack_from(asn_fmt, data, offset)
            asns.append(int(asn_val))
        pos += byte_len

        if seg_type == _AS_SET:
            # An AS_SET counts as 1 topological hop per RFC 4271/6793; keep lowest representative
            if asns:
                path.append(asns[0])
                hop_count += 1
        elif seg_type == _AS_SEQUENCE:
            path.extend(asns)
            hop_count += len(asns)
        # Confederation segments (types 3, 4) count as 0 external hops per RFC 5065
    return path, hop_count


def _merge_as4_path(as2_path: list[int], as4_path: list[int]) -> list[int]:
    """Merge 2-byte ``AS_PATH`` and 4-byte ``AS4_PATH`` per RFC 6793 §4.2.3."""
    if not as4_path:
        return as2_path
    if len(as2_path) < len(as4_path):
        return as2_path
    keep = len(as2_path) - len(as4_path)
    merged = list(as2_path[:keep]) + list(as4_path)
    # Replace any residual AS_TRANS marker if counts misaligned slightly
    if _AS_TRANS in merged and len(as4_path) == len(as2_path):
        return list(as4_path)
    return merged


def _parse_communities(data: bytes) -> list[str]:
    """Decode RFC 1997 4-byte BGP standard communities."""
    out: list[str] = []
    for offset in range(0, len(data) - (len(data) % 4), 4):
        asn, val = struct.unpack_from("!HH", data, offset)
        out.append(f"{asn}:{val}")
    return out


def _parse_bgp4mp_record(
    mrt_ts: int,
    mrt_type: int,
    mrt_subtype: int,
    payload: bytes,
    *,
    collector: str,
    ipv4_only: bool,
    include_withdrawals: bool,
) -> list[BGPUpdate]:
    """Decode a single BGP4MP / BGP4MP_ET MRT record into zero or more ``BGPUpdate``s."""
    offset = 0
    ts = float(mrt_ts)
    if mrt_type == _MRT_TYPE_BGP4MP_ET:
        if len(payload) < 4:
            return []
        (usec,) = struct.unpack_from("!I", payload, 0)
        ts += usec / 1_000_000.0
        offset = 4
    elif mrt_type != _MRT_TYPE_BGP4MP:
        return []

    if mrt_subtype == _BGP4MP_MESSAGE_AS4:
        as4_peer = True
        if len(payload) - offset < 12:
            return []
        peer_asn, _local_asn, _if_idx, afi = struct.unpack_from(
            "!IIHH", payload, offset
        )
        offset += 12
    elif mrt_subtype == _BGP4MP_MESSAGE:
        as4_peer = False
        if len(payload) - offset < 8:
            return []
        peer_asn, _local_asn, _if_idx, afi = struct.unpack_from(
            "!HHHH", payload, offset
        )
        offset += 8
    else:
        return []

    if afi == 1:
        ip_len = 4
        ip_family = socket.AF_INET
    elif afi == 2:
        ip_len = 16
        ip_family = socket.AF_INET6
    else:
        return []

    if len(payload) - offset < 2 * ip_len + 19:
        return []
    peer_ip = socket.inet_ntop(ip_family, payload[offset : offset + ip_len])
    offset += 2 * ip_len

    # Raw BGP message starts with 16-byte marker, 2-byte length, 1-byte type
    if payload[offset : offset + 16] != _BGP_MARKER:
        return []
    bgp_len, bgp_type = struct.unpack_from("!HB", payload, offset + 16)
    if bgp_type != _BGP_TYPE_UPDATE or bgp_len < 23:
        return []
    bgp_end = min(len(payload), offset + bgp_len)
    pos = offset + 19
    if pos + 2 > bgp_end:
        return []

    (wd_len,) = struct.unpack_from("!H", payload, pos)
    pos += 2
    if pos + wd_len + 2 > bgp_end:
        return []

    withdrawn_v4: list[str] = []
    if include_withdrawals and wd_len > 0:
        withdrawn_v4 = _decode_prefixes(payload[pos : pos + wd_len], ipv6=False)
    pos += wd_len

    (attr_total_len,) = struct.unpack_from("!H", payload, pos)
    pos += 2
    attr_end = min(bgp_end, pos + attr_total_len)

    as_path_primary: list[int] = []
    as4_path: list[int] = []
    communities: list[str] = []
    mp_announced: list[str] = []
    mp_withdrawn: list[str] = []

    while pos + 2 <= attr_end:
        flags = payload[pos]
        attr_code = payload[pos + 1]
        pos += 2
        if flags & 0x10:
            if pos + 2 > attr_end:
                break
            (attr_len,) = struct.unpack_from("!H", payload, pos)
            pos += 2
        else:
            if pos + 1 > attr_end:
                break
            attr_len = payload[pos]
            pos += 1
        if pos + attr_len > attr_end:
            break
        val = payload[pos : pos + attr_len]
        pos += attr_len

        if attr_code == _ATTR_AS_PATH:
            as_path_primary, _ = _parse_as_path_segments(val, as4=as4_peer)
        elif attr_code == _ATTR_AS4_PATH:
            as4_path, _ = _parse_as_path_segments(val, as4=True)
        elif attr_code == _ATTR_COMMUNITY:
            communities = _parse_communities(val)
        elif attr_code == _ATTR_MP_REACH_NLRI and len(val) >= 5:
            mp_afi, _safi, nh_len = struct.unpack_from("!HBB", val, 0)
            nlri_off = 4 + nh_len + 1  # skip AFI, SAFI, nh_len, next_hop, reserved
            if nlri_off <= len(val):
                if mp_afi == 1:
                    mp_announced.extend(_decode_prefixes(val[nlri_off:], ipv6=False))
                elif mp_afi == 2 and not ipv4_only:
                    mp_announced.extend(_decode_prefixes(val[nlri_off:], ipv6=True))
        elif (
            attr_code == _ATTR_MP_UNREACH_NLRI and include_withdrawals and len(val) >= 3
        ):
            mp_afi, _safi = struct.unpack_from("!HB", val, 0)
            if mp_afi == 1:
                mp_withdrawn.extend(_decode_prefixes(val[3:], ipv6=False))
            elif mp_afi == 2 and not ipv4_only:
                mp_withdrawn.extend(_decode_prefixes(val[3:], ipv6=True))

    nlri_v4 = _decode_prefixes(payload[attr_end:bgp_end], ipv6=False)
    announced = nlri_v4 + mp_announced
    withdrawn = withdrawn_v4 + mp_withdrawn

    if as4_path and not as4_peer:
        as_path = _merge_as4_path(as_path_primary, as4_path)
    else:
        as_path = as_path_primary

    updates: list[BGPUpdate] = []
    if announced and as_path:
        origin_as = as_path[-1]
        for pfx in announced:
            updates.append(
                BGPUpdate(
                    timestamp=ts,
                    collector=collector,
                    peer_ip=peer_ip,
                    peer_asn=int(peer_asn),
                    prefix=pfx,
                    as_path=list(as_path),
                    origin_as=origin_as,
                    communities=list(communities),
                    update_type="A",
                )
            )
    elif announced:
        # iBGP / empty AS_PATH announcement fallback (peer_asn as origin only if path empty)
        for pfx in announced:
            updates.append(
                BGPUpdate(
                    timestamp=ts,
                    collector=collector,
                    peer_ip=peer_ip,
                    peer_asn=int(peer_asn),
                    prefix=pfx,
                    as_path=[],
                    origin_as=None,
                    communities=list(communities),
                    update_type="A",
                )
            )

    if include_withdrawals and withdrawn:
        for pfx in withdrawn:
            updates.append(
                BGPUpdate(
                    timestamp=ts,
                    collector=collector,
                    peer_ip=peer_ip,
                    peer_asn=int(peer_asn),
                    prefix=pfx,
                    as_path=[],
                    origin_as=None,
                    communities=[],
                    update_type="W",
                )
            )

    return updates


def stream_mrt_updates(
    path: str | Path,
    *,
    collector: str = "rrc00",
    max_updates: int | None = None,
    ipv4_only: bool = True,
    include_withdrawals: bool = True,
) -> Iterator[BGPUpdate]:
    """Stream ``BGPUpdate`` objects lazily from a gzipped, bzip2, or raw MRT file.

    Uses chunked record-by-record reads (12-byte MRT header followed by the
    exact MRT record body) so multi-hundred-megabyte uncompressed MRT streams
    never materialize in RAM.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"MRT file not found: {file_path}")
    if max_updates is not None and max_updates <= 0:
        return

    emitted = 0
    with _open_binary_stream(file_path) as stream:
        while True:
            hdr = _read_exact(stream, _MRT_HEADER_STRUCT.size)
            if len(hdr) < _MRT_HEADER_STRUCT.size:
                break
            mrt_ts, mrt_type, mrt_subtype, length = _MRT_HEADER_STRUCT.unpack(hdr)
            if length == 0:
                continue
            payload = _read_exact(stream, length)
            if len(payload) < length:
                break
            if mrt_type not in (_MRT_TYPE_BGP4MP, _MRT_TYPE_BGP4MP_ET):
                continue

            updates = _parse_bgp4mp_record(
                mrt_ts,
                mrt_type,
                mrt_subtype,
                payload,
                collector=collector,
                ipv4_only=ipv4_only,
                include_withdrawals=include_withdrawals,
            )
            for upd in updates:
                if ipv4_only and ":" in upd.prefix:
                    continue
                yield upd
                emitted += 1
                if max_updates is not None and emitted >= max_updates:
                    return


__all__ = [
    "ASTier",
    "CAIDARelationships",
    "EdgeDirection",
    "collapse_consecutive_prepends",
    "has_non_contiguous_loop",
    "stream_mrt_updates",
]
