"""Zero-dependency streaming quantile sketches (Merging t-digest + exact quantiles),
compressed Roaring-style cohort bitmaps, and uint64 64-minute SLI bitmask operations for pmfleet.

Designed for 10 to 100,000+ hosts using only the Python 3.12+ standard library.
"""

from __future__ import annotations

import bisect
import math
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

MASK_64 = (1 << 64) - 1


@dataclass(slots=True)
class Centroid:
    """A single weighted centroid in a merging t-digest."""

    mean: float
    weight: float


class TDigest:
    """Pure-Python merging t-digest (Dunning & Ertl k_1 arcsin scale function).

    Provides associative, bounded-memory quantile estimation (P50, P95, P99, Max)
    across regional relays and 100,000-host cohorts while using exact sorting
    when total weight <= exact_threshold.
    """

    def __init__(self, compression: float = 100.0, exact_threshold: int = 256) -> None:
        self.compression = max(20.0, float(compression))
        self.exact_threshold = exact_threshold
        self.centroids: List[Centroid] = []
        self.total_weight: float = 0.0
        self.min_val: float = math.inf
        self.max_val: float = -math.inf
        self._buffer: List[ Tuple[float, float] ] = []

    def add(self, value: float, weight: float = 1.0) -> None:
        if value is None or math.isnan(value) or math.isinf(value) or weight <= 0:
            return
        v = float(value)
        w = float(weight)
        if v < self.min_val:
            self.min_val = v
        if v > self.max_val:
            self.max_val = v
        self._buffer.append((v, w))
        if len(self._buffer) >= max(512, int(self.compression * 5)):
            self.compress()

    def update(self, values: Iterable[Optional[float]]) -> None:
        for v in values:
            if v is not None:
                self.add(v, 1.0)

    def merge(self, other: "TDigest") -> None:
        other.compress()
        if other.total_weight <= 0:
            return
        if other.min_val < self.min_val:
            self.min_val = other.min_val
        if other.max_val > self.max_val:
            self.max_val = other.max_val
        for c in other.centroids:
            self._buffer.append((c.mean, c.weight))
        if len(self._buffer) >= max(256, int(self.compression * 3)):
            self.compress()

    def _k_scale(self, q: float) -> float:
        q_clamped = max(0.0, min(1.0, q))
        return (self.compression / (2.0 * math.pi)) * math.asin(2.0 * q_clamped - 1.0)

    def _k_inv(self, k: float) -> float:
        x = max(-math.pi / 2.0, min(math.pi / 2.0, (2.0 * math.pi * k) / self.compression))
        return (math.sin(x) + 1.0) / 2.0

    def compress(self) -> None:
        if not self._buffer:
            return
        items: List[Tuple[float, float]] = [(c.mean, c.weight) for c in self.centroids]
        items.extend(self._buffer)
        self._buffer.clear()
        items.sort(key=lambda x: x[0])

        total_w = sum(w for _, w in items)
        self.total_weight = total_w
        if total_w <= 0:
            self.centroids.clear()
            return

        # Keep exact points if count is below exact_threshold
        if len(items) <= self.exact_threshold:
            self.centroids = [Centroid(m, w) for m, w in items]
            return

        merged: List[Centroid] = []
        k_limit = 1.0
        q_limit_weight = total_w * self._k_inv(self._k_scale(0.0) + k_limit)
        cur_mean, cur_weight = items[0]
        weight_so_far = cur_weight

        for mean, w in items[1:]:
            proposed = weight_so_far + w
            if proposed <= q_limit_weight:
                new_w = cur_weight + w
                cur_mean = cur_mean + (mean - cur_mean) * (w / new_w)
                cur_weight = new_w
            else:
                merged.append(Centroid(cur_mean, cur_weight))
                q_so_far = weight_so_far / total_w
                q_limit_weight = total_w * self._k_inv(self._k_scale(q_so_far) + k_limit)
                cur_mean = mean
                cur_weight = w
            weight_so_far = proposed

        merged.append(Centroid(cur_mean, cur_weight))
        self.centroids = merged

    def quantile(self, q: float) -> Optional[float]:
        self.compress()
        if not self.centroids or self.total_weight <= 0:
            return None
        if q <= 0.0:
            return self.min_val
        if q >= 1.0:
            return self.max_val
        if len(self.centroids) == 1:
            return self.centroids[0].mean

        # If all centroids have weight 1 and count <= exact_threshold, use exact linear interpolation
        if len(self.centroids) <= self.exact_threshold and all(c.weight == 1.0 for c in self.centroids):
            n = len(self.centroids)
            pos = q * (n - 1)
            lo = int(math.floor(pos))
            hi = min(n - 1, lo + 1)
            frac = pos - lo
            return self.centroids[lo].mean * (1.0 - frac) + self.centroids[hi].mean * frac

        index = q * self.total_weight
        if index < self.centroids[0].weight / 2.0:
            return self.min_val + (2.0 * index / self.centroids[0].weight) * (
                self.centroids[0].mean - self.min_val
            )

        weight_so_far = 0.0
        for i in range(len(self.centroids) - 1):
            c_left = self.centroids[i]
            c_right = self.centroids[i + 1]
            dw = (c_left.weight + c_right.weight) / 2.0
            if weight_so_far + c_left.weight / 2.0 + dw > index:
                left_unit = weight_so_far + c_left.weight / 2.0
                z1 = index - left_unit
                z2 = left_unit + dw - index
                return (c_left.mean * z2 + c_right.mean * z1) / max(1e-9, z1 + z2)
            weight_so_far += c_left.weight

        last = self.centroids[-1]
        remaining = self.total_weight - index
        if remaining <= last.weight / 2.0:
            return self.max_val - (2.0 * remaining / last.weight) * (self.max_val - last.mean)
        return last.mean

    def summary_percentiles(self, ceiling: Optional[float] = None) -> Dict[str, Optional[float]]:
        """Return canonical {min, p01, p05, p50, p95, p99, max, count, overflow_count}."""
        self.compress()
        if not self.centroids or self.total_weight <= 0:
            return {
                "min": None,
                "p01": None,
                "p05": None,
                "p50": None,
                "p95": None,
                "p99": None,
                "max": None,
                "count": 0,
                "overflow_count": 0,
            }
        overflow = 0
        if ceiling is not None:
            for c in self.centroids:
                if c.mean > ceiling:
                    overflow += int(round(c.weight))
        return {
            "min": round(self.min_val, 3),
            "p01": round(self.quantile(0.01) or self.min_val, 3),
            "p05": round(self.quantile(0.05) or self.min_val, 3),
            "p50": round(self.quantile(0.50) or self.min_val, 3),
            "p95": round(self.quantile(0.95) or self.max_val, 3),
            "p99": round(self.quantile(0.99) or self.max_val, 3),
            "max": round(self.max_val, 3),
            "count": int(round(self.total_weight)),
            "overflow_count": overflow,
        }

    def to_dict(self) -> Dict[str, object]:
        self.compress()
        return {
            "compression": self.compression,
            "total_weight": self.total_weight,
            "min": None if math.isinf(self.min_val) else self.min_val,
            "max": None if math.isinf(self.max_val) else self.max_val,
            "centroids": [[round(c.mean, 4), round(c.weight, 4)] for c in self.centroids],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "TDigest":
        td = cls(compression=float(data.get("compression", 100.0)))
        min_v = data.get("min")
        max_v = data.get("max")
        if isinstance(min_v, (int, float)):
            td.min_val = float(min_v)
        if isinstance(max_v, (int, float)):
            td.max_val = float(max_v)
        for pair in data.get("centroids", []):  # type: ignore[assignment]
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                td.add(float(pair[0]), float(pair[1]))
        td.compress()
        return td


class CohortBitmapIndex:
    """Fast integer-bitset cohort index (Roaring-style arbitrary-precision Python int bitsets).

    Maps each registered host_id -> dense integer bit position (0..N-1) and each
    dimension tag (`os:windows`, `role:sql-prod`, `az:use1-az2`, `state:bad`) -> bitmask.
    Multi-facet cohort intersections execute via bitwise `&` and `.bit_count()` in microseconds
    even at 100,000 hosts.
    """

    def __init__(self) -> None:
        self._host_to_bit: Dict[str, int] = {}
        self._bit_to_host: List[str] = []
        self._tag_bitmaps: Dict[str, int] = {}
        self._all_mask: int = 0

    def assign_host(self, host_id: str, tags: Dict[str, str]) -> int:
        bit_idx = self._host_to_bit.get(host_id)
        if bit_idx is None:
            bit_idx = len(self._bit_to_host)
            self._host_to_bit[host_id] = bit_idx
            self._bit_to_host.append(host_id)
        bit_mask = 1 << bit_idx
        self._all_mask |= bit_mask

        # Clear old tag memberships for this host bit if re-indexed
        inv_mask = ~bit_mask
        for k in list(self._tag_bitmaps.keys()):
            self._tag_bitmaps[k] &= inv_mask

        for dim, val in tags.items():
            if val:
                key = f"{dim}:{val}"
                self._tag_bitmaps[key] = self._tag_bitmaps.get(key, 0) | bit_mask
        return bit_idx

    def set_dynamic_tag(self, host_id: str, dim: str, val: str, all_values_in_dim: Sequence[str]) -> None:
        self.set_dynamic_tags(host_id, dim, [val], all_values_in_dim)

    def set_dynamic_tags(self, host_id: str, dim: str, vals: Sequence[str], all_values_in_dim: Sequence[str]) -> None:
        bit_idx = self._host_to_bit.get(host_id)
        if bit_idx is None:
            return
        bit_mask = 1 << bit_idx
        inv_mask = ~bit_mask
        for v in all_values_in_dim:
            k = f"{dim}:{v}"
            if k in self._tag_bitmaps:
                self._tag_bitmaps[k] &= inv_mask
        for val in vals:
            if val:
                target_key = f"{dim}:{val}"
                self._tag_bitmaps[target_key] = self._tag_bitmaps.get(target_key, 0) | bit_mask

    def query_bitmap(self, filters: Optional[Dict[str, str]] = None) -> int:
        mask = self._all_mask
        if not filters:
            return mask
        for dim, val in filters.items():
            if not val or val.lower() == "all":
                continue
            key = f"{dim}:{val}"
            mask &= self._tag_bitmaps.get(key, 0)
            if mask == 0:
                return 0
        return mask

    def bitmap_to_hosts(self, mask: int) -> List[str]:
        hosts: List[str] = []
        m = mask
        while m:
            lsb = m & -m
            idx = lsb.bit_length() - 1
            if 0 <= idx < len(self._bit_to_host):
                hosts.append(self._bit_to_host[idx])
            m ^= lsb
        return hosts

    def count_tag(self, dim: str, val: str, base_mask: Optional[int] = None) -> int:
        m = self._tag_bitmaps.get(f"{dim}:{val}", 0)
        if base_mask is not None:
            m &= base_mask
        return m.bit_count()


def push_minute_bit(bitmap_64m: int, is_flag_set: bool) -> int:
    """Shift a 64-minute uint64 bitmask left by 1 and set bit 0 (most recent minute)."""
    return ((bitmap_64m << 1) | (1 if is_flag_set else 0)) & MASK_64


def popcnt_64(bitmap_64m: int, window_minutes: int = 60) -> int:
    """Count set bits within the most recent `window_minutes` (up to 64)."""
    w = max(1, min(64, int(window_minutes)))
    mask = (1 << w) - 1
    return (bitmap_64m & mask).bit_count()


def classify_distribution_shape(p50: Optional[float], p99: Optional[float], baseline_p50: float, threshold: float) -> str:
    """Implement Contract F7: Disambiguate SYSTEMIC SHIFT vs. TAIL OUTLIER SKEW vs. NOMINAL."""
    if p50 is None or p99 is None:
        return "UNKNOWN"
    if p99 < threshold * 0.6:
        return "NOMINAL"
    if p50 >= max(baseline_p50 * 1.8, threshold * 0.45):
        return "SYSTEMIC SHIFT"
    if p99 >= threshold * 0.75 and p99 >= max(p50 * 3.0, threshold * 0.5):
        return "TAIL OUTLIER SKEW"
    return "ELEVATED COHORT"
