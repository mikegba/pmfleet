"""pmfleet — Tri-OS (Windows, Linux, macOS) Fleet Good-Minute SLO & Blast-Radius Control Tower."""

__version__ = "0.4.0"

from .apfs_utils import deduplicate_apfs_mounts, filter_and_deduplicate_darwin_mounts
from .attribution_engine import (
    attribute_cohort_common_factors,
    compute_sibling_robust_zscores,
    correlate_cross_layer_infrastructure,
    correlate_directional_tcp_topology,
)
from .culprit_store import CulpritStore, default_culprit_db_path
from .fleet_collector import FLEET_METRIC_CATALOG, FleetTelemetryCollector
from .registry import FleetRegistry, HostInventoryRecord
from .sketches import CohortBitmapIndex, TDigest

__all__ = [
    "CohortBitmapIndex",
    "CulpritStore",
    "FLEET_METRIC_CATALOG",
    "FleetRegistry",
    "FleetTelemetryCollector",
    "HostInventoryRecord",
    "TDigest",
    "attribute_cohort_common_factors",
    "compute_sibling_robust_zscores",
    "correlate_cross_layer_infrastructure",
    "correlate_directional_tcp_topology",
    "deduplicate_apfs_mounts",
    "default_culprit_db_path",
    "filter_and_deduplicate_darwin_mounts",
]
