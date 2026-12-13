"""VLAN segmentation policy, netns management, placement, and reachability checks."""

from aegis.segmentation.checker import (
    SegmentationChecker,
    check_placement,
    evaluate_icmp_probe,
    evaluate_tcp_probe,
    resolve_targets,
)
from aegis.segmentation.netns import (
    NetnsError,
    setup_all,
    setup_zone,
    teardown_all,
    teardown_zone,
    zone_netns_status,
)
from aegis.segmentation.policy import (
    PlacementRule,
    PolicyError,
    ReachabilityRule,
    SegmentationPolicy,
    TargetSelector,
    allowed_zones_for,
    load_policy,
    parse_policy,
)

__all__ = [
    "NetnsError",
    "PlacementRule",
    "PolicyError",
    "ReachabilityRule",
    "SegmentationChecker",
    "SegmentationPolicy",
    "TargetSelector",
    "allowed_zones_for",
    "check_placement",
    "evaluate_icmp_probe",
    "evaluate_tcp_probe",
    "load_policy",
    "parse_policy",
    "resolve_targets",
    "setup_all",
    "setup_zone",
    "teardown_all",
    "teardown_zone",
    "zone_netns_status",
]
