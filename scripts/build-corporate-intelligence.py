#!/usr/bin/env python3
"""Build a local, reviewed corporate seed set and optional tiny triage model.

No network calls, no user DNS telemetry, no automatic promotion from RDAP or ML.
Input JSON is documented in docs/corporate-intelligence.md.
"""
import argparse
import ipaddress
import json
import math
import re
from pathlib import Path


def canonical_host(value):
    value = value.removesuffix(".").lower()
    if len(value) > 253 or "." not in value or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.split(".")
    ):
        raise ValueError("invalid hostname: " + value)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("IP literal is not a hostname")


def features(row):
    name = canonical_host(row["domain"])
    aliases = sorted(set(map(canonical_host, row.get("aliases", []))))
    ips = set(map(ipaddress.ip_address, row.get("ips", [])))
    return [
        len(name) / 253,
        min(1, len(name.split(".")) / 10),
        sum(c.isdigit() for c in name) / len(name),
        int(name.endswith(".cn")),
        min(1, len(aliases) / 8),
        min(1, len(ips) / 8),
        sum(ip.version == 6 for ip in ips) / max(1, len(ips)),
        int(any(a.endswith(".cn") for a in aliases)),
    ]


def sigmoid(z):
    return 1 / (1 + math.exp(-max(-16, min(16, z))))


def train(rows):
    # Independent reviewed labels only. Group weighting reduces dominance by
    # organizations with many related names; unknowns never become negatives.
    if not rows:
        return None
    groups = {}
    for row in rows:
        if row.get("label") not in (0, 1) or not row.get("source") or not row.get("group"):
            raise ValueError("training rows require reviewed binary labels, source and group")
        groups.setdefault(row["group"], []).append(row)
    if len(groups) < 4 or {row["label"] for row in rows} != {0, 1}:
        raise ValueError("need at least four independent groups and both classes")
    weights = [0.0] * 8
    bias = 0.0
    samples = [(features(row), row["label"], 1 / len(group))
               for group in groups.values() for row in group]
    for _ in range(300):
        grad = [0.0] * 8
        db = 0.0
        for x, y, importance in samples:
            error = (sigmoid(bias + sum(w * v for w, v in zip(weights, x))) - y) * importance
            db += error
            for j in range(8):
                grad[j] += error * x[j]
        bias -= 0.2 * db / len(groups)
        weights = [w - 0.2 * (g / len(groups) + 0.01 * w)
                   for w, g in zip(weights, grad)]
    return {"weights": weights, "bias": bias}


def build(data):
    entities = {}
    for entity in data["entities"]:
        if entity["id"] in entities or not entity.get("source"):
            raise ValueError("duplicate entity or missing registry source")
        entities[entity["id"]] = entity
    # Edges point from controller to controlled entity. Require explicit reviewed
    # control evidence; minority stakes and shared vendors are not control.
    linked = {key for key, entity in entities.items() if entity["jurisdiction"] == "CN"}
    edges = []
    for edge in data.get("control", []):
        if not edge.get("source") or edge["parent"] not in entities or edge["child"] not in entities:
            raise ValueError("unverified or dangling corporate edge")
        edges.append((edge["parent"], edge["child"]))
    while True:
        expanded = linked | {child for parent, child in edges if parent in linked}
        if expanded == linked:
            break
        linked = expanded
    result = {"domains": [], "cnames": [], "nameservers": [], "prefixes": [],
              "asn_prefixes": {}, "active_dns": bool(data.get("active_dns", False)),
              "bundled_seeds": bool(data.get("bundled_seeds", False)),
              "asns": [], "infer_root_from_subdomain": bool(data.get("infer_root_from_subdomain", False))}
    for resource in data.get("resources", []):
        if resource["entity"] not in entities or not resource.get("source"):
            raise ValueError("resource needs an entity and reviewed evidence")
        if resource["entity"] not in linked:
            continue
        kind = resource["kind"]
        value = resource["value"]
        if kind in ("domains", "cnames", "nameservers"):
            result[kind].append(canonical_host(value))
        elif kind == "asns":
            asn = int(value)
            if not 0 < asn <= 4294967295:
                raise ValueError("invalid ASN")
            result[kind].append(asn)
        elif kind in ("prefixes", "asn_prefixes"):
            network = ipaddress.ip_network(value, strict=True)
            if network.prefixlen == 0:
                raise ValueError("default route cannot be a verified prefix")
            if kind == "prefixes":
                result[kind].append(str(network))
            else:
                asn = int(resource["asn"])
                if not 0 < asn <= 4294967295:
                    raise ValueError("invalid ASN")
                result[kind].setdefault(str(asn), []).append(str(network))
        else:
            raise ValueError("unsupported resource type")
    for kind in ("domains", "cnames", "nameservers", "prefixes", "asns"):
        result[kind] = sorted(set(result[kind]))
    result["asn_prefixes"] = {asn: sorted(set(prefixes))
                              for asn, prefixes in result["asn_prefixes"].items()}
    model = train(data.get("training", []))
    if model is not None:
        result["model"] = model
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = build(json.loads(args.input.read_text(encoding="utf-8")))
    # Do not silently replace an existing trusted policy.
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2, sort_keys=True, allow_nan=False)
        out.write("\n")


if __name__ == "__main__":
    main()
