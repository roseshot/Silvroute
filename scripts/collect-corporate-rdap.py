#!/usr/bin/env python3
"""Collect public RDAP evidence for explicitly supplied research targets.

This offline review utility never reads the client's journal or writes trusted
seeds. Registrant country, ASN, and allocation metadata are only evidence;
an analyst must verify the operator and applicable prefix before promotion.
"""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import time
from urllib.parse import quote, urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener

BOOTSTRAP = "https://data.iana.org/rdap/"
MAX_BYTES = 8 * 1024 * 1024


class HttpsOnly(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise ValueError("refusing non-HTTPS RDAP redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    if urlsplit(url).scheme != "https":
        raise ValueError("RDAP requires HTTPS")
    request = Request(url, headers={"Accept": "application/rdap+json, application/json",
                                    "User-Agent": "shadowTUN-corporate-review/1"})
    with build_opener(HttpsOnly()).open(request, timeout=15) as response:
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("RDAP response too large")
        return json.loads(raw), response.geturl()


def parse_target(value):
    if re.fullmatch(r"AS[0-9]+", value, re.IGNORECASE):
        number = int(value[2:])
        if not 0 < number <= 4294967295:
            raise ValueError("invalid ASN")
        return "asn", "autnum", number
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        name = value.removesuffix(".").lower()
        if len(name) > 253 or "." not in name or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in name.split(".")
        ):
            raise ValueError("invalid target; use an IP, AS<number>, or registered domain")
        return "dns", "domain", name
    if not address.is_global:
        raise ValueError("only public IP addresses are accepted")
    return "ipv" + str(address.version), "ip", address


def choose_service(services, kind, target):
    matches = []
    for keys, urls in services:
        https = [url for url in urls if urlsplit(url).scheme == "https"]
        if not https:
            continue
        for key in keys:
            if kind.startswith("ipv"):
                network = ipaddress.ip_network(key, strict=False)
                if target not in network:
                    continue
                rank = network.prefixlen
            elif kind == "asn":
                start, _, end = key.partition("-")
                lo, hi = int(start), int(end or start)
                if not lo <= target <= hi:
                    continue
                rank = -(hi - lo)
            else:
                suffix = key.lower().strip(".")
                if target != suffix and not target.endswith("." + suffix):
                    continue
                rank = len(suffix)
            matches.append((rank, https[0]))
    if not matches:
        raise ValueError("no HTTPS RDAP service in IANA bootstrap")
    return max(matches)[1].rstrip("/") + "/"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()
    if len(args.targets) > 100:
        parser.error("maximum 100 manually supplied targets per run")
    bootstrap = {}
    with args.output.open("x", encoding="utf-8") as out:
        for raw in args.targets:
            event = {"target": raw, "retrieved_at": datetime.now(timezone.utc).isoformat(),
                     "review_status": "unreviewed"}
            try:
                kind, path, target = parse_target(raw)
                if kind not in bootstrap:
                    bootstrap[kind] = fetch(BOOTSTRAP + kind + ".json")[0]["services"]
                base = choose_service(bootstrap[kind], kind, target)
                url = base + path + "/" + quote(str(target), safe=":")
                document, final = fetch(url)
                event.update({"source": final, "rdap": document})
            except (OSError, ValueError, KeyError) as error:
                event["error"] = str(error)
            out.write(json.dumps(event, ensure_ascii=True, allow_nan=False) + "\n")
            out.flush()
            time.sleep(2)


if __name__ == "__main__":
    main()
