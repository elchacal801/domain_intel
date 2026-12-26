#!/usr/bin/env python3
"""
discover_new_domains.py

Finds names that imitate a protected brand among domains first seen in the last
day, using the SANS Internet Storm Center new-domain feed (no key needed).

This finds names that attackers really registered, such as
rnyaccount-google.com, which generating typing mistakes with dnstwist does not.
A name alone proves nothing, so the output is a list of leads to check.

Use of the feed requires attribution to SANS and it may not be resold:
https://isc.sans.edu/diary/32452
"""

import argparse
import csv
import gzip
import json
import logging
import os
import re
import sys
from typing import Dict, Iterable, List, Set

import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from discover_offensive_ai import SourceUnavailable, brand_names, imitated_brand
from shared.retry import retry

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

FEED_URL = "https://isc.sans.edu/feeds/domaindata.json.gz"
MIN_FEED_SIZE = 10000
LURE_WORDS = re.compile(
    r"account|airdrop|auth|bonus|claim|help|login|passkey|pay|recover|secure|"
    r"signin|sso|support|update|verif|wallet")
OUTPUT_COLUMNS = ["domain", "brand", "lure_word", "first_seen", "source"]


@retry(max_attempts=3, backoff_base=2.0, exceptions=(requests.RequestException,))
def fetch_feed() -> List[Dict[str, str]]:
    resp = requests.get(FEED_URL, timeout=120, headers={"User-Agent": "DomainIntel-Feeds/1.0"})
    resp.raise_for_status()
    body = resp.content
    if body[:2] == b"\x1f\x8b":
        body = gzip.decompress(body)
    return json.loads(body)


def find_leads(feed: Iterable[Dict[str, str]], targets: Set[str]) -> List[Dict[str, str]]:
    """New names containing a brand as a whole word, likely lures first."""
    brands = brand_names(sorted(targets))
    leads = {}
    for item in feed:
        domain = (item.get("domainname") or "").strip().lower().strip(".")
        brand = imitated_brand(domain, brands, targets) if domain else ""
        if brand:
            lure = LURE_WORDS.search(domain)
            leads[domain] = {"domain": domain, "brand": brand,
                             "lure_word": lure.group() if lure else "",
                             "first_seen": item.get("firstseen") or "",
                             "source": "SANS Internet Storm Center"}
    return sorted(leads.values(), key=lambda r: (not r["lure_word"], r["domain"]))


def run(targets_file: str, output_file: str) -> int:
    try:
        feed = fetch_feed()
    except (requests.RequestException, OSError, ValueError) as e:
        raise SourceUnavailable(f"the feed could not be read ({type(e).__name__}); "
                                "keeping the previous output") from None
    if not isinstance(feed, list) or len(feed) < MIN_FEED_SIZE:
        raise SourceUnavailable("the feed is implausibly small; keeping the previous output")
    with open(targets_file, "r", encoding="utf-8") as f:
        targets = {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}
    leads = find_leads(feed, targets)
    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(leads)
    logger.info("%d new domains checked, %d contain a brand name, %d also a lure word",
                len(feed), len(leads), sum(bool(r["lure_word"]) for r in leads))
    return len(leads)


def main():
    parser = argparse.ArgumentParser(description="Find brand imitations among new domains.")
    parser.add_argument("--targets-file", default="data/targets.txt")
    parser.add_argument("--output", default="data/new_domain_leads.csv")
    args = parser.parse_args()
    try:
        run(args.targets_file, args.output)
    except SourceUnavailable as e:
        logger.error("%s", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
