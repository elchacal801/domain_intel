#!/usr/bin/env python3
"""
discover_offensive_ai.py

Looks for our domains, and for lookalikes of the brands we protect, on hosts
that expose an autonomous attack tool (ARTEX, CyberStrikeAI, PentAGI, ...).

Sources:
  - offensive.agency, data by ONYPHE (CC BY 4.0): domains seen on such hosts
  - fareedfauzi/offensive-ai-intel (MIT): domains named in published reports

Only domain names are compared, never IP addresses. These tools are often found
on shared hosting: when this was written, 624 of our domains shared an address
with one, and every match checked was Vercel, Netlify, GitHub Pages or a CDN.

A match means the name was seen on a host exposing the tool. It does not say
who runs it or why, so nothing here is labelled malicious.
"""

import argparse
import csv
import logging
import os
import re
import sys
from typing import Dict, Iterable, List, Set

import requests
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from shared.retry import retry

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

AGENCY_URL = "https://www.offensive.agency"
AGENCY_FIRST_PAGE = "/api/v1/domains?limit=1000"
REPORTS_URL = ("https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/"
               "main/data/iocs.yaml")
MAX_PAGES = 50
MIN_BRAND_LENGTH = 5
# Public hosting whose own name contains a brand.
HOSTING_SUFFIXES = (".github.io",)
OUTPUT_COLUMNS = ["domain", "reason", "brand", "agents", "first_seen", "last_seen", "source"]


class SourceUnavailable(RuntimeError):
    """No source could be read, so "no match" would not mean "clean"."""


@retry(max_attempts=3, backoff_base=2.0, exceptions=(requests.RequestException,))
def _get(url: str) -> requests.Response:
    resp = requests.get(url, timeout=60, headers={"User-Agent": "DomainIntel-Feeds/1.0"})
    resp.raise_for_status()
    return resp


def fetch_agency() -> List[Dict[str, str]]:
    """Every domain offensive.agency currently lists, following its pages."""
    rows, path = [], AGENCY_FIRST_PAGE
    for _ in range(MAX_PAGES):
        page = _get(AGENCY_URL + path).json()
        for d in page["data"]:
            rows.append({
                "domain": d["name"].strip().lower(),
                "agents": ";".join(f"{a}:{level}" for a, level in sorted(d["agents"].items())),
                "first_seen": d.get("first_seen", ""), "last_seen": d.get("last_seen", ""),
                "source": "offensive.agency, data by ONYPHE",
            })
        path = (page.get("meta") or {}).get("next")
        if not path:
            return rows
        if not path.startswith("/api/v1/"):
            raise ValueError("unexpected next page address")
    raise ValueError("too many pages")


def fetch_reports() -> List[Dict[str, str]]:
    """Domains published as indicators in reports on AI-enabled attacks."""
    return [{
        "domain": str(i["indicator"]).strip().lower(), "agents": "",
        "first_seen": str(i.get("date_added", "")), "last_seen": "",
        "source": str(i.get("reference") or "fareedfauzi/offensive-ai-intel"),
    } for i in yaml.safe_load(_get(REPORTS_URL).text) if i.get("type") == "domain"]


def brand_names(targets: Iterable[str]) -> Dict[str, str]:
    """Map each distinctive brand word to its real domain.

    Short names (citi, bmo) are left out: they occur inside ordinary words.
    """
    brands: Dict[str, str] = {}
    for target in targets:
        name = target.split(".")[0]
        if len(name) >= MIN_BRAND_LENGTH:
            brands.setdefault(name, target)
    return brands


def imitated_brand(domain: str, brands: Dict[str, str], targets: Set[str]) -> str:
    """The real domain whose name appears as a whole word in this one, if any."""
    if any(domain == t or domain.endswith("." + t) for t in targets):
        return ""
    for suffix in HOSTING_SUFFIXES:
        domain = domain.removesuffix(suffix)
    words = set(re.split(r"[.-]", domain.rsplit(".", 1)[0]))
    return next((brands[w] for w in sorted(words) if w in brands), "")


def find_matches(rows: Iterable[Dict[str, str]], known: Set[str],
                 targets: Set[str]) -> List[Dict[str, str]]:
    brands = brand_names(sorted(targets))
    out = []
    for row in rows:
        brand = imitated_brand(row["domain"], brands, targets)
        if row["domain"] in known:
            out.append({**row, "reason": "monitored domain", "brand": brand})
        elif brand:
            out.append({**row, "reason": "brand lookalike", "brand": brand})
    return out


def _column(path: str) -> Set[str]:
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        return {(r.get("domain") or "").strip().lower() for r in csv.DictReader(f)} - {""}


def run(input_file: str, targets_file: str, output_file: str) -> int:
    rows, failed = [], []
    for name, fetch in (("offensive.agency", fetch_agency), ("published reports", fetch_reports)):
        try:
            found = fetch()
        except (requests.RequestException, ValueError, KeyError, AttributeError,
                TypeError, yaml.YAMLError) as e:
            logger.error("%s could not be read: %s", name, type(e).__name__)
            found = []
        if not found:
            failed.append(name)
        logger.info("%s: %d domains", name, len(found))
        rows += found
    if not rows:
        raise SourceUnavailable("no source could be read; keeping the previous output")

    with open(targets_file, "r", encoding="utf-8") as f:
        targets = {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}
    matches = find_matches(rows, _column(input_file), targets)
    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(matches)
    logger.info("%d matches written to %s", len(matches), output_file)
    if failed:
        logger.error("Not checked this run: %s", ", ".join(failed))
    return len(matches)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("--input", default="data/pipeline_input.csv")
    parser.add_argument("--targets-file", default="data/targets.txt")
    parser.add_argument("--output", default="data/offensive_ai_matches.csv")
    args = parser.parse_args()
    try:
        run(args.input, args.targets_file, args.output)
    except SourceUnavailable as e:
        logger.error("%s", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
