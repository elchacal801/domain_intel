#!/usr/bin/env python3
"""
enrich_phishtank.py

PhishTank & URLhaus Bulk Feed Matching.
Downloads active phishing and malware feeds, extracts domains from URLs,
and cross-references them against monitored domains.

Also checks three keyless lists of reported phishing domains. CERT Polska's is
reviewed by a national CERT and counts as evidence. PhishDestroy and phishunt
are community or automated lists that include some popular sites, so they are
recorded as context only.

Output columns: domain, phishtank_match, phishtank_url, urlhaus_match,
urlhaus_threat, cert_pl_match, community_reports
"""

import argparse
import csv
import gzip
import io
import json
import logging
import os
import sys
import zipfile

from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from shodan_utils import ShodanCache
from shared.retry import retry

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

# --- Configuration ---

PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv.gz"
# The keyless export ended on 2026-10-21 and now answers 410. The replacement
# carries the free Auth-Key in the path, so this URL must never be logged.
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
CERT_PL = "CERT Polska"
REPORT_LISTS = {
    CERT_PL: "https://hole.cert.pl/domains/v2/domains.txt",
    "PhishDestroy": "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.json",
    "phishunt": "https://phishunt.io/feed.txt",
}
POPULAR_URL = "https://tranco-list.eu/top-1m.csv.zip"
POPULAR_TOP_N = 10000
ALLOWLIST_FILE = "data/dea_allowlist_local.conf"
DEFAULT_INPUT = "data/dea_domains.csv"
DEFAULT_OUTPUT = "data/phishtank_matches.csv"
CACHE_DB_PATH = "data/.phishtank_cache/cache.db"
DATASET_TTL_DAYS = 1
OUTPUT_COLUMNS = ["domain", "phishtank_match", "phishtank_url", "urlhaus_match", "urlhaus_threat",
                  "cert_pl_match", "community_reports"]


# --- Core Functions ---

def extract_domain_from_url(url: str) -> str:
    """Extract and normalize the domain from a URL.

    Uses urllib.parse.urlparse, strips port numbers, and lowercases.
    Returns empty string on failure or empty input.
    """
    if not url or not url.strip():
        return ""
    try:
        parsed = urlparse(url.strip())
        netloc = parsed.netloc
        if not netloc:
            return ""
        # Strip port if present
        domain = netloc.split(":")[0]
        return domain.lower()
    except Exception:
        return ""


def parse_phishtank_csv(file_obj) -> Dict[str, str]:
    """Parse PhishTank CSV and build a domain -> URL mapping.

    Args:
        file_obj: File-like object with PhishTank CSV data (with header).

    Returns:
        Dict mapping domain -> first phishing URL seen for that domain.
    """
    domain_map = {}
    reader = csv.DictReader(file_obj)

    for row in reader:
        url = row.get("url", "").strip()
        if not url:
            continue
        domain = extract_domain_from_url(url)
        if domain and domain not in domain_map:
            domain_map[domain] = url

    logger.info("Parsed %d unique domains from PhishTank CSV", len(domain_map))
    return domain_map


def parse_urlhaus_csv(file_obj) -> Dict[str, Dict[str, str]]:
    """Parse URLhaus CSV (with comment lines) and build a domain mapping.

    URLhaus CSV has comment lines starting with #. These are skipped,
    then the remaining lines are parsed as CSV with the first non-comment
    line as the header.

    Args:
        file_obj: File-like object with URLhaus CSV data.

    Returns:
        Dict mapping domain -> {"threat": str, "url": str}.
    """
    domain_map = {}

    # Read all lines, extracting column names from comment header
    fieldnames = None
    data_lines = []
    for line in file_obj:
        # Handle both bytes and str
        if isinstance(line, bytes):
            line = line.decode("utf-8", errors="replace")
        
        if line.startswith("#"):
            # Extract column names from "# id,dateadded,url..." comment line
            clean_line = line.lstrip("#").strip()
            if clean_line.lower().startswith("id,dateadded,url"):
                fieldnames = [c.strip() for c in clean_line.split(",")]
            elif line.lower().startswith("# columns:"):
                cols_str = line.split(":", 1)[1].strip()
                fieldnames = [c.strip() for c in cols_str.split(",")]
        else:
            data_lines.append(line)

    if not data_lines:
        return domain_map

    # Parse remaining lines as CSV with extracted or default fieldnames
    csv_text = "".join(data_lines)
    if fieldnames is None:
        # Fallback: assume first data line is a header
        reader = csv.DictReader(io.StringIO(csv_text, newline=""))
    else:
        reader = csv.DictReader(io.StringIO(csv_text, newline=""), fieldnames=fieldnames)

    for row in reader:
        url = row.get("url", "").strip()
        if not url:
            continue
        threat = row.get("threat", "").strip()
        domain = extract_domain_from_url(url)
        if domain and domain not in domain_map:
            domain_map[domain] = {"threat": threat, "url": url}

    logger.info("Parsed %d unique domains from URLhaus CSV", len(domain_map))
    return domain_map


def cross_reference_domains(
    domains: List[str],
    phishtank_map: Dict[str, str],
    urlhaus_map: Dict[str, Dict[str, str]],
    reports: Optional[Dict[str, set]] = None,
) -> List[Dict[str, str]]:
    """Cross-reference a list of domains against PhishTank and URLhaus maps.

    Args:
        domains: List of domain names to check.
        phishtank_map: Domain -> URL mapping from PhishTank.
        urlhaus_map: Domain -> {"threat", "url"} mapping from URLhaus.
        reports: List name -> domains on that list (see REPORT_LISTS).

    Returns:
        List of result dicts for matched domains only.
    """
    results = []

    for domain in domains:
        domain_lower = domain.lower().strip()
        in_phishtank = domain_lower in phishtank_map
        in_urlhaus = domain_lower in urlhaus_map
        listed = [name for name, names in (reports or {}).items() if domain_lower in names]

        if in_phishtank or in_urlhaus or listed:
            result = {
                "domain": domain,
                "phishtank_match": "True" if in_phishtank else "",
                "phishtank_url": phishtank_map.get(domain_lower, ""),
                "urlhaus_match": "True" if in_urlhaus else "",
                "urlhaus_threat": urlhaus_map.get(domain_lower, {}).get("threat", "") if in_urlhaus else "",
                "cert_pl_match": "True" if CERT_PL in listed else "",
                "community_reports": ";".join(n for n in listed if n != CERT_PL),
            }
            results.append(result)

    return results


@retry(max_attempts=3, backoff_base=2.0, exceptions=(requests.RequestException,))
def _download(url: str, timeout: int = 120) -> requests.Response:
    """Download a URL with retry and exponential backoff."""
    try:
        resp = requests.get(url, timeout=timeout,
                            headers={"User-Agent": "DomainIntel-Feeds/1.0"})
        resp.raise_for_status()
    except requests.RequestException as e:
        # The retry helper logs the message, and the original one quotes the
        # URL, which holds the key for URLhaus.
        raise requests.RequestException(_reason(e), response=e.response) from None
    return resp


def _load_cached_feeds(cache) -> Optional[Tuple[Dict, Dict]]:
    """Load cached feed data if still fresh.

    Args:
        cache: ShodanCache instance.

    Returns:
        Tuple of (phishtank_map, urlhaus_map) if cached and fresh, else None.
    """
    meta = cache.get("_feed_meta", max_age_days=DATASET_TTL_DAYS)
    if meta is None:
        return None

    phishtank_map = cache.get("_phishtank_domains", max_age_days=DATASET_TTL_DAYS)
    urlhaus_map = cache.get("_urlhaus_domains", max_age_days=DATASET_TTL_DAYS)

    if phishtank_map is not None and urlhaus_map is not None:
        logger.info(
            "Using cached feeds: %d PhishTank, %d URLhaus domains",
            len(phishtank_map),
            len(urlhaus_map),
        )
        return phishtank_map, urlhaus_map

    return None


def _reason(exc: Exception) -> str:
    """Describe a download failure without the URL, which may hold a key."""
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f"HTTP {status}" if status else type(exc).__name__


def load_allowlist(path: str = ALLOWLIST_FILE) -> set:
    """Domains so widely shared that one abusive URL says nothing about them."""
    if not os.path.isfile(path):
        return set()
    with open(path, "r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f
                if line.strip() and not line.startswith("#")}


class FeedUnavailable(RuntimeError):
    """A feed could not be loaded, so "no match" would not mean "clean"."""


def build_bad_domain_set(cache=None, failures: Optional[List[str]] = None) -> Tuple[Dict, Dict]:
    """Download and parse PhishTank and URLhaus feeds.

    Uses caching to avoid re-downloading within DATASET_TTL_DAYS.
    If one feed fails, continues with the other.

    Args:
        cache: Optional ShodanCache instance for caching.
        failures: Optional list that receives the name of each feed that
            could not be loaded or came back empty.

    Returns:
        Tuple of (phishtank_map, urlhaus_map).
    """
    failures = failures if failures is not None else []
    # Check cache first
    if cache is not None:
        cached = _load_cached_feeds(cache)
        if cached is not None:
            return cached

    phishtank_map = {}
    urlhaus_map = {}

    # Download PhishTank (gzipped CSV)
    try:
        logger.info("Downloading PhishTank feed from %s", PHISHTANK_URL)
        resp = _download(PHISHTANK_URL)
        raw_csv = gzip.decompress(resp.content)
        phishtank_map = parse_phishtank_csv(io.StringIO(raw_csv.decode("utf-8", errors="replace")))
    except Exception as e:
        logger.error("Failed to download/parse PhishTank feed: %s", _reason(e))
    if not phishtank_map:
        failures.append("PhishTank")

    # Download URLhaus
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if key:
        try:
            logger.info("Downloading URLhaus feed")
            resp = _download(URLHAUS_URL.format(key=key))
            urlhaus_map = parse_urlhaus_csv(io.StringIO(resp.content.decode("utf-8", errors="replace")))
        except Exception as e:
            logger.error("Failed to download/parse URLhaus feed: %s", _reason(e))
        if not urlhaus_map:
            failures.append("URLhaus")
    else:
        logger.warning("ABUSECH_AUTH_KEY is not set, so URLhaus was not checked. "
                       "A free key is available at https://auth.abuse.ch/")

    # Cache results, but never an outage
    if cache is not None and not failures:
        cache.set("_phishtank_domains", phishtank_map)
        cache.set("_urlhaus_domains", urlhaus_map)
        cache.set("_feed_meta", {
            "phishtank_count": len(phishtank_map),
            "urlhaus_count": len(urlhaus_map),
        })

    return phishtank_map, urlhaus_map


def parse_report_list(text: str) -> set:
    """Domains from a JSON array, or from text with one domain or URL per line."""
    text = text.strip()
    items = json.loads(text) if text.startswith("[") else text.splitlines()
    names = (str(i).strip().lower() for i in items)
    return {extract_domain_from_url(n) if "://" in n else n
            for n in names if n and not n.startswith("#")} - {""}


def load_reports(failures: List[str]) -> Dict[str, set]:
    """Download every list in REPORT_LISTS, naming those that failed."""
    reports = {}
    for name, url in REPORT_LISTS.items():
        try:
            reports[name] = parse_report_list(_download(url).content.decode("utf-8", errors="replace"))
        except (requests.RequestException, ValueError) as e:
            logger.error("Failed to load the %s list: %s", name, _reason(e))
        if not reports.get(name):
            failures.append(name)
    return reports


def load_popular() -> set:
    """The most visited domains, from the Tranco ranking."""
    with zipfile.ZipFile(io.BytesIO(_download(POPULAR_URL).content)) as z:
        lines = z.read(z.namelist()[0]).decode("utf-8").splitlines()
    return {line.split(",")[1].strip().lower() for line in lines[:POPULAR_TOP_N] if "," in line}


def drop_popular(url_map: Dict, popular: set) -> Dict:
    """Leave out hosts that belong to a popular site.

    PhishTank and URLhaus list web addresses. An address on google.com or
    robinhood.com means that a redirect or an upload there was abused, not
    that the site is malicious.
    """
    def is_popular(host: str) -> bool:
        parts = host.split(".")
        return any(".".join(parts[i:]) in popular for i in range(len(parts) - 1))
    return {host: value for host, value in url_map.items() if not is_popular(host)}


def run(input_file: str, output_file: str) -> int:
    """Run the PhishTank & URLhaus enrichment pipeline.

    Args:
        input_file: Input CSV path (must have a 'domain' column).
        output_file: Output CSV path.

    Returns:
        Number of matched domains.
    """
    if not os.path.isfile(input_file):
        logger.error("Input file not found: %s", input_file)
        return 0

    # Read input domains
    with open(input_file, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    domains = [row.get("domain", "").strip() for row in rows if row.get("domain", "").strip()]

    if not domains:
        logger.warning("No domains found in input file")
        return 0

    # Init cache
    cache_dir = os.path.dirname(CACHE_DB_PATH) or "."
    os.makedirs(cache_dir, exist_ok=True)
    cache = ShodanCache(db_path=CACHE_DB_PATH)

    try:
        failures: List[str] = []
        phishtank_map, urlhaus_map = build_bad_domain_set(cache=cache, failures=failures)
        reports = load_reports(failures)
        if not phishtank_map and not urlhaus_map and not any(reports.values()):
            raise FeedUnavailable("no feed could be loaded; keeping the previous output")
        if phishtank_map or urlhaus_map:
            try:
                popular = load_popular()
            except (requests.RequestException, zipfile.BadZipFile, ValueError) as e:
                raise FeedUnavailable(f"the list of popular sites failed ({_reason(e)}), and "
                                      "without it large sites would be reported as malicious") from None
            phishtank_map = drop_popular(phishtank_map, popular)
            urlhaus_map = drop_popular(urlhaus_map, popular)
        allow = load_allowlist()
        results = cross_reference_domains([d for d in domains if d.lower() not in allow],
                                          phishtank_map, urlhaus_map, reports)

        # Write output
        os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=OUTPUT_COLUMNS)
            writer.writeheader()
            writer.writerows(results)

        logger.info(
            "Found %d domain matches. Output: %s", len(results), output_file
        )
        if failures:
            logger.error("Not checked this run: %s", ", ".join(failures))
        return len(results)
    finally:
        cache.close()


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="PhishTank & URLhaus Bulk Feed Matching"
    )
    parser.add_argument("--input", default=DEFAULT_INPUT, help="Input CSV file")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Output CSV file")
    args = parser.parse_args()

    try:
        count = run(args.input, args.output)
    except FeedUnavailable as exc:
        logger.error("%s", exc)
        sys.exit(1)
    logger.info("Done. %d domains matched.", count)


if __name__ == "__main__":
    main()
