#!/usr/bin/env python3
"""
enrich_reputation.py

Adds reputation and age data to domains.
1. Checks the Spamhaus Domain Block List (DBL).
2. Queries RDAP for 'creation date' to determine domain age.

Input: CSV with 'domain'
Output: CSV with 'is_rbl_listed', 'creation_date', 'domain_age_days'
Optimized: Higher concurrency with ThreadPoolExecutor map.
"""

import argparse
import logging
import os
import csv
import sys
import threading
import dns.resolver
import dns.exception
import requests
import time
import datetime
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional
from tqdm import tqdm
from shared.orgnames import looks_like_org
from shared.sanitize import sanitize_csv_value
from shared.rowutil import append_error

logger = logging.getLogger(__name__)

# Spamhaus Domain Block List. Real listings are answered from 127.0.1.0/24.
# Anything else is NOT a listing: 127.255.255.252 is a malformed query,
# 127.255.255.254 means "you asked through a public/open resolver" and
# 127.255.255.255 means "too many queries". Counting those as hits marked every
# domain in two of ten CI shards as listed (~71k false positives per run).
# https://www.spamhaus.org/faqs/domain-blocklist/
DBL_ZONE = "dbl.spamhaus.org"
DBL_CODES = {
    "127.0.1.2": "spam",
    "127.0.1.4": "phish",
    "127.0.1.5": "malware",
    "127.0.1.6": "botnet_cc",
    "127.0.1.102": "abused_legit_spam",
    "127.0.1.103": "abused_redirector",
    "127.0.1.104": "abused_legit_phish",
    "127.0.1.105": "abused_legit_malware",
    "127.0.1.106": "abused_legit_botnet_cc",
}

# OTX Setup
OTX_API_KEY = os.environ.get("ALIENVAULT_OTX_API_KEY")
OTX_BASE_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{}/general"
OTX_MAX_CONSECUTIVE_429 = 20


class SourceBreaker:
    """Stops calling a source once it has clearly refused us for this run.

    Continuing to send hundreds of thousands of requests to a service that is
    rejecting them wastes the time budget and yields no data.
    """

    def __init__(self, name: str, threshold: int):
        self.name = name
        self.threshold = threshold
        self._consecutive = 0
        self._lock = threading.Lock()
        self.open = False

    def refused(self) -> None:
        with self._lock:
            self._consecutive += 1
            if not self.open and self._consecutive >= self.threshold:
                self.open = True
                print(f"[!] {self.name} refused {self._consecutive} requests in a row; "
                      "skipping it for the rest of this run.")

    def ok(self) -> None:
        with self._lock:
            self._consecutive = 0


OTX_BREAKER = SourceBreaker("AlienVault OTX", OTX_MAX_CONSECUTIVE_429)
DBL_BREAKER = SourceBreaker("Spamhaus DBL", 5)


class SourceUnavailable(Exception):
    """The source did not answer the question, so the result is unknown."""


def check_otx(domain: str) -> str:
    """Return an OTX pulse summary, or "" when there are no pulses.

    Raises SourceUnavailable when OTX could not be asked, so that callers never
    store a transport problem in a threat-data column.
    """
    if not OTX_API_KEY:
        return ""
    if OTX_BREAKER.open:
        raise SourceUnavailable("otx_skipped")

    try:
        resp = requests.get(OTX_BASE_URL.format(domain),
                            headers={"X-OTX-API-KEY": OTX_API_KEY}, timeout=5)
    except requests.RequestException as exc:
        raise SourceUnavailable("otx_unreachable") from exc

    if resp.status_code == 429:
        OTX_BREAKER.refused()
        raise SourceUnavailable("otx_rate_limited")
    if resp.status_code in (401, 403):  # missing or expired key, not "clean"
        OTX_BREAKER.refused()
        raise SourceUnavailable("otx_unauthorized")
    OTX_BREAKER.ok()

    if resp.status_code == 200:
        pulse_info = resp.json().get("pulse_info", {})
        count = pulse_info.get("count", 0)
        if count > 0:
            names = [p.get("name", "Unknown") for p in pulse_info.get("pulses", [])[:3]]
            return f"OTX_Pulses:{count};" + ",".join(names)
    return ""


def check_rbl(domain: str, resolver) -> List[str]:
    """Return the DBL listings for *domain* as ``spamhaus_dbl:<reason>``.

    Raises SourceUnavailable when Spamhaus answers with an error code instead of
    a verdict, so "not checked" is never recorded as "listed" or as "clean".
    """
    if DBL_BREAKER.open:
        raise SourceUnavailable("dbl_skipped")
    try:
        answers = resolver.resolve(f"{domain}.{DBL_ZONE}", "A")
    except dns.resolver.NXDOMAIN:
        DBL_BREAKER.ok()
        return []
    except dns.exception.DNSException as exc:
        raise SourceUnavailable("dbl_unreachable") from exc

    codes = [str(a) for a in answers]
    hits = [f"spamhaus_dbl:{DBL_CODES.get(c, c.rsplit('.', 1)[-1])}"
            for c in codes if c.startswith("127.0.1.") and c != "127.0.1.255"]
    if not hits:
        DBL_BREAKER.refused()
        raise SourceUnavailable(f"dbl_error_{codes[0] if codes else 'empty'}")
    DBL_BREAKER.ok()
    return hits


def _extract_org_from_vcard(vcard_array) -> str:
    """Extract organization name from a jCard (RFC 7095) vcardArray.

    ``fn`` is often a private person's formatted name. This value is published
    and screened against sanctions lists, so ``fn`` is only used when the card
    says it is an organisation or the name itself does.

    Args:
        vcard_array: The ``vcardArray`` value from an RDAP entity, e.g.
            ``["vcard", [["version", {}, "text", "4.0"], ["fn", ...]]]``.

    Returns:
        The extracted organisation string, or ``""`` if none found.
    """
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return ""

    properties = vcard_array[1]
    if not isinstance(properties, list):
        return ""

    org_val = ""
    fn_val = ""
    kind_val = ""
    for prop in properties:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        name = prop[0]
        value = prop[3]
        # value can be a string or (for org) sometimes a list
        if isinstance(value, list):
            value = value[0] if value else ""
        if not isinstance(value, str) or not value.strip():
            continue
        if name == "org":
            org_val = value.strip()
        elif name == "fn":
            fn_val = value.strip()
        elif name == "kind":
            kind_val = value.strip().lower()

    if org_val:
        return org_val
    if kind_val == "individual":
        return ""
    if kind_val == "org" or looks_like_org(fn_val):
        return fn_val
    return ""


def _extract_registrant_org(data: dict) -> str:
    """Walk an RDAP response and return the registrant organisation.

    The function tries multiple strategies in priority order:

    1. Top-level entity with ``"registrant"`` role -- parse its vCard.
    2. Nested entities (entity inside another entity) with
       ``"registrant"`` role -- parse their vCard.
    3. Entity ``handle``, ``name``, or ``publicIds`` fields on the
       registrant entity when vCard parsing yields nothing.

    Returns:
        The registrant organisation string, or ``""`` if not found.
    """

    def _org_from_entity(entity: dict) -> str:
        """Try to get org from a single entity dict."""
        # Strategy A: vCard
        vcard_array = entity.get("vcardArray")
        org = _extract_org_from_vcard(vcard_array)
        if org:
            return org

        # Strategy B: handle / name fields (some registries use these)
        for field in ("name", "handle"):
            val = entity.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()

        # Strategy C: publicIds
        for pid in entity.get("publicIds", []):
            ident = pid.get("identifier")
            if isinstance(ident, str) and ident.strip():
                return ident.strip()

        return ""

    # Pass 1: top-level entities with registrant role
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        if "registrant" in roles:
            org = _org_from_entity(entity)
            if org:
                return org

    # Pass 2: nested entities (one level deep -- covers registrant
    # nested under the registrar entity, which some TLDs do)
    for entity in data.get("entities", []):
        for sub in entity.get("entities", []):
            roles = sub.get("roles", [])
            if "registrant" in roles:
                org = _org_from_entity(sub)
                if org:
                    return org

    return ""


def _extract_creation_date(data: dict):
    """Extract the domain creation date from RDAP events.

    Prefers the ``registration`` event; falls back to ``last changed``
    if no registration event is present.

    Returns:
        A ``(creation_date_str, age_days_str)`` tuple, or ``("", "")``
        if no usable event is found.
    """
    events = data.get("events", [])
    registration_date = None
    last_changed_date = None

    for e in events:
        action = e.get("eventAction")
        date_str = e.get("eventDate")
        if not date_str:
            continue
        if action == "registration":
            registration_date = date_str
        elif action == "last changed" and last_changed_date is None:
            last_changed_date = date_str

    c_date = registration_date or last_changed_date
    if not c_date:
        return ("", "")

    try:
        dt = datetime.datetime.strptime(c_date.split("T")[0], "%Y-%m-%d")
        creation_str = dt.strftime("%Y-%m-%d")
        delta = datetime.datetime.now(datetime.timezone.utc) - dt.replace(tzinfo=datetime.timezone.utc)
        return (creation_str, str(delta.days))
    except (ValueError, IndexError):
        return ("", "")


# RDAP bootstrap URL.  rdap.org acts as a redirect service that routes
# to the authoritative RDAP server for each TLD.
RDAP_BASE_URL = "https://rdap.org/domain/{}"
RDAP_TIMEOUT = 10  # seconds -- RDAP redirects can be slow


def get_rdap_data(domain: str) -> Dict[str, str]:
    """
    Queries RDAP for creation date and registrant organization.
    Returns {'creation_date': 'YYYY-MM-DD', 'age_days': '123', 'registrant_org': '...'}
    """
    res = {"creation_date": "", "age_days": "", "registrant_org": ""}
    try:
        url = RDAP_BASE_URL.format(domain)
        r = requests.get(url, timeout=RDAP_TIMEOUT)
        if r.status_code != 200:
            logger.debug("RDAP HTTP %s for %s", r.status_code, domain)
            return res

        data = r.json()

        # --- Creation date / age ---
        creation_date, age_days = _extract_creation_date(data)
        res["creation_date"] = creation_date
        res["age_days"] = age_days

        # --- Registrant organisation ---
        org = _extract_registrant_org(data)
        if org:
            res["registrant_org"] = sanitize_csv_value(org)

    except requests.Timeout:
        logger.debug("RDAP timeout for %s", domain)
    except requests.ConnectionError:
        logger.debug("RDAP connection error for %s", domain)
    except requests.RequestException as exc:
        logger.debug("RDAP request error for %s: %s", domain, exc)
    except (ValueError, KeyError) as exc:
        logger.debug("RDAP parse error for %s: %s", domain, exc)

    return res

_DEADLINE = None  # Global deadline timestamp (set by main via --timeout-minutes)


def process_one(row: Dict) -> Dict:
    # If we've exceeded the time budget, return the row unprocessed but
    # annotated, so downstream consumers can tell "not enriched" from "empty".
    if _DEADLINE is not None and time.time() > _DEADLINE:
        append_error(row, "reputation:deadline_exceeded")
        return row

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 2

    domain = row.get("domain", "")
    if not domain:
        return row

    # RBL
    try:
        row["rbl_hits"] = ";".join(check_rbl(domain, resolver))
    except SourceUnavailable as exc:
        row["rbl_hits"] = ""
        append_error(row, f"reputation:{exc}")

    # RDAP
    # We might want to limit RDAP to only 'suspicious' ones to save API calls
    # or just do all if list is small.
    rdap = get_rdap_data(domain)
    row["creation_date"] = rdap["creation_date"]
    row["age_days"] = rdap["age_days"]
    row["registrant_org"] = rdap.get("registrant_org", "")

    # OTX Check (if key exists)
    try:
        otx_tags = check_otx(domain)
    except SourceUnavailable as exc:
        otx_tags = ""
        append_error(row, f"reputation:{exc}")
    if otx_tags:
        row["otx_risk"] = sanitize_csv_value(otx_tags)

    return row


def main():
    global _DEADLINE

    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="data/dea_domains_enriched.csv")
    ap.add_argument("--output", default="data/dea_domains_reputation.csv")
    ap.add_argument("--workers", type=int, default=50)
    ap.add_argument("--timeout-minutes", type=int, default=0,
                    help="Global time budget in minutes. 0 = unlimited (default).")
    args = ap.parse_args()

    if args.timeout_minutes > 0:
        _DEADLINE = time.time() + args.timeout_minutes * 60
        print(f"[*] Global timeout set to {args.timeout_minutes} minutes.")

    rows = []
    try:
        with open(args.input, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            fieldnames = reader.fieldnames if reader.fieldnames else []
    except FileNotFoundError:
        print("[!] Input file not found.")
        return

    # Add new headers
    new_cols = ["rbl_hits", "creation_date", "age_days", "otx_risk", "registrant_org"]
    for c in new_cols:
        if c not in fieldnames:
            fieldnames.append(c)
    if "error" not in fieldnames:
        fieldnames.append("error")

    print(f"[*] Processing {len(rows)} domains for reputation/age with {args.workers} workers...")

    results = []
    # Use map instead of submitting futures to a list to save memory
    with ThreadPoolExecutor(max_workers=args.workers) as exe:
        # map is lazy-ish, but for lists it might consume.
        # However, it yields results in order, which is nice.
        # We wrap in list() to consume all, or iterate.
        iterator = exe.map(process_one, rows)

        # Wrap with tqdm for progress
        for res in tqdm(iterator, total=len(rows)):
            results.append(res)
            if _DEADLINE is not None and time.time() > _DEADLINE:
                print(f"\n[!] Timeout reached. Processed {len(results)}/{len(rows)} domains. Writing partial results.")
                # Append remaining unprocessed rows, annotated so the skip is visible
                remaining_rows = rows[len(results):]
                for r in remaining_rows:
                    append_error(r, "reputation:deadline_exceeded")
                results.extend(remaining_rows)
                break

    # Reconcile: this stage must never drop or invent rows.
    in_domains = {r.get("domain", "") for r in rows}
    out_domains = {r.get("domain", "") for r in results}
    if len(results) != len(rows) or in_domains != out_domains:
        missing = sorted(in_domains - out_domains)
        print(f"[RECONCILE] FAIL (enrich_reputation): output {len(results)} rows vs "
              f"input {len(rows)} rows. Sample missing: {missing[:10]}")
        sys.exit(1)
    print(f"[RECONCILE] OK (enrich_reputation): {len(results)} rows out == {len(rows)} rows in")

    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    n_skipped = sum(1 for r in results
                    if "reputation:deadline_exceeded" in (r.get("error") or ""))
    print(f"[SUMMARY] input={len(rows)} output={len(results)} "
          f"enriched={len(results) - n_skipped} deadline_passthrough={n_skipped}")
    for source in ("dbl", "otx"):
        unknown = sum(1 for r in results
                      if f"reputation:{source}_" in (r.get("error") or ""))
        if unknown:
            print(f"[WARNING] {source.upper()} gave no answer for {unknown}/{len(results)} domains")
    print(f"[*] Done. Saved to {args.output}")

if __name__ == "__main__":
    main()
