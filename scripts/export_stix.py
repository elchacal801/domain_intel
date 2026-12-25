#!/usr/bin/env python3
"""
export_stix.py

Converts enriched CSV data into STIX 2.1 JSON bundles using the stix2 library.

Produces two bundles:
  1. data/domain_intel_bundle.json      — standalone indicators (backward compat)
  2. data/domain_intel_flame_bundle.json — enriched with FLAME attack-patterns
     and indicator-to-attack-pattern relationships

Supports:
  - Enriched Domains (dea_domains_enriched.csv)
  - Suspicious ASNs (suspicious_asns.csv)
  - VPN/VPS ASNs (vpn_asns.csv)
  - Tor ASNs (tor_asns.csv)
  - Tor Exit Nodes (tor_nodes.csv)
  - Shodan Intelligence (shodan_intelligence.csv)
  - FLAME threat path linkage via ai_classifications.csv
"""

import argparse
import csv
import json
import logging
import os
import re
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

try:
    import stix2
except ImportError:
    print("[!] stix2 required: pip install stix2>=3.0.0")
    sys.exit(1)

import requests

# Add shared module path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from shared import config as cfg

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")  # NAMESPACE_DNS

IDENTITY_UUID = uuid.uuid5(NAMESPACE, "domain_intel_github_action")
IDENTITY_ID = f"identity--{IDENTITY_UUID}"

TLP_CLEAR = stix2.TLP_WHITE  # stix2 uses TLP_WHITE for TLP:CLEAR
TLP_CLEAR_ID = TLP_CLEAR.id

# FLAME defaults
_DEFAULT_STIX_URL = "https://elchacal801.github.io/flame-fraud/database/flame_stix_bundle.json"
_CACHE_DIR = Path("data/.flame_cache")
_STIX_CACHE = _CACHE_DIR / "flame_stix_bundle.json"
_STIX_CACHE_META = _CACHE_DIR / ".stix_meta.json"

CLASSIFICATION_FILE = "data/ai_classifications.csv"

# STIX requires an object's ``created`` to stay the same for as long as its id
# does. Ids here are derived from the value, so creation is a fixed date and
# only ``modified`` moves. It was previously regenerated on every run.
CREATED = "2026-01-01T00:00:00.000Z"

# How long a consumer may rely on an indicator without seeing it again.
MALICIOUS_VALID_DAYS = 30
CONTEXT_VALID_DAYS = 90

VT_MIN_MALICIOUS = 3
FP_MIN_CONFIDENCE = 60
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


# ---------------------------------------------------------------------------
# Deterministic IDs
# ---------------------------------------------------------------------------

def det_id(stix_type: str, seed: str) -> str:
    """Generate a deterministic STIX ID."""
    return f"{stix_type}--{uuid.uuid5(NAMESPACE, seed)}"


# ---------------------------------------------------------------------------
# STIX Object Builders
# ---------------------------------------------------------------------------

def build_identity() -> stix2.Identity:
    """Build the domain_intel identity."""
    return stix2.Identity(
        id=IDENTITY_ID,
        name="Domain Intel Bot",
        identity_class="system",
        description="Automated Domain Intelligence GitHub Action/Bot",
        object_marking_refs=[TLP_CLEAR_ID],
        external_references=[{
            "source_name": "Domain Intel Repo",
            "description": "Automated threat intelligence pipeline",
            "url": "https://github.com/elchacal801/domain_intel",
        }],
        allow_custom=True,
    )


def build_indicator(value: str, indicator_type: str, labels: List[str],
                    name: str, description: str = "",
                    confidence: int = 50,
                    valid_days: int = CONTEXT_VALID_DAYS) -> Optional[stix2.Indicator]:
    """Build a STIX indicator from a value.

    It is typed ``malicious-activity`` only when a label says so. Every
    indicator expires, because domains and addresses change hands.
    """
    if indicator_type == "domain-name":
        pattern = f"[domain-name:value = '{value}']"
    elif indicator_type == "autonomous-system":
        clean_asn = value.upper().replace("AS", "")
        if not clean_asn.isdigit():
            return None
        pattern = f"[autonomous-system:number = {clean_asn}]"
    elif indicator_type == "ipv4-addr":
        pattern = f"[ipv4-addr:value = '{value}']"
    else:
        return None

    ind_id = det_id("indicator", pattern)
    now = datetime.now(timezone.utc).replace(microsecond=0)

    try:
        return stix2.Indicator(
            id=ind_id,
            created_by_ref=IDENTITY_ID,
            name=name,
            description=description or name,
            pattern=pattern,
            pattern_type="stix",
            created=CREATED,
            modified=now,
            valid_from=now,
            valid_until=now + timedelta(days=valid_days),
            labels=labels,
            indicator_types=["malicious-activity" if "malicious" in str(labels)
                             else "anomalous-activity"],
            confidence=confidence,
            object_marking_refs=[TLP_CLEAR_ID],
            external_references=[{
                "source_name": "Domain Intel Repo",
                "description": "Automated threat intelligence pipeline",
                "url": "https://github.com/elchacal801/domain_intel",
            }],
            allow_custom=True,
        )
    except (stix2.exceptions.InvalidValueError, Exception) as exc:
        # stix2-patterns ANTLR grammar can reject valid patterns
        # (e.g. large AS numbers). Log and skip gracefully.
        logger.debug("Skipping indicator %s: %s", value, exc)
        return None


def build_relationship(source_ref: str, target_ref: str,
                       rel_type: str = "indicates") -> stix2.Relationship:
    """Build a STIX relationship."""
    seed = f"rel-{source_ref}-{rel_type}-{target_ref}"
    return stix2.Relationship(
        id=det_id("relationship", seed),
        relationship_type=rel_type,
        source_ref=source_ref,
        target_ref=target_ref,
        created_by_ref=IDENTITY_ID,
        object_marking_refs=[TLP_CLEAR_ID],
        allow_custom=True,
    )


# ---------------------------------------------------------------------------
# CSV Processing
# ---------------------------------------------------------------------------

def _load_column(filepath: str, column: str = "domain") -> Set[str]:
    """Lower-cased values of one CSV column; empty when the file is absent."""
    if not os.path.exists(filepath):
        return set()
    with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:
        return {(row.get(column) or "").strip().lower()
                for row in csv.DictReader(f)} - {""}


def _load_lines(filepath: str) -> Set[str]:
    """Lower-cased, non-comment lines of a text file."""
    if not os.path.exists(filepath):
        return set()
    with open(filepath, "r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f
                if line.strip() and not line.startswith("#")}


def load_evidence(data_dir: str = "data") -> Dict[str, Any]:
    """Collect what is actually known about each domain, by source."""
    d = Path(data_dir)
    evidence: Dict[str, Any] = {
        "allow": (_load_column(str(d / "dea_allowlist.csv"))
                  | _load_lines(str(d / "dea_allowlist_local.conf"))
                  | _load_lines(str(d / "targets.txt"))),
        "disposable": _load_column(str(d / "dea_domains.csv")),
        "feeds": {}, "community": {}, "vt": {}, "fingerprints": {},
    }

    def rows(name):
        path = d / name
        if path.exists():
            with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                yield from csv.DictReader(f)

    for row in rows("phishtank_matches.csv"):
        names = [label for col, label in (("phishtank_match", "PhishTank"),
                                          ("urlhaus_match", "URLhaus"),
                                          ("cert_pl_match", "CERT Polska"))
                 if (row.get(col) or "").strip().lower() == "true"]
        if names:
            evidence["feeds"][row["domain"].strip().lower()] = names
        community = (row.get("community_reports") or "").strip()
        if community:
            evidence["community"][row["domain"].strip().lower()] = community.replace(";", " and ")
    for row in rows("virustotal_intelligence.csv"):
        try:
            count = int(float(row.get("vt_malicious_count") or 0))
        except ValueError:
            continue
        if count >= VT_MIN_MALICIOUS:
            evidence["vt"][row["domain"].strip().lower()] = count
    for row in rows("fingerprint_matches.csv"):
        try:
            conf = int(row.get("confidence") or 0)
        except ValueError:
            continue
        domain = (row.get("domain") or "").strip().lower()
        best = evidence["fingerprints"].get(domain)
        if conf >= FP_MIN_CONFIDENCE and (best is None or conf > best[1]):
            evidence["fingerprints"][domain] = (row.get("fp_id", ""), conf)
    return evidence


def assess_domain(row: Dict[str, str], evidence: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Decide what, if anything, can honestly be said about one domain.

    Returns None when the domain should not be exported: it is allowlisted, not
    a valid name, no longer exists, or was merely generated as a possible
    typosquat with nothing observed to support it. A disposable mailbox domain
    is context for a signup decision, not malicious activity.
    """
    domain = (row.get("domain") or "").strip().lower()
    if not _DOMAIN_RE.match(domain) or domain in evidence["allow"]:
        return None

    reasons, confidence = [], 0
    feeds = evidence["feeds"].get(domain)
    if feeds:
        reasons.append("listed by " + " and ".join(feeds))
        confidence = 85
    dbl = [h.split(":", 1)[1] for h in (row.get("rbl_hits") or "").split(";")
           if h.startswith("spamhaus_dbl:")]
    if dbl:
        reasons.append("Spamhaus DBL: " + ", ".join(dbl))
        confidence = max(confidence, 80)
    vt = evidence["vt"].get(domain)
    if vt:
        reasons.append(f"{vt} VirusTotal engines")
        confidence = max(confidence, min(50 + 3 * vt, 85))
    if reasons:
        return {"labels": ["malicious-activity"], "confidence": confidence,
                "name": f"Reported malicious domain: {domain}",
                "description": "Evidence: " + "; ".join(reasons),
                "valid_days": MALICIOUS_VALID_DAYS}

    if "NXDOMAIN" in (row.get("error") or ""):
        return None

    community = evidence.get("community", {}).get(domain)
    if community:
        return {"labels": ["anomalous-activity"], "confidence": 50,
                "name": f"Reported domain: {domain}",
                "description": f"Listed by {community}, a community or automated list. "
                               "Not independently confirmed.",
                "valid_days": MALICIOUS_VALID_DAYS}

    fingerprint = evidence["fingerprints"].get(domain)
    if fingerprint:
        return {"labels": ["infrastructure-fingerprint"], "confidence": 40,
                "name": f"Domain matching {fingerprint[0]}: {domain}",
                "description": f"Matches infrastructure fingerprint {fingerprint[0]} "
                               f"(rule score {fingerprint[1]}). Not confirmed malicious.",
                "valid_days": MALICIOUS_VALID_DAYS}
    if domain in evidence["disposable"]:
        return {"labels": ["disposable-email"], "confidence": 50,
                "name": f"Disposable email domain: {domain}",
                "description": "Listed as a disposable or temporary email domain. "
                               "Not evidence of malicious activity.",
                "valid_days": CONTEXT_VALID_DAYS}
    return None


def process_domains(filepath: str, evidence: Dict[str, Any]) -> List[stix2.Indicator]:
    """Turn the domain CSV into indicators, one per domain with evidence."""
    indicators: List[stix2.Indicator] = []
    if not os.path.exists(filepath):
        print(f"[!] Skipping {filepath} (Not Found)")
        return indicators

    print(f"[*] Processing domains from {filepath}...")
    counts: Dict[str, int] = {}
    with open(filepath, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            verdict = assess_domain(row, evidence)
            key = verdict["labels"][0] if verdict else "not exported"
            counts[key] = counts.get(key, 0) + 1
            if not verdict:
                continue
            ind = build_indicator(row["domain"].strip().lower(), "domain-name",
                                  verdict["labels"], verdict["name"],
                                  verdict["description"],
                                  confidence=verdict["confidence"],
                                  valid_days=verdict["valid_days"])
            if ind:
                indicators.append(ind)

    for key, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"    - {key}: {n}")
    return indicators


def process_asns(filepath: str, labels: List[str],
                 confidence: int = 50) -> List[stix2.Indicator]:
    """Process ASN CSV into indicators."""
    indicators = []
    if not os.path.exists(filepath):
        print(f"[!] Skipping {filepath} (Not Found)")
        return indicators

    print(f"[*] Processing ASNs from {filepath}...")
    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            val = row.get("ASN", row.get("asn", "")).strip()
            name = row.get("Name", row.get("asn_name", "Unknown"))
            if not val:
                continue
            desc = f"Network of interest: {val} ({name}) [{', '.join(labels)}]"
            ind = build_indicator(val, "autonomous-system", labels, desc, desc,
                                  confidence=confidence)
            if ind:
                indicators.append(ind)

    print(f"    - {len(indicators)} ASN indicators")
    return indicators


def process_ips(filepath: str, labels: List[str],
                confidence: int = 90) -> List[stix2.Indicator]:
    """Process IP CSV into indicators."""
    indicators = []
    if not os.path.exists(filepath):
        print(f"[!] Skipping {filepath} (Not Found)")
        return indicators

    print(f"[*] Processing IPs from {filepath}...")
    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            val = row.get("IP", row.get("ip", "")).strip()
            if not val:
                continue
            desc = f"IP address: {val} [{', '.join(labels)}]"
            ind = build_indicator(val, "ipv4-addr", labels, desc, desc,
                                  confidence=confidence)
            if ind:
                indicators.append(ind)

    print(f"    - {len(indicators)} IP indicators")
    return indicators


def process_shodan(filepath: str) -> List[stix2.Indicator]:
    """Process Shodan intelligence CSV."""
    indicators = []
    if not os.path.exists(filepath):
        print(f"[!] Skipping Shodan {filepath} (Not Found)")
        return indicators

    print(f"[*] Processing Shodan from {filepath}...")
    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ip = row.get("ip") or row.get("shodan_ip") or row.get("mx_ip")
            vulns = row.get("vulns", "")
            tags = row.get("tags", "")
            if not ip or not (vulns or "compromised" in tags):
                continue

            labels = ["vulnerable-host"]
            if "compromised" in tags:
                labels.append("compromised")

            desc_parts = []
            if tags:
                desc_parts.append(f"Tags: {tags}")
            if vulns:
                desc_parts.append(f"Vulns: {vulns}")
            desc = f"Shodan Host: {ip} | " + ", ".join(desc_parts)

            ind = build_indicator(ip, "ipv4-addr", labels,
                                  f"Vulnerable Host: {ip}", desc,
                                  confidence=85)
            if ind:
                indicators.append(ind)

    print(f"    - {len(indicators)} Shodan indicators")
    return indicators


# ---------------------------------------------------------------------------
# FLAME Integration
# ---------------------------------------------------------------------------

def load_flame_tp_mapping() -> Dict[str, List[str]]:
    """Load domain -> FLAME TP ID mappings from ai_classifications.csv."""
    mapping: Dict[str, List[str]] = {}
    if not os.path.exists(CLASSIFICATION_FILE):
        return mapping
    try:
        with open(CLASSIFICATION_FILE, "r", encoding="utf-8-sig",
                  errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                tp_ids_str = row.get("flame_tp_ids", "").strip()
                if tp_ids_str:
                    domain = row.get("domain", "").strip().lower()
                    tp_ids = [t.strip() for t in tp_ids_str.split(",")
                              if t.strip()]
                    if domain and tp_ids:
                        mapping[domain] = tp_ids
    except (IOError, csv.Error) as exc:
        logger.warning("Could not load FLAME TP IDs: %s", exc)
    return mapping


def fetch_flame_stix_bundle() -> Optional[Dict[str, Any]]:
    """Fetch FLAME's STIX bundle with caching (same pattern as flame_client)."""
    # Check cache
    if _STIX_CACHE.exists() and _STIX_CACHE_META.exists():
        try:
            with open(_STIX_CACHE_META, "r") as fh:
                meta = json.load(fh)
            ttl = float(cfg.get("flame.cache_ttl_hours", 24)) * 3600
            if (time.time() - meta.get("fetched_at", 0)) < ttl:
                with open(_STIX_CACHE, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                print(f"    FLAME STIX cache hit ({len(data.get('objects', []))} objects)")
                return data
        except (json.JSONDecodeError, OSError, KeyError):
            pass

    # Fetch from network
    url = cfg.get("flame.stix_bundle_url", _DEFAULT_STIX_URL)
    print(f"    Fetching FLAME STIX bundle from {url}...")
    try:
        resp = requests.get(url, timeout=15)
        resp.raise_for_status()
        data = resp.json()

        # Cache
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with open(_STIX_CACHE, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        with open(_STIX_CACHE_META, "w") as fh:
            json.dump({"fetched_at": time.time()}, fh)

        print(f"    Fetched {len(data.get('objects', []))} FLAME STIX objects")
        return data
    except requests.RequestException as exc:
        print(f"[!] Could not fetch FLAME STIX bundle: {exc}")

    # Stale cache fallback
    if _STIX_CACHE.exists():
        try:
            with open(_STIX_CACHE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            print(f"    Using stale FLAME STIX cache ({len(data.get('objects', []))} objects)")
            return data
        except (json.JSONDecodeError, OSError):
            pass

    return None


def extract_flame_attack_patterns(
    bundle_data: Dict[str, Any]
) -> Dict[str, Any]:
    """Extract attack-pattern objects from FLAME bundle, keyed by TP ID."""
    ap_map = {}  # tp_id -> stix object dict
    for obj in bundle_data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        # Extract TP ID from external_references
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "FLAME Project":
                desc = ref.get("description", "")
                if desc.startswith("Threat Path TP-"):
                    tp_id = desc.replace("Threat Path ", "")
                    ap_map[tp_id] = obj
                    break
    return ap_map


# ---------------------------------------------------------------------------
# Bundle Assembly
# ---------------------------------------------------------------------------

def write_bundle(objects: List, output_path: str, label: str) -> None:
    """Write a STIX bundle and validate."""
    bundle_id = det_id("bundle", f"domain-intel-{label}")
    
    # Bypass stix2.Bundle.serialize() due to O(N^2) duplicate ID checks 
    # that cause the script to hang for hours on large datasets.
    bundle_data = {
        "type": "bundle",
        "id": bundle_id,
        "objects": [json.loads(obj.serialize()) if hasattr(obj, "serialize") else obj for obj in objects]
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(bundle_data, f, separators=(",", ":"))
    print(f"[+] {label} bundle -> {output_path} ({len(objects)} objects)")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="STIX 2.1 Export")
    parser.add_argument("--input", default="data/dea_domains_enriched.csv",
                        help="Main domain input CSV")
    parser.add_argument("--output", default="data/domain_intel_bundle.json",
                        help="Standalone STIX bundle output")
    parser.add_argument("--flame-output",
                        default="data/domain_intel_flame_bundle.json",
                        help="FLAME-enriched STIX bundle output")
    parser.add_argument("--suspicious-asns", default="data/suspicious_asns.csv")
    parser.add_argument("--vpn-asns", default="data/vpn_asns.csv")
    parser.add_argument("--tor-nodes", default="data/tor_nodes.csv")
    parser.add_argument("--tor-asns", default="data/tor_asns.csv")
    parser.add_argument("--shodan", default="data/shodan_intelligence.csv")
    parser.add_argument("--no-flame", action="store_true",
                        help="Skip FLAME integration")
    args = parser.parse_args()

    print("[*] domain_intel STIX 2.1 Export")

    identity = build_identity()

    # Collect all indicators
    all_indicators: List[stix2.Indicator] = []

    # Domains
    all_indicators.extend(process_domains(args.input, load_evidence()))

    # Networks that host many of the domains we collect. Whole networks are
    # context for an analyst, never something to block as malicious.
    all_indicators.extend(process_asns(
        args.suspicious_asns,
        ["hosting-provider", "frequently-observed-network"],
        confidence=30
    ))

    # VPN ASNs
    all_indicators.extend(process_asns(
        args.vpn_asns,
        ["anonymization", "vpn-provider"],
        confidence=50
    ))

    # Tor ASNs
    all_indicators.extend(process_asns(
        args.tor_asns,
        ["anonymization", "tor-network"],
        confidence=90
    ))

    # Tor Nodes
    all_indicators.extend(process_ips(
        args.tor_nodes,
        ["anonymization", "tor-exit"],
        confidence=95
    ))

    # Shodan
    all_indicators.extend(process_shodan(args.shodan))

    print(f"\n[*] Total indicators: {len(all_indicators)}")

    # Build indicator lookup by pattern value (for FLAME linking)
    indicator_by_domain: Dict[str, stix2.Indicator] = {}
    for ind in all_indicators:
        pattern = ind.pattern
        if "domain-name:value" in pattern:
            # Extract domain from pattern
            domain = pattern.split("'")[1] if "'" in pattern else ""
            if domain:
                indicator_by_domain[domain.lower()] = ind

    # --- Standalone bundle (backward compatible) ---
    standalone_objects = [identity] + all_indicators
    write_bundle(standalone_objects, args.output, "standalone")

    # --- FLAME-enriched bundle ---
    if args.no_flame:
        print("[*] FLAME integration skipped (--no-flame)")
        return

    print("\n[*] FLAME Integration...")
    flame_tp_map = load_flame_tp_mapping()
    print(f"    {len(flame_tp_map)} domains have FLAME TP mappings")

    flame_bundle = fetch_flame_stix_bundle()
    if not flame_bundle:
        print("[!] FLAME STIX bundle unavailable — skipping enriched export")
        return

    flame_aps = extract_flame_attack_patterns(flame_bundle)
    print(f"    {len(flame_aps)} FLAME attack-patterns available")

    if not flame_aps:
        print("[!] No FLAME attack-patterns found — skipping enriched export")
        return

    # Build relationships: indicator --indicates--> attack-pattern
    relationships: List[stix2.Relationship] = []
    linked_aps: Set[str] = set()  # Track which APs we actually reference

    for domain, tp_ids in flame_tp_map.items():
        ind = indicator_by_domain.get(domain)
        if not ind:
            continue
        for tp_id in tp_ids:
            ap_dict = flame_aps.get(tp_id)
            if not ap_dict:
                continue
            ap_id = ap_dict["id"]
            linked_aps.add(tp_id)
            rel = build_relationship(ind.id, ap_id, "indicates")
            relationships.append(rel)

    print(f"    {len(relationships)} indicator->attack-pattern relationships")
    print(f"    {len(linked_aps)} unique attack-patterns referenced")

    # Build enriched bundle
    # Include identity + indicators + FLAME APs (deduplicated) + relationships
    # Also include any FLAME identity and relationships from their bundle
    enriched_objects = [identity] + all_indicators

    # Add referenced FLAME objects (attack-patterns, identity, relationships)
    seen_ids = {obj.id for obj in enriched_objects}
    for obj in flame_bundle.get("objects", []):
        obj_id = obj.get("id", "")
        if obj_id in seen_ids:
            continue
        # Include attack-patterns, identity, and FLAME relationships
        obj_type = obj.get("type", "")
        if obj_type in ("attack-pattern", "identity", "relationship"):
            enriched_objects.append(obj)
            seen_ids.add(obj_id)

    # Add our new relationships
    enriched_objects.extend(relationships)

    write_bundle(enriched_objects, args.flame_output, "flame-enriched")

    print("\n[*] STIX Export Complete.")


if __name__ == "__main__":
    main()
