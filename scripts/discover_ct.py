#!/usr/bin/env python3
"""
discover_ct.py

Discovery module using Certificate Transparency (CT) Logs.
Finds subdomains and related infrastructure by monitoring SSL certificate issuance.

Source: crt.sh (free, public, frequently overloaded, so requests are retried).

The Censys backup was removed: its legacy search API was decommissioned on
2026-09-30 and had been answering 403 since. The run fails if no target could be
queried, so an outage is not mistaken for "no certificates found".

Usage:
  python discover_ct.py --input config/targets.txt --output data/discovered_certs.csv
"""

import argparse
import csv
import os
import sys
import time
import requests
import logging
from typing import Set, Dict, List
from urllib.parse import quote

# Logging
logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

# Constants
CRTSH_URL = "https://crt.sh/?q={}&output=json"
CRTSH_ATTEMPTS = 3

class CTDiscoverer:
    def __init__(self, output_file: str):
        self.output_file = output_file
        self.found_domains: Set[str] = set()
        self.failed_targets: List[str] = []
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "DomainIntel-CT/1.0"})

    def query_crtsh(self, target: str) -> List[Dict]:
        """Queries crt.sh for %.target"""
        query = f"%.{target}"
        url = CRTSH_URL.format(quote(query))
        logger.info(f"Querying crt.sh for {query}...")

        for attempt in range(1, CRTSH_ATTEMPTS + 1):
            try:
                # crt.sh is often slow, give it time
                resp = self.session.get(url, timeout=60)
                if resp.status_code == 200:
                    return resp.json()
                problem = f"HTTP {resp.status_code}"
            except ValueError:
                problem = "non-JSON reply"
            except requests.RequestException as e:
                problem = type(e).__name__
            logger.warning(f"crt.sh attempt {attempt}/{CRTSH_ATTEMPTS} failed: {problem}")
            if attempt < CRTSH_ATTEMPTS:
                time.sleep(5 * 2 ** (attempt - 1))

        return None  # Could not be asked; not the same as "nothing found"

    def process_target(self, target: str):
        logger.info(f"Scanning target: {target}")
        
        data = self.query_crtsh(target)
        if data is None:
            logger.error(f"crt.sh unavailable; {target} was not checked")
            self.failed_targets.append(target)
            return

        if not data:
            return

        count = 0
        for entry in data:
            # crt.sh returns 'name_value' (can be multi-line string)
            raw_name = entry.get("name_value", "")
            issuer = entry.get("issuer_name", "Unknown")
            
            # Split multi-line names
            subdomains = raw_name.split("\n")
            for sub in subdomains:
                sub = sub.strip().lower()
                # Remove wildcards
                sub = sub.replace("*.", "")
                
                if sub and sub not in self.found_domains:
                    self.found_domains.add(sub)
                    self.write_result(sub, issuer, "CT_Log")
                    count += 1
        
        logger.info(f"Found {count} new certs for {target}")

    def write_result(self, domain, issuer, source):
        with open(self.output_file, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([domain, issuer, source, time.strftime("%Y-%m-%d")])

    def run(self, input_file):
        # Init CSV
        with open(self.output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["domain", "issuer", "source", "date"])

        # Read Targets
        targets = []
        if os.path.exists(input_file):
            with open(input_file, "r") as f:
                targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        else:
            logger.warning(f"Input file {input_file} not found.")
            return False

        for t in targets:
            self.process_target(t)
            # Gentle sleep between targets for crt.sh
            time.sleep(1.0)

        if self.failed_targets:
            logger.error(f"{len(self.failed_targets)}/{len(targets)} targets not checked")
        return bool(targets) and len(self.failed_targets) == len(targets)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="config/targets.txt")
    parser.add_argument("--output", default="data/discovered_certs.csv")
    args = parser.parse_args()

    discoverer = CTDiscoverer(args.output)
    if discoverer.run(args.input):
        sys.exit(1)

if __name__ == "__main__":
    main()
