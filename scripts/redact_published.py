#!/usr/bin/env python3
"""
redact_published.py

Last step before the pipeline commits: replaces the email addresses it collected
with short one-way identifiers. Everything under data/ and docs/data/ is public,
and DNS contact addresses often belong to individuals. The identifier still
shows which domains share a contact, which is all the pivoting needs.

Usage:
    python scripts/redact_published.py
"""

import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from enrich_pivot import HISTORY_FILE, load_history, save_history, selector_id

# Files holding collected addresses, and the column they are in.
FILES = {
    "data/enriched_candidates.csv": "soa_email",
    "docs/data/enriched_candidates.csv": "soa_email",
}


def redact_csv(path: str, column: str) -> int:
    """Replace every address in *column* of *path*. Returns how many changed."""
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames or []
        rows = list(reader)
    if column not in fieldnames:
        return 0

    changed = 0
    for row in rows:
        value = (row[column] or "").strip()
        if value and not value.startswith("soa:"):
            row[column] = selector_id(value)
            changed += 1
    if changed:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
        os.replace(tmp, path)
    return changed


def main():
    for path, column in FILES.items():
        if os.path.exists(path):
            print(f"[*] {path}: {redact_csv(path, column)} addresses replaced")
    if os.path.exists(HISTORY_FILE) and os.path.getsize(HISTORY_FILE) > 2:
        history = load_history()
        if not history:  # unreadable: do not overwrite it, and do not publish it
            sys.exit(f"[!] {HISTORY_FILE} could not be read")
        save_history(history)


if __name__ == "__main__":
    main()
