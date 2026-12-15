#!/usr/bin/env python3
"""Check the repository: database.json is valid and no sample binaries are committed.

  python scripts/validate.py                  # schema + consistency + no binaries in git
  python scripts/validate.py --check-store    # also confirm every sample can be downloaded
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import mbxlib


def check_schema(db: dict) -> list[str]:
    try:
        import jsonschema
    except ImportError:
        return ["jsonschema is not installed (pip install -r requirements.txt)"]
    with open(mbxlib.REPO_ROOT / "schema" / "database.schema.json", encoding="utf-8") as fh:
        schema = json.load(fh)
    validator = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
            for e in sorted(validator.iter_errors(db), key=lambda e: list(map(str, e.absolute_path)))[:50]]


def check_consistency(db: dict) -> list[str]:
    errors = []
    recs = db["extensions"]
    available = [r for r in recs if r.get("sample_available") is not False]
    if db["total_samples"] != len(available):
        errors.append(f"total_samples is {db['total_samples']} but {len(available)} records have a sample")
    for r in recs:
        has_sample = r.get("sample_available") is not False
        if has_sample and not r.get("crx_sha256"):
            errors.append(f"{r['extension_id']}: no crx_sha256 but sample_available is not false")
        if r.get("crx_sha256") == mbxlib.EMPTY_SHA256:
            errors.append(f"{r['extension_id']}: crx_sha256 is the hash of an empty file")
    dupes = Counter((r["extension_id"], r.get("crx_sha256")) for r in recs)
    errors += [f"{i}: listed {n} times with the same hash" for (i, _), n in dupes.items() if n > 1]
    return errors


def check_no_binaries() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(mbxlib.REPO_ROOT), "ls-files", "-z", "--", "*.crx", "*.xpi"],
        capture_output=True, check=True,
    ).stdout
    files = [f.decode() for f in out.split(b"\0") if f]
    if not files:
        return []
    return [f"{len(files)} sample binaries are committed (samples belong in the sample store, see scripts/ingest.py), "
            f"e.g. {files[0]}"]


def check_store(db: dict, cfg: dict, base_url: str) -> list[str]:
    def head(rec):
        key = mbxlib.object_key(rec["crx_sha256"], cfg)
        req = urllib.request.Request(f"{base_url.rstrip('/')}/{key}", method="HEAD",
                                     headers={"User-Agent": "MaliciousBrowserExtensions-validate/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=60):
                return None
        except urllib.error.HTTPError as exc:
            return f"{rec['extension_id']}: {key} -> HTTP {exc.code}"
        except urllib.error.URLError as exc:
            return f"{rec['extension_id']}: {key} -> {exc.reason}"

    recs = [r for r in db["extensions"] if r.get("sample_available") is not False and r.get("crx_sha256")]
    unique = list({r["crx_sha256"]: r for r in recs}.values())
    with ThreadPoolExecutor(max_workers=16) as pool:
        return [e for e in pool.map(head, unique) if e]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check-store", action="store_true", help="HEAD every sample at its public URL")
    ap.add_argument("--base-url", help="override storage.json public_base_url")
    args = ap.parse_args()

    db = mbxlib.load_db()
    cfg = mbxlib.load_storage_config()
    sections = {
        "schema": check_schema(db),
        "consistency": check_consistency(db),
        "binaries in git": check_no_binaries(),
    }
    if args.check_store:
        sections["store"] = check_store(db, cfg, args.base_url or cfg["public_base_url"])

    failed = False
    for name, errors in sections.items():
        print(f"{'FAIL' if errors else 'ok  '} {name}")
        for e in errors:
            print(f"     {e}")
        failed |= bool(errors)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
