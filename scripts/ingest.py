#!/usr/bin/env python3
"""Add new samples: check them, upload them to the sample store and append them to database.json.

This replaces committing .crx/.xpi files to git. The n8n pipeline (or a
person) calls the "Ingest samples" GitHub workflow, which runs this script
and commits only the database change.

Input is JSON, from --payload, the MBX_PAYLOAD environment variable, or
built from --file/--url and the metadata flags. Either one sample or
{"samples": [...]}. Fields per sample:

  extension_id       required. Chrome: 32 chars a-p. Firefox: add-on ID.
  download_url       URL of the .crx/.xpi (or use --file for a local file)
  source_url         report where the extension was disclosed
  date_reported      YYYY-MM-DD
  browser_family     chrome | firefox | ...   (default: from package format)
  package_format     crx | xpi                (default: detected from the file)
  collection_method  automated | manual       (default: automated)

A sample is rejected, and nothing is stored, when the file is empty, is not
a valid package, or (for CRX) is signed for a different extension ID.

Exit code: 0 if every sample was added or already present, 1 if any was
rejected. Accepted samples are written even when others are rejected.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.request

import mbxlib

MAX_BYTES = 500 * 1024 * 1024
CHROME_ID = re.compile(r"^[a-p]{32}$")


def fetch(url: str) -> bytes:
    if not url.startswith(("https://", "http://")):
        raise ValueError(f"unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "MaliciousBrowserExtensions-ingest/1.0"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"file larger than {MAX_BYTES // (1024 * 1024)} MB")
    return data


def detect_format(data: bytes) -> str | None:
    if data[:4] == b"Cr24":
        return "crx"
    if data[:2] == b"PK":
        return "xpi"
    return None


def ingest_one(sample: dict, db: dict, store, cfg: dict, file_bytes: bytes | None = None) -> tuple[str, str]:
    ext_id = (sample.get("extension_id") or "").strip()
    if not ext_id or "/" in ext_id or ext_id.startswith("."):
        raise ValueError(f"invalid extension_id {ext_id!r}")

    data = file_bytes if file_bytes is not None else fetch(sample["download_url"])
    if not data:
        raise ValueError("empty file")
    fmt = sample.get("package_format") or detect_format(data)
    if fmt not in mbxlib.PACKAGE_FORMATS:
        raise ValueError(f"unknown package format {fmt!r}")
    browser = sample.get("browser_family") or mbxlib.PACKAGE_FORMATS[fmt]
    if browser == "chrome":
        ext_id = ext_id.lower()
        if not CHROME_ID.match(ext_id):
            raise ValueError(f"{ext_id!r} is not a Chrome extension ID")

    problem = mbxlib.check_package(data, ext_id, fmt)
    if problem:
        raise ValueError(problem)

    sha = mbxlib.sha256_hex(data)
    same_id = [r for r in db["extensions"] if r["extension_id"] == ext_id]
    if any(r.get("crx_sha256") == sha for r in same_id):
        return ext_id, "already present"

    key = mbxlib.object_key(sha, cfg)
    if store is not None and not store.exists(key):
        store.put(key, mbxlib.make_archive(data, sha, fmt, cfg),
                  {"extension-id": ext_id, "sha256": sha, "package-format": fmt})

    fields = {
        "browser_family": browser,
        "package_format": fmt,
        "source_url": sample.get("source_url") or None,
        "date_reported": sample.get("date_reported") or None,
        "crx_sha256": sha,
        "size_bytes": len(data),
        "collection_method": sample.get("collection_method") or "automated",
    }
    placeholder = next((r for r in same_id if r.get("sample_available") is False), None)
    if placeholder is not None:  # record existed without a usable sample
        placeholder.update({k: v for k, v in fields.items() if v is not None or k not in placeholder})
        placeholder.pop("sample_available", None)
        return ext_id, "sample restored"

    db["extensions"].append({
        "extension_id": ext_id,
        "browser_family": fields["browser_family"],
        "package_format": fields["package_format"],
        "source_url": fields["source_url"],
        "date_reported": fields["date_reported"],
        "date_added": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "crx_sha256": sha,
        "size_bytes": fields["size_bytes"],
        "collection_method": fields["collection_method"],
    })
    return ext_id, "new version added" if same_id else "added"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--payload", help="JSON payload (default: MBX_PAYLOAD environment variable)")
    ap.add_argument("--file", help="local .crx/.xpi to add, with --extension-id")
    ap.add_argument("--url", help="URL of a .crx/.xpi to add, with --extension-id")
    ap.add_argument("--extension-id")
    ap.add_argument("--source-url")
    ap.add_argument("--date-reported")
    ap.add_argument("--collection-method", choices=["automated", "manual"])
    ap.add_argument("--dest", default="store", help="store (default: the backend in storage.json), local:<dir>, or none")
    ap.add_argument("--summary", help="append a markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY)")
    args = ap.parse_args()

    file_bytes = None
    if args.file or args.url:
        sample = {
            "extension_id": args.extension_id, "download_url": args.url,
            "source_url": args.source_url, "date_reported": args.date_reported,
            "collection_method": args.collection_method or ("manual" if args.file else None),
        }
        samples = [sample]
        if args.file:
            with open(args.file, "rb") as fh:
                file_bytes = fh.read()
    else:
        raw = args.payload or os.environ.get("MBX_PAYLOAD")
        if not raw:
            ap.error("give --payload, MBX_PAYLOAD, --file or --url")
        payload = json.loads(raw)
        samples = payload["samples"] if isinstance(payload, dict) and "samples" in payload else [payload]

    cfg = mbxlib.load_storage_config()
    store = mbxlib.open_store(args.dest, cfg)
    db = mbxlib.load_db()

    results, rejected = [], 0
    for sample in samples:
        try:
            ext_id, outcome = ingest_one(sample, db, store, cfg, file_bytes)
        except Exception as exc:  # one bad sample must not block the rest
            rejected += 1
            ext_id, outcome = sample.get("extension_id"), f"REJECTED: {exc}"
        results.append((ext_id, outcome))
        print(f"{ext_id}: {outcome}")

    if any(o in ("added", "new version added", "sample restored") for _, o in results):
        mbxlib.refresh_totals(db)
        mbxlib.save_db(db)

    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write("| Extension | Result |\n|---|---|\n")
            fh.writelines(f"| `{i}` | {o} |\n" for i, o in results)
    return 1 if rejected else 0


if __name__ == "__main__":
    sys.exit(main())
