#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = ["pyzipper>=0.3.6"]
# ///
"""Download malicious extension samples from the MaliciousBrowserExtensions dataset.

Samples are stored as AES-encrypted zips (password: infected), named by the
SHA-256 of the extension package. Every download is decrypted in memory and
checked against the hash in database.json before it is kept.

By default the encrypted zips are saved, so antivirus software and browsers
leave them alone. Use --extract only inside an isolated analysis environment.

Examples
  uv run scripts/fetch_samples.py --list --browser firefox
  uv run scripts/fetch_samples.py --id nppjmiadmakeigiagilkfffplihgjlec
  uv run scripts/fetch_samples.py --since 2026-11-01 --out ./samples
  uv run scripts/fetch_samples.py --all --jobs 8

Without uv:  pip install pyzipper && python3 scripts/fetch_samples.py ...
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_DB_URL = "https://raw.githubusercontent.com/GherardoFiori/MaliciousBrowserExtensions/main/database.json"
DEFAULT_STORAGE_URL = "https://raw.githubusercontent.com/GherardoFiori/MaliciousBrowserExtensions/main/storage.json"
USER_AGENT = "MaliciousBrowserExtensions-fetch/1.0"


def read_json(location: str):
    if location.startswith(("http://", "https://", "file://")):
        req = urllib.request.Request(location, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)
    with open(location, encoding="utf-8") as fh:
        return json.load(fh)


def local_or_remote(name: str, remote: str) -> str:
    for candidate in (Path.cwd() / name, HERE.parent / name):
        if candidate.exists():
            return str(candidate)
    return remote


def select(records: list[dict], args) -> list[dict]:
    ids = {i.lower() for i in args.id or []}
    out = []
    for r in records:
        if r.get("sample_available") is False or not r.get("crx_sha256"):
            continue
        if ids and r["extension_id"].lower() not in ids:
            continue
        if args.browser and r.get("browser_family") != args.browser:
            continue
        if args.format and r.get("package_format") != args.format:
            continue
        if args.since and (r.get("date_added") or "") < args.since:
            continue
        if args.until and (r.get("date_added") or "") > args.until:
            continue
        if args.source and args.source.lower() not in (r.get("source_url") or "").lower():
            continue
        out.append(r)
    return out[: args.limit] if args.limit else out


def download(rec: dict, storage: dict, base_url: str, out_dir: Path, extract: bool) -> str:
    import pyzipper

    sha = rec["crx_sha256"]
    fmt = rec.get("package_format", "crx")
    safe_id = "".join(c if c.isalnum() or c in "@._-" else "_" for c in rec["extension_id"])
    dest = out_dir / (f"{safe_id}.{fmt}" if extract else f"{safe_id}.{fmt}.zip")
    if dest.exists():
        return f"exists   {dest.name}"

    key = storage["key_template"].format(prefix=sha[:2], sha256=sha)
    req = urllib.request.Request(f"{base_url.rstrip('/')}/{key}", headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=300) as resp:
        blob = resp.read()

    with pyzipper.AESZipFile(io.BytesIO(blob)) as zf:
        zf.setpassword(storage["archive"]["password"].encode())
        names = zf.namelist()
        if len(names) != 1:
            raise ValueError(f"{rec['extension_id']}: expected one file in archive, found {len(names)}")
        data = zf.read(names[0])
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha:
        raise ValueError(f"{rec['extension_id']}: SHA-256 mismatch (expected {sha}, got {actual})")

    tmp = dest.with_name(dest.name + ".part")
    tmp.write_bytes(data if extract else blob)
    os.replace(tmp, dest)
    return f"ok       {dest.name}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sel = ap.add_argument_group("which samples")
    sel.add_argument("--id", action="append", help="extension ID (repeatable)")
    sel.add_argument("--browser", help="browser_family, e.g. chrome or firefox")
    sel.add_argument("--format", help="package_format, e.g. crx or xpi")
    sel.add_argument("--since", help="date_added on or after YYYY-MM-DD")
    sel.add_argument("--until", help="date_added on or before YYYY-MM-DD")
    sel.add_argument("--source", help="text that source_url must contain, e.g. thehackernews")
    sel.add_argument("--all", action="store_true", help="every available sample")
    sel.add_argument("--limit", type=int, help="at most N samples")
    ap.add_argument("--list", action="store_true", help="print matching records and exit")
    ap.add_argument("--out", default="downloaded-samples", help="output directory (default: downloaded-samples)")
    ap.add_argument("--extract", action="store_true", help="save the raw .crx/.xpi instead of the encrypted zip")
    ap.add_argument("--jobs", type=int, default=4, help="parallel downloads (default: 4)")
    ap.add_argument("--db", help="database.json path or URL (default: local copy, else GitHub)")
    ap.add_argument("--storage", help="storage.json path or URL (default: local copy, else GitHub)")
    ap.add_argument("--base-url", help="sample store URL (default: MBX_BASE_URL or storage.json)")
    args = ap.parse_args()

    filtered = any([args.id, args.browser, args.format, args.since, args.until, args.source])
    if not (filtered or args.all or args.list):
        ap.error("choose samples with --id/--browser/--format/--since/--until/--source, or pass --all")

    db = read_json(args.db or local_or_remote("database.json", DEFAULT_DB_URL))
    storage = read_json(args.storage or local_or_remote("storage.json", DEFAULT_STORAGE_URL))
    base_url = args.base_url or os.environ.get("MBX_BASE_URL") or storage["public_base_url"]
    records = select(db["extensions"], args)

    if args.list:
        for r in records:
            print(f"{r['extension_id']}\t{r.get('browser_family')}\t{r.get('date_added')}\t"
                  f"{r.get('size_bytes') or ''}\t{r.get('source_url') or ''}")
        print(f"{len(records)} samples", file=sys.stderr)
        return 0

    total = sum(r.get("size_bytes") or 0 for r in records)
    size = f" (~{total / 1e6:,.0f} MB)" if total else ""
    print(f"Downloading {len(records)} samples{size} to {args.out}/", file=sys.stderr)
    if args.extract:
        print("WARNING: writing live malware. Use an isolated analysis environment.", file=sys.stderr)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    failures = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(download, r, storage, base_url, out_dir, args.extract): r for r in records}
        for fut in as_completed(futures):
            try:
                print(fut.result())
            except Exception as exc:  # report and keep going
                failures += 1
                print(f"FAILED   {futures[fut]['extension_id']}: {exc}", file=sys.stderr)
    print(f"{len(records) - failures} ok, {failures} failed", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
