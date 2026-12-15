#!/usr/bin/env python3
"""One-time migration: move every sample binary from git into the sample store.

Reads the .crx/.xpi blobs straight from git objects (no checkout needed),
checks each one (empty file? is the CRX really signed for that extension ID?),
matches them to database.json, uploads every sample a record needs as an
encrypted zip under its SHA-256, and optionally writes the corrected
database.json. Records whose file is empty or belongs to another extension
are pointed at a correct copy when one exists, otherwise marked
sample_available: false. Everything changed is listed in --report.

Examples
  # Check only: hash every sample at upstream/main and report problems.
  python scripts/migrate_samples.py --ref upstream/main --include-history --report migration-report.json

  # Upload to the store named in storage.json and update database.json.
  # Credentials: see the store classes in mbxlib.py (STORE_GITHUB_TOKEN, STORE_S3_*).
  python scripts/migrate_samples.py --ref upstream/main --include-history --dest store --update-db

Uploads are idempotent: samples already in the store are skipped, so the
script can be re-run after an interruption.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath

import mbxlib

# Directory -> collection_method. "samples" is the flat layout used in some forks.
SAMPLE_DIRS = {
    "AutomatedExtensions": "automated",
    "Malicious Browser Extensions": "manual",
    "samples": None,
}


def git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(mbxlib.REPO_ROOT), *args], check=True, capture_output=True
    ).stdout


def list_samples(ref: str, dirs: list[str]):
    """Yield (oid, size, path) for every sample file under dirs at ref."""
    out = git("ls-tree", "-r", "-z", "-l", ref, "--", *dirs)
    for entry in out.split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        _mode, kind, oid, size = meta.split()
        path = path.decode()
        if kind != b"blob" or PurePosixPath(path).suffix.lower().lstrip(".") not in mbxlib.PACKAGE_FORMATS:
            continue
        yield oid.decode(), int(size), path


def list_history_only(ref: str, tip_oids: set[str]):
    """Yield (oid, path) for sample blobs that exist in history but not at ref."""
    seen = set()
    for line in git("rev-list", "--objects", ref).decode().splitlines():
        oid, _, path = line.partition(" ")
        if not path or oid in tip_oids or oid in seen:
            continue
        if PurePosixPath(path).suffix.lower().lstrip(".") in mbxlib.PACKAGE_FORMATS:
            seen.add(oid)
            yield oid, path


class BlobReader:
    """Streams blobs out of git with a single `git cat-file --batch` process."""

    def __init__(self):
        self.proc = subprocess.Popen(
            ["git", "-C", str(mbxlib.REPO_ROOT), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read(self, oid: str) -> bytes:
        self.proc.stdin.write(oid.encode() + b"\n")
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            raise RuntimeError(f"unexpected cat-file header for {oid}: {header!r}")
        data = self.proc.stdout.read(int(header[2]))
        self.proc.stdout.read(1)  # trailing newline
        return data

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


def first_added(ref: str, path: str) -> str:
    out = git("log", "-1", "--diff-filter=A", "--format=%as", ref, "--", path).decode().strip()
    return out or time.strftime("%Y-%m-%d")




def scan(ref: str, dirs: list[str], limit: int | None, include_history: bool) -> list[dict]:
    """Pass 1: hash and identify every sample blob. Keeps only metadata in memory."""
    entries = [(oid, size, path, True) for oid, size, path in list_samples(ref, dirs)]
    if limit:
        entries = entries[:limit]
    if include_history:
        tip = {oid for oid, *_ in entries}
        entries += [(oid, None, path, False) for oid, path in list_history_only(ref, tip)]

    reader = BlobReader()
    files = []
    for n, (oid, size, path, at_tip) in enumerate(entries, 1):
        p = PurePosixPath(path)
        fmt = p.suffix.lower().lstrip(".")
        data = reader.read(oid)
        if fmt == "crx":
            owners = mbxlib.crx_ids(data) or set()
        else:
            owners = {p.stem}  # Firefox add-on IDs are not derivable from the file name check
        files.append({
            "oid": oid, "path": path, "stem": p.stem, "format": fmt, "size": len(data),
            "sha256": mbxlib.sha256_hex(data), "at_tip": at_tip,
            "problem": mbxlib.check_package(data, p.stem, fmt),
            "owners": {o.lower() for o in owners} if data else set(),
            "method": SAMPLE_DIRS.get(p.parts[0]),
        })
        if n % 100 == 0:
            print(f"  scanned {n}/{len(entries)}", file=sys.stderr)
    reader.close()
    return files


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ref", default="HEAD", help="git ref to read samples from (default: HEAD)")
    ap.add_argument("--dirs", nargs="+", default=list(SAMPLE_DIRS), help="sample directories in the tree")
    ap.add_argument("--dest", default="none", help="store (the backend in storage.json), local:<dir>, or none for a dry run (default)")
    ap.add_argument("--update-db", action="store_true", help="write corrected database.json")
    ap.add_argument("--include-history", action="store_true",
                    help="also upload valid samples that were deleted from the tree but remain in git history")
    ap.add_argument("--limit", type=int, help="process only the first N samples (for testing)")
    ap.add_argument("--jobs", type=int, default=4, help="parallel archive/upload workers")
    ap.add_argument("--report", help="write a JSON report to this path")
    args = ap.parse_args()

    cfg = mbxlib.load_storage_config()
    store = mbxlib.open_store(args.dest, cfg)
    db = mbxlib.load_db()

    files = scan(args.ref, args.dirs, args.limit, args.include_history)
    tip_files = [f for f in files if f["at_tip"]]
    print(f"{len(tip_files)} sample files at {args.ref}, {len(files) - len(tip_files)} more in history",
          file=sys.stderr)

    # A file is evidence for every extension ID it is signed for, wherever it is stored.
    by_owner: dict[str, list[dict]] = defaultdict(list)
    for f in files:
        if f["size"] and (f["format"] != "crx" or f["owners"]):
            for owner in f["owners"]:
                by_owner[owner].append(f)

    report = {
        "ref": args.ref,
        "files_at_tip": len(tip_files),
        "bytes_at_tip": sum(f["size"] for f in tip_files),
        "bad_files": [{"path": f["path"], "sha256": f["sha256"], "problem": f["problem"]}
                      for f in files if f["problem"]],
        "records_reassigned": [],   # record now points at a correctly identified copy stored under another name
        "records_unavailable": [],  # no valid sample for this record
        "records_added": [],        # valid sample with no record
        "uploaded": 0,
        "already_in_store": 0,
    }

    used: dict[str, dict] = {}  # sha256 -> file to upload
    claimed_owners: set[str] = set()
    for rec in db["extensions"]:
        ext_id = rec["extension_id"]
        claimed_owners.add(ext_id.lower())
        candidates = [f for f in by_owner.get(ext_id.lower(), []) if not f["problem"] or f["stem"] != ext_id]
        candidates.sort(key=lambda f: (f["sha256"] != rec.get("crx_sha256"), f["stem"] != ext_id, not f["at_tip"]))
        chosen = candidates[0] if candidates else None

        if chosen is None:
            report["records_unavailable"].append({"extension_id": ext_id, "had_sha256": rec.get("crx_sha256")})
            if args.update_db:
                rec["crx_sha256"] = None
                rec["size_bytes"] = None
                rec["sample_available"] = False
            continue

        if chosen["stem"] != ext_id or chosen["sha256"] != rec.get("crx_sha256"):
            report["records_reassigned"].append({
                "extension_id": ext_id, "from_sha256": rec.get("crx_sha256"),
                "to_sha256": chosen["sha256"], "found_at": chosen["path"],
            })
        used[chosen["sha256"]] = chosen
        if args.update_db:
            rec["crx_sha256"] = chosen["sha256"]
            rec["size_bytes"] = chosen["size"]
            if chosen["method"]:
                rec["collection_method"] = chosen["method"]
            rec.pop("sample_available", None)

    # Valid samples of extensions that have no record at all.
    for f in files:
        if f["problem"] or not f["at_tip"]:
            continue
        for owner in sorted(f["owners"] - claimed_owners):
            claimed_owners.add(owner)
            used[f["sha256"]] = f
            report["records_added"].append({"extension_id": owner, "sha256": f["sha256"], "path": f["path"]})
            if args.update_db:
                rec = {
                    "extension_id": owner,
                    "browser_family": mbxlib.PACKAGE_FORMATS[f["format"]],
                    "package_format": f["format"],
                    "source_url": None,
                    "date_reported": None,
                    "date_added": first_added(args.ref, f["path"]),
                    "crx_sha256": f["sha256"],
                    "size_bytes": f["size"],
                }
                if f["method"]:
                    rec["collection_method"] = f["method"]
                db["extensions"].append(rec)

    if args.include_history:
        for f in files:
            if not f["at_tip"] and not f["problem"]:
                used.setdefault(f["sha256"], f)

    if store is not None:
        lock = threading.Lock()

        def store_one(f: dict, data: bytes):
            key = mbxlib.object_key(f["sha256"], cfg)
            if store.exists(key):
                with lock:
                    report["already_in_store"] += 1
                return
            body = mbxlib.make_archive(data, f["sha256"], f["format"], cfg)
            store.put(key, body, {"sha256": f["sha256"], "package-format": f["format"]})
            with lock:
                report["uploaded"] += 1

        reader = BlobReader()
        slots = threading.BoundedSemaphore(args.jobs * 2)  # caps samples held in memory

        def task(f, data):
            try:
                store_one(f, data)
            finally:
                slots.release()

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = []
            for n, f in enumerate(used.values(), 1):
                slots.acquire()
                futures.append(pool.submit(task, f, reader.read(f["oid"])))
                if n % 50 == 0:
                    print(f"  stored {n}/{len(used)}", file=sys.stderr)
            for fut in futures:
                fut.result()
        reader.close()

    if args.update_db:
        mbxlib.refresh_totals(db)
        mbxlib.save_db(db)

    report["objects_needed"] = len(used)
    report["bytes_needed"] = sum(f["size"] for f in used.values())
    summary = {k: (len(v) if isinstance(v, list) else v) for k, v in report.items()}
    print(json.dumps(summary, indent=2))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
