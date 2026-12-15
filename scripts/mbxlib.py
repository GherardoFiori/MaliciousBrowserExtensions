"""Shared helpers for the maintainer scripts (migrate, ingest, validate).

Samples are not stored in git. Each sample is an AES-256 encrypted zip
(password "infected") addressed by the SHA-256 of the original .crx/.xpi
file, kept in the store that storage.json names. database.json is the index.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = REPO_ROOT / "database.json"
STORAGE_PATH = REPO_ROOT / "storage.json"

PACKAGE_FORMATS = {"crx": "chrome", "xpi": "firefox"}


# --------------------------------------------------------------------------- config

def load_storage_config(path: Path = STORAGE_PATH) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def object_key(sha256: str, cfg: dict | None = None) -> str:
    cfg = cfg or load_storage_config()
    return cfg["key_template"].format(prefix=sha256[:2], sha256=sha256)


def member_name(sha256: str, package_format: str, cfg: dict | None = None) -> str:
    cfg = cfg or load_storage_config()
    return cfg["archive"]["member_name"].format(sha256=sha256, package_format=package_format)


# --------------------------------------------------------------------------- database

def load_db(path: Path = DB_PATH) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save_db(db: dict, path: Path = DB_PATH) -> None:
    # Same layout n8n writes (JSON.stringify(db, null, 2) + newline) so diffs stay small.
    tmp = path.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(db, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)


def now_iso() -> str:
    now = _dt.datetime.now(_dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def refresh_totals(db: dict) -> None:
    db["total_samples"] = sum(1 for e in db["extensions"] if e.get("sample_available", True))
    db["last_updated"] = now_iso()


# --------------------------------------------------------------------------- package checks

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        byte = buf[i]
        i += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, i


def _proto_fields(buf: bytes):
    """Yield (field_number, bytes) for length-delimited fields of a protobuf message."""
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        field, wire = key >> 3, key & 7
        if wire == 2:
            n, i = _varint(buf, i)
            yield field, buf[i : i + n]
            i += n
        elif wire == 0:
            _, i = _varint(buf, i)
        else:
            return


def _id_from_bytes(raw: bytes) -> str:
    return "".join(chr(ord("a") + int(c, 16)) for c in raw.hex()[:32])


def crx_ids(data: bytes) -> set[str] | None:
    """The extension ID a CRX file belongs to (as a set), or None if it is not a CRX.

    CRX3 files carry their ID in the signed header (crx_id). They are also
    signed by the Chrome Web Store's publisher key, so IDs derived from the
    signing keys are only a fallback for files without a crx_id. CRX2 files
    have one key, which the ID is derived from.
    """
    if data[:4] != b"Cr24" or len(data) < 16:
        return None
    version = int.from_bytes(data[4:8], "little")
    try:
        if version == 2:
            key_len = int.from_bytes(data[8:12], "little")
            return {_id_from_bytes(hashlib.sha256(data[16 : 16 + key_len]).digest())}
        if version != 3:
            return None
        header_len = int.from_bytes(data[8:12], "little")
        declared: set[str] = set()
        from_keys: set[str] = set()
        for field, value in _proto_fields(data[12 : 12 + header_len]):
            if field in (2, 3):  # sha256_with_rsa / sha256_with_ecdsa proofs
                for sub, key in _proto_fields(value):
                    if sub == 1:
                        from_keys.add(_id_from_bytes(hashlib.sha256(key).digest()))
            elif field == 10000:  # signed_header_data -> crx_id
                for sub, crx_id in _proto_fields(value):
                    if sub == 1:
                        declared.add(_id_from_bytes(crx_id))
        return declared or from_keys
    except IndexError:
        return None


def check_package(data: bytes, extension_id: str, package_format: str) -> str | None:
    """Return a problem description, or None if the package looks right."""
    if not data:
        return "empty file"
    if package_format == "crx":
        ids = crx_ids(data)
        if ids is None:
            return "not a CRX file"
        if extension_id.lower() not in ids:
            return f"CRX belongs to {', '.join(sorted(ids))}"
    elif package_format == "xpi" and data[:2] != b"PK":
        return "not an XPI (zip) file"
    return None


# --------------------------------------------------------------------------- archives

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_archive(data: bytes, sha256: str, package_format: str, cfg: dict | None = None) -> bytes:
    import pyzipper  # maintainer dependency, see requirements.txt

    cfg = cfg or load_storage_config()
    buf = io.BytesIO()
    with pyzipper.AESZipFile(
        buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
    ) as zf:
        zf.setpassword(cfg["archive"]["password"].encode())
        zf.setencryption(pyzipper.WZ_AES, nbits=256)
        zf.writestr(member_name(sha256, package_format, cfg), data)
    return buf.getvalue()


def read_archive(blob: bytes, cfg: dict | None = None) -> tuple[str, bytes]:
    import pyzipper

    cfg = cfg or load_storage_config()
    with pyzipper.AESZipFile(io.BytesIO(blob)) as zf:
        zf.setpassword(cfg["archive"]["password"].encode())
        names = zf.namelist()
        if len(names) != 1:
            raise ValueError(f"expected one file in archive, found {len(names)}")
        return names[0], zf.read(names[0])


# --------------------------------------------------------------------------- stores
#
# A store saves an archive under a key built from storage.json's key_template,
# and the public URL of a sample is always <public_base_url>/<key>. That keeps
# the researcher side (fetch_samples.py) independent of the backend.

class GitHubReleasesStore:
    """Release assets of a GitHub repository.

    The key "samples-ab/<sha256>.zip" is asset <sha256>.zip of the release
    tagged samples-ab, which is created on first use. Bucketing by the first
    two hex characters keeps every release far below GitHub's 1,000 assets per
    release (256 releases, so roughly 256,000 samples in all).

    Environment: STORE_GITHUB_TOKEN (or GITHUB_TOKEN), a token with
    Contents: read & write on the store repository; optionally
    STORE_GITHUB_REPOSITORY to override storage.json.
    """

    API = "https://api.github.com"
    UPLOADS = "https://uploads.github.com"

    def __init__(self, cfg: dict):
        self.repo = os.environ.get("STORE_GITHUB_REPOSITORY") or cfg["github"]["repository"]
        self.token = os.environ.get("STORE_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if not self.token:
            raise SystemExit("missing environment variable: STORE_GITHUB_TOKEN (or GITHUB_TOKEN)")
        self.release_body = cfg["github"].get("release_body", "")
        self._releases: dict[str, tuple[int, set[str]]] = {}
        self._lock = threading.Lock()

    def _request(self, method: str, url: str, body: bytes | None = None,
                 content_type: str = "application/json", allow: tuple[int, ...] = ()):
        """Returns (status, parsed JSON or None). Retries rate limits and server errors."""
        for attempt in range(6):
            req = urllib.request.Request(url, data=body, method=method, headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "MaliciousBrowserExtensions-store/1.0",
                "Content-Type": content_type,
            })
            try:
                with urllib.request.urlopen(req, timeout=600) as resp:
                    raw = resp.read()
                    return resp.status, (json.loads(raw) if raw else None)
            except urllib.error.HTTPError as exc:
                if exc.code in allow:
                    return exc.code, None
                retryable = exc.code in (429, 500, 502, 503, 504) or (
                    exc.code == 403 and (exc.headers.get("Retry-After") or exc.headers.get("X-RateLimit-Remaining") == "0"))
                if not retryable or attempt == 5:
                    raise RuntimeError(f"{method} {url} -> HTTP {exc.code}: {exc.read()[:300]!r}") from None
                time.sleep(int(exc.headers.get("Retry-After") or 0) or 2 ** (attempt + 2))
        raise AssertionError("unreachable")

    def _release(self, tag: str) -> tuple[int, set[str]]:
        with self._lock:
            if tag in self._releases:
                return self._releases[tag]
            base = f"{self.API}/repos/{self.repo}/releases"
            status, rel = self._request("GET", f"{base}/tags/{tag}", allow=(404,))
            if status == 404:
                _, rel = self._request("POST", base, json.dumps({
                    "tag_name": tag, "name": f"Sample store {tag}", "body": self.release_body,
                    "prerelease": True, "make_latest": "false",
                }).encode())
            names: set[str] = set()
            page = 1
            while True:
                _, assets = self._request("GET", f"{base}/{rel['id']}/assets?per_page=100&page={page}")
                names.update(a["name"] for a in assets)
                if len(assets) < 100:
                    break
                page += 1
            self._releases[tag] = (rel["id"], names)
            return self._releases[tag]

    def exists(self, key: str) -> bool:
        tag, name = key.split("/", 1)
        return name in self._release(tag)[1]

    def put(self, key: str, body: bytes, metadata: dict[str, str]) -> None:
        tag, name = key.split("/", 1)
        release_id, names = self._release(tag)
        url = f"{self.UPLOADS}/repos/{self.repo}/releases/{release_id}/assets?{urllib.parse.urlencode({'name': name})}"
        status, _ = self._request("POST", url, body, content_type="application/zip", allow=(422,))
        # 422 means an asset with that name exists already: same hash, same content.
        with self._lock:
            names.add(name)


class S3Store:
    """Any S3-compatible bucket: Hetzner Object Storage, Cloudflare R2, AWS S3, MinIO...

    Environment: STORE_S3_ENDPOINT_URL, STORE_S3_ACCESS_KEY_ID,
    STORE_S3_SECRET_ACCESS_KEY; optionally STORE_S3_BUCKET and
    STORE_S3_REGION to override storage.json.
    """

    def __init__(self, cfg: dict):
        import boto3
        from botocore.config import Config

        s3 = cfg.get("s3", {})
        endpoint = os.environ.get("STORE_S3_ENDPOINT_URL") or s3.get("endpoint_url")
        missing = [v for v in ("STORE_S3_ACCESS_KEY_ID", "STORE_S3_SECRET_ACCESS_KEY") if not os.environ.get(v)]
        if not endpoint:
            missing.append("STORE_S3_ENDPOINT_URL")
        if missing:
            raise SystemExit(f"missing environment variables: {', '.join(missing)}")
        self.bucket = os.environ.get("STORE_S3_BUCKET") or s3["bucket"]
        self.client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=os.environ["STORE_S3_ACCESS_KEY_ID"],
            aws_secret_access_key=os.environ["STORE_S3_SECRET_ACCESS_KEY"],
            region_name=os.environ.get("STORE_S3_REGION") or s3.get("region") or "auto",
            config=Config(retries={"max_attempts": 5, "mode": "standard"}),
        )

    def exists(self, key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"):
                return False
            raise

    def put(self, key: str, body: bytes, metadata: dict[str, str]) -> None:
        self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=body,
            ContentType="application/zip",
            # Content-addressed objects never change.
            CacheControl="public, max-age=31536000, immutable",
            Metadata=metadata,
        )


class LocalStore:
    """Writes objects to a directory with the same key layout. Used for testing."""

    def __init__(self, root: str | Path):
        self.root = Path(root)

    def exists(self, key: str) -> bool:
        return (self.root / key).exists()

    def put(self, key: str, body: bytes, metadata: dict[str, str]) -> None:
        dest = self.root / key
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)


BACKENDS = {"github-releases": GitHubReleasesStore, "s3": S3Store}


def open_store(dest: str, cfg: dict | None = None):
    """dest: 'store' (the backend in storage.json), 'local:<dir>', or 'none' (dry run)."""
    cfg = cfg or load_storage_config()
    if dest == "store":
        return BACKENDS[cfg["backend"]](cfg)
    if dest.startswith("local:"):
        return LocalStore(dest.split(":", 1)[1])
    if dest == "none":
        return None
    raise SystemExit(f"unknown destination {dest!r}; use store, local:<dir> or none")
