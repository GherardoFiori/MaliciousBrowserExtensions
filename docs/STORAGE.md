# Sample storage: maintainer guide

The samples live outside git, in the store named in `storage.json`. Git holds only the index (`database.json`), the intel feeds and the tooling. For the design and the choice of host, see [ARCHITECTURE.md](ARCHITECTURE.md).

## How samples are stored

| | |
|---|---|
| Identity | SHA-256 of the original package, equal to `crx_sha256` in `database.json` |
| Archive | zip, AES-256, password `infected`, one file named `<sha256>.<crx\|xpi>` |
| Key | `storage.json → key_template`, with `{prefix}` = first 2 hex chars of the hash |
| Public URL | `<public_base_url>/<key>` |

## Setting up the store

### GitHub Releases (default)

1. **Create the store repository**, for example `<owner>/MaliciousBrowserExtensions-samples`, public, with a README that carries the same disclaimer as this repository and a `SECURITY.md` with an abuse contact (GitHub recommends both for security research content). Releases need at least one commit to attach their tags to.
2. **Point `storage.json` at it:** set `github.repository` and `public_base_url` (`https://github.com/<owner>/<store-repo>/releases/download`).
3. **Create a token:** a fine-grained personal access token limited to the store repository, with *Contents: read & write*.
4. **Add it** to this repository's secrets as `STORE_GITHUB_TOKEN`.

Releases `samples-00` … `samples-ff` are created on demand, marked as pre-releases, and never shown as "latest".

### S3-compatible storage (Hetzner Object Storage, R2, AWS, MinIO, ...)

1. Create a bucket with public read access. On Hetzner, set the bucket's visibility to public. Put a CDN in front if downloads grow: Hetzner says the service isn't designed to serve thousands of clients directly.
2. In `storage.json`: set `"backend": "s3"`, `"key_template": "samples/{prefix}/{sha256}.zip"`, `s3.bucket` and `public_base_url`.
3. Add secrets `STORE_S3_ENDPOINT_URL` (for example `https://fsn1.your-objectstorage.com`), `STORE_S3_ACCESS_KEY_ID` and `STORE_S3_SECRET_ACCESS_KEY`.

Check the provider's terms on hosting malware samples first; ARCHITECTURE.md §7 compares providers.

## Cut-over

Do this in one sitting, so that n8n doesn't commit samples to git halfway through.

1. **Pause** the n8n auto-download workflow.
2. **Migrate.** Rebase this branch onto the latest `main`, so its `database.json` has every record. Then, on this branch, read the binaries from `main`. The script reads git objects, so nothing is checked out:

   ```bash
   git fetch origin && git rebase origin/main
   pip install -r requirements.txt
   # dry run first: writes the report, uploads nothing
   python scripts/migrate_samples.py --ref origin/main --include-history --report migration-report.json
   # then for real (credentials as in "Setting up the store")
   export STORE_GITHUB_TOKEN=...
   python scripts/migrate_samples.py --ref origin/main --include-history --dest store --update-db --report migration-report.json
   ```

   Re-running is safe: samples already in the store are skipped. `--include-history` matters, because some correct copies of mislabeled samples exist only in history.
3. **Review** `migration-report.json` (ARCHITECTURE.md §9.2) and `git diff database.json`.
4. **Check** with `python scripts/validate.py --check-store`: the database, and that every sample can be downloaded.
5. **Commit** the updated `database.json` on this branch and **merge** it. The branch also removes the binaries from the tree. Until the migrated database is committed, the Validate workflow fails on the old empty-file records; that's expected.
6. **Switch n8n** to the ingest workflow (next section) and resume it.
7. **Shrink history** (see below).

## Changes to n8n

**Auto-download.** Replace the step that commits `AutomatedExtensions/<id>.crx` with an HTTP Request node:

```
POST https://api.github.com/repos/<owner>/<repo>/dispatches
Authorization: Bearer <fine-grained token with Contents: read & write on this repo>
Accept: application/vnd.github+json

{
  "event_type": "ingest-samples",
  "client_payload": {
    "samples": [
      {
        "extension_id": "nppjmiadmakeigiagilkfffplihgjlec",
        "download_url": "https://.../nppjmiadmakeigiagilkfffplihgjlec.crx",
        "source_url": "https://thehackernews.com/...",
        "date_reported": "2026-12-14"
      }
    ]
  }
}
```

Send all the extensions from one article in a single call: that's one commit instead of one per sample. GitHub allows at most 10 top-level properties in `client_payload`; `samples` counts as one.

The workflow rejects a sample, and stores nothing for it, when the download is empty, isn't a valid package, or is a CRX signed for a different extension ID. The run then fails, and its summary lists the rejected samples.

**Database update job.** The job that rebuilt `database.json` from the files ("update database.json with N new extension(s)") is no longer needed: the ingest workflow writes the record.

**Feed sync job.** Keep it, but build `database.csv`, `intel-feeds/` and `count.json` from `database.json` only, and skip records with `"sample_available": false` or a null `crx_sha256`.

## Adding a sample by hand

Run the **Ingest samples** workflow from the Actions tab with a payload such as `{"extension_id": "...", "download_url": "...", "source_url": "...", "collection_method": "manual"}`. With the store credentials in your environment, the same works locally:

```bash
python scripts/ingest.py --file ./sample.crx --extension-id <id> --source-url <report URL>
```

## Shrinking history

Removing the files from the latest commit doesn't remove them from history, so a full clone stays at 3.5 GB. Two options:

**A. Rewrite history in place** ([git filter-repo](https://github.com/newren/git-filter-repo)):

```bash
git clone --mirror git@github.com:<owner>/<repo>.git && cd <repo>.git
git filter-repo --invert-paths --path-glob '*.crx' --path-glob '*.xpi'
git push --force --mirror
```

Every commit hash changes, so everyone must re-clone and open PRs must be recreated. Forks keep the old history. GitHub may keep the old objects reachable for a while; its support team can run garbage collection on request.

**B. Start a fresh repository** from the migrated tree, and archive the old one with a pointer in its README. The old history stays intact, and forks can follow more easily.

Either way, the new clone is a few MB.
