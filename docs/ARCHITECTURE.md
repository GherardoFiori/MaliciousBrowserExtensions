# Architecture

How MaliciousBrowserExtensions stores, adds and serves its samples, and why.

**Status:** proposed, December 2026. **Host chosen: GitHub Releases in a dedicated store repository** (§7). The decisions still open are listed at the end.

## 1. Summary

The repository used to commit every malicious `.crx`/`.xpi` file to git. It now keeps only the **index** (`database.json`), the intel feeds and the tooling. The **samples** live in a separate store, each one an encrypted zip named by its SHA-256 hash.

| | Before | After |
|---|---|---|
| Size of the latest commit | 6.3 GB (1,018 files) | ~2 MB (about 20 files) |
| Clone | 3.5 GB, growing with every sample | a few MB once history is cleaned (§9) |
| Getting one sample | clone everything | one HTTP download, hash-checked |
| Largest file vs GitHub's 100 MB limit | 91 MB, close to the limit | no git limit applies; the store allows 2 GiB per file |
| Adding a sample | n8n commits the binary; a second job rebuilds the index | one workflow checks, uploads and records it |
| Data checks | none | empty files and mislabeled CRX files are rejected |

## 2. Goals

1. **Easy to use for researchers:** a small clone, and downloads of only the samples you need, filtered by browser, date or source.
2. **Trustworthy data:** every sample is checked against its SHA-256 hash, and a CRX must actually belong to the extension ID it's filed under.
3. **Safe to handle:** samples are never stored or downloaded as runnable files by default.
4. **Cheap and simple to run:** no servers to operate, and free or close to free at current size.
5. **Easy to change host:** the hosting provider is configuration, not code, so the dataset can move if a host's terms or prices change.

## 3. Components

```mermaid
flowchart LR
    subgraph sources["Sources"]
        news["Security news<br/>and reports"]
        manual["Maintainers"]
    end

    subgraph pipeline["Collection"]
        n8n["n8n workflows"]
        ingest["Ingest samples<br/>workflow<br/>(scripts/ingest.py)"]
        sync["n8n feed sync"]
    end

    subgraph repo["Git repository (index)"]
        db[("database.json")]
        feeds["database.csv<br/>intel-feeds/<br/>count.json"]
        cfg["storage.json"]
    end

    store[("Sample store<br/>encrypted zips<br/>keyed by SHA-256")]

    subgraph consumers["Consumers"]
        fetch["scripts/fetch_samples.py"]
        siem["SIEM / TIP<br/>(STIX, Splunk)"]
        ml["ML training<br/>(ExterminAI)"]
    end

    news --> n8n
    n8n -- "repository_dispatch<br/>{extension_id, download_url, ...}" --> ingest
    manual -- "workflow_dispatch" --> ingest
    ingest -- "upload zip" --> store
    ingest -- "commit record" --> db
    db --> sync --> feeds
    feeds --> siem
    db --> fetch
    cfg --> fetch
    store -- "HTTPS download" --> fetch --> ml
```

| Component | Role |
|---|---|
| `database.json` | The index, and the single source of truth for which samples exist. Schema: `schema/database.schema.json`. |
| `storage.json` | Where samples are stored (backend, public URL, key layout) and how they are packed. |
| Sample store | The archives themselves. The backend is pluggable (§6). |
| `scripts/ingest.py` + **Ingest samples** workflow | The only way samples get added. |
| `scripts/fetch_samples.py` | The researcher client. Needs only the standard library plus `pyzipper`. |
| `scripts/validate.py` + **Validate** workflow | Checks schema, consistency and "no binaries in git" on every push, and that every sample is still downloadable once a week. |
| `scripts/migrate_samples.py` | One-time move of the existing samples out of git. |
| n8n | Finds new malicious extensions in the news and calls the ingest workflow. Its feed-sync job keeps building the CSV and intel feeds from `database.json`. |

## 4. Data model

### 4.1 Index record (`database.json → extensions[]`)

| Field | Notes |
|---|---|
| `extension_id` | Chrome Web Store ID (32 characters, a–p) or Firefox add-on ID |
| `browser_family`, `package_format` | `chrome`/`crx`, `firefox`/`xpi`, ... |
| `source_url`, `date_reported`, `date_added` | Where and when the extension was reported, and when it was added here |
| `crx_sha256` | SHA-256 of the package file (`.crx` *or* `.xpi`, despite the name). **This is the identity of the sample and its storage key.** |
| `size_bytes` | *New.* Size of the package |
| `collection_method` | *New.* `manual` or `automated`. Before, this was only recorded by which folder the file sat in. |
| `sample_available` | *New.* `false` when no valid sample exists; absent means `true` |

`total_samples` counts the records that have a downloadable sample.

### 4.2 Sample object

```
key      = key_template.format(prefix = sha256[0:2], sha256 = sha256)
url      = public_base_url + "/" + key
content  = ZIP, AES-256, password "infected"
           └── <sha256>.<crx|xpi>   (the original package, unchanged)
```

- **Named by content hash.** An object never changes, the same file is stored only once even when several records point to it, and an upload that runs twice does no harm.
- **Encrypted zip.** This is the usual convention for sharing malware (MalwareBazaar and VX-Underground both use it). Antivirus software doesn't quarantine the archives, nothing can be installed from them by accident, and a host's own scanner sees an opaque archive. The encryption isn't there to keep the content secret: the password is public.
- **Checked on download.** The fetch script decrypts the zip in memory and compares the content's SHA-256 with the index before keeping the file.

### 4.3 Key layouts per backend

| Backend | `key_template` | Example URL |
|---|---|---|
| GitHub Releases | `samples-{prefix}/{sha256}.zip` → release tag `samples-ab`, asset `<sha>.zip` | `github.com/<owner>/<store-repo>/releases/download/samples-ab/ab12….zip` |
| S3-compatible | `samples/{prefix}/{sha256}.zip` | `<bucket-domain>/samples/ab/ab12….zip` |

The two-character prefix spreads samples over 256 groups. On GitHub that means 256 releases, each well below the limit of 1,000 assets per release, for room for roughly 256,000 samples.

## 5. Flows

### 5.1 Adding a sample

```mermaid
sequenceDiagram
    participant N as n8n
    participant GH as GitHub API
    participant W as Ingest workflow
    participant S as Sample store
    participant R as Git (main)

    N->>GH: POST /dispatches {event_type: ingest-samples, samples:[...]}
    GH->>W: start (one run at a time)
    loop each sample
        W->>W: download (≤500 MB), sha256
        W->>W: reject if empty, not a package,<br/>or CRX signed for another ID
        alt already in index with same hash
            W->>W: skip
        else new
            W->>S: exists(key)? else upload zip
            W->>W: append record
        end
    end
    W->>W: validate.py
    W->>R: commit database.json (rebase and retry on conflict)
    Note over W: run fails if any sample was rejected,<br/>after committing the accepted ones
```

The **CRX ID check** is the most important data-quality guard. A Chrome extension's ID is set by its signing key, and CRX3 files carry that ID in their signed header. When the migration ran this check over the old repository, 20 files turned out to belong to a *different* extension than their filename said, and 24 were empty (§9.2).

Payload values reach the workflow script through environment variables and are never interpolated into shell code, so a hostile extension ID or URL can't inject commands.

### 5.2 Downloading samples

```mermaid
sequenceDiagram
    participant U as Researcher
    participant F as fetch_samples.py
    participant G as GitHub (raw)
    participant S as Sample store

    U->>F: --browser firefox --since 2026-11-01
    F->>G: database.json, storage.json (or local copies)
    F->>F: filter records
    par up to --jobs downloads
        F->>S: GET public_base_url/key
        S-->>F: encrypted zip
        F->>F: decrypt in memory, check sha256
        F->>U: save .zip (default) or raw package (--extract)
    end
```

No account or token is needed, and nothing in the client depends on the backend.

### 5.3 Checks

- **On every push and PR:** the database matches the schema, `total_samples` is consistent, no empty-file hashes, no duplicates, and **no `.crx`/`.xpi` in git**.
- **Weekly:** a HEAD request for every sample's public URL, which catches lost objects or a store that has become restricted.

## 6. Storage backends

`storage.json → backend` selects the implementation in `scripts/mbxlib.py`. Every backend only needs two operations, `exists(key)` and `put(key, archive)`. Downloads are always a plain `GET` of `public_base_url/key`.

| Backend | Class | Credentials (environment) |
|---|---|---|
| `github-releases` | `GitHubReleasesStore`: creates release tags on demand and uploads assets; tolerates assets that already exist; retries rate limits | `STORE_GITHUB_TOKEN`: fine-grained token with *Contents: read & write* on the store repository |
| `s3` | `S3Store`: any S3-compatible API (Hetzner Object Storage, Cloudflare R2, AWS, MinIO, ...) | `STORE_S3_ENDPOINT_URL`, `STORE_S3_ACCESS_KEY_ID`, `STORE_S3_SECRET_ACCESS_KEY` |
| *(testing)* | `LocalStore`: a directory with the same layout (`--dest local:<dir>`) | none |

Moving to another host means copying the objects, changing `storage.json` and the secrets, and running `validate.py --check-store`. The index and the hashes don't change.

## 7. Choice of host

The deciding factor is whether the provider's terms allow **publicly hosting known malware for research**. Every provider's terms below were read on 15 December 2026; paraphrases are linked to their sources. This is a technical reading, not legal advice.

| | GitHub Releases | Hugging Face dataset | Hetzner Object Storage | Cloudflare R2 | MalwareBazaar |
|---|---|---|---|---|---|
| Malware for research | **Explicitly allowed.** Supports posting dual-use content for malware research. Forbids using GitHub to deliver malware or as a malware CDN ([AUP: Active Malware or Exploits](https://docs.github.com/en/site-policy/acceptable-use-policies/github-active-malware-or-exploits)) | **Unclear.** Content that tries to transmit malicious code is restricted, with no research exception, but moderation is case by case ([Content Policy §5](https://huggingface.co/content-policy)) | **Not addressed.** Illegal content is forbidden; malware isn't mentioned ([T&C §5, §8](https://www.hetzner.com/legal/terms-and-conditions/)) | **Prohibited.** Distributing malicious code is barred with no intent qualifier ([Self-Serve Agreement §2.7(c)](https://www.cloudflare.com/terms/)). Developer Platform terms name malware-distributing content as removable (items 4 and 8). The agreement effective 15 Jan 2027 keeps the ban | Built for it, but uploads must be recent (≤10 days), one per campaign, and no adware ([FAQ](https://bazaar.abuse.ch/faq/)) |
| What enforcement looks like | Restrictions such as requiring sign-in to download, usually temporary, with notice to the owner | Content flagged, edited or removed | Abuse reports under the DSA process: a deadline to respond, then a possible IP block | Content removal, suspension or termination, possibly without notice | Account ban |
| Cost at 6.2 GB | Free | Free (public storage is best-effort) | €6.49/month, including 1 TB storage and 1 TB downloads | Free tier (10 GB) | Free |
| Download limits | No size or bandwidth limit; < 2 GiB per file | No limit documented | 1 TB/month included; not designed to serve thousands of clients directly | Free downloads | Auth-Key required, 2,000 downloads per IP per day |
| Use for training ML models | Allowed | Allowed; the natural home for ML datasets | Allowed | Allowed | **Forbidden without Spamhaus's written consent** ([Terms §7.3](https://abuse.ch/terms-of-use/)) |
| Gated access | No | Yes: click-through terms or manual approval, token downloads | Possible (signed URLs) | Possible | Always (Auth-Key) |

### Recommendation

1. **Primary: GitHub Releases in a dedicated store repository** (`<owner>/MaliciousBrowserExtensions-samples`). It's the only host whose terms explicitly cover malware research, it's the platform the dataset already uses (so its exposure doesn't change), and it costs nothing with no bandwidth limit. A separate repository keeps the main repository's Releases page free for dataset versions. If GitHub ever restricts the store, the index, feeds and tooling stay up. As GitHub recommends, both repositories carry a README disclaimer and a `SECURITY.md` with an abuse contact.
2. **Optional mirror: a gated Hugging Face dataset**, for ML users, *after* asking `safety@huggingface.co` whether they accept it. Gating with click-through terms is the obvious mitigation to offer them.
3. **Fallback: Hetzner Object Storage** (`backend: s3`) if GitHub restricts the store. It's cheap and S3-compatible, and abuse reports come with a deadline rather than silent removal. Put a CDN in front if downloads grow. Ask Hetzner in writing before going public.
4. **Not Cloudflare R2.** The terms prohibit distributing malicious code outright, with no research exception.
5. **Not MalwareBazaar as a store.** Its upload rules don't fit an archive of older samples and variants, and its terms forbid using the data to train AI models without consent. Linking to MalwareBazaar entries where they exist is still worthwhile.

## 8. Security

| Concern | Control |
|---|---|
| Running a sample by accident | Samples are encrypted zips at rest and when downloaded; extracting needs `--extract` and prints a warning |
| A poisoned or mislabeled sample | SHA-256 check on download; ingest rejects empty files, non-packages and CRX files signed for another ID |
| Injection through the workflow | Payload passed through the environment; ingest runs one at a time; the workflow token has `contents: write` only |
| Leaked store credentials | Fine-grained token limited to the store repository (or a bucket-scoped S3 key), kept in GitHub secrets |
| Losing the store | Weekly reachability check; content addressing makes mirroring and verification trivial (§10) |
| Abuse complaints | README disclaimer and `SECURITY.md` contact in both repositories; encrypted archives only |

## 9. Migration

### 9.1 Steps

`scripts/migrate_samples.py` reads blobs straight from git objects, so nothing needs to be checked out. It checks each one, matches it to the index, and uploads what the index needs (re-running it is safe). It writes the corrected `database.json` and a report. The runbook is in [STORAGE.md](STORAGE.md).

### 9.2 Data problems it fixes

A dry run against upstream `main` (1,018 files, 6.27 GB) found:

| Finding | Count | Handling |
|---|---|---|
| Empty files (failed downloads), indexed with the SHA-256 of an empty file | 24 | `sample_available: false`, hash set to null |
| CRX signed for a *different* extension ID (download mix-up) | 20 | Pointed at a correctly signed copy where one exists (6 records, 3 of those copies only in git history); otherwise `sample_available: false` |
| Same content stored under several IDs | 41 files | Stored once (content addressing) |
| File without a record (`impact.xpi`) | 1 | Record added; its ID needs a manual check |
| Hash in the index differs from the file | 0 | none |

Result: 979 objects (6.19 GB) to upload, 978 records with a sample.

### 9.3 History

Taking the files out of the latest commit doesn't shrink clones. Either rewrite history with `git filter-repo` (all commit hashes change and forks keep the old objects) or start a fresh repository and archive the old one. That's the maintainer's decision, covered in [STORAGE.md](STORAGE.md#shrinking-history).

## 10. Operations

- **Capacity:** about 256,000 samples on GitHub Releases (256 releases × 1,000 assets), and files up to 2 GiB.
- **Cost:** €0 on GitHub; about €6.49/month on Hetzner up to 1 TB.
- **Mirroring:** any copy can be checked against `database.json`, because each object's name is its hash. A periodic copy to a second backend (for example `rclone` for S3, or a download with `fetch_samples.py --all` followed by an upload) is cheap insurance.
- **Changing host:** copy the objects, update `storage.json` and the secrets, then run `validate.py --check-store`.

## 11. Open decisions

1. **Host:** decided, GitHub Releases in a dedicated store repository. Still to settle: which account owns the store repository (normally the dataset maintainer).
2. **Ask Hugging Face** (`safety@huggingface.co`) before any HF mirror.
3. **History:** rewrite in place, or start a fresh repository.
4. **n8n changes** in the upstream maintainer's workflows: dispatch to ingest instead of committing files, drop the job that rebuilds the index from files, and make feed sync skip `sample_available: false`.
5. **Schema version:** bump `dataset_version` for the new fields? Rename `crx_sha256` to `sha256` in a later major version?
