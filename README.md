# Malicious Browser Extensions
![Malicious Extensions](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FGherardoFiori%2FMaliciousBrowserExtensions%2Fmain%2Fcount.json%3Fv%3D988&cacheSeconds=300)

<h3>Join the <a href="https://discord.gg/...">Discord</a></h3>
<h3>Try our <a href="https://chromewebstore.google.com/...">Extension</a></h3>
<h3>Try <a href="https://exterminai.com/">ExterminAI</a></h3>


# Overview

❗ The owner and contributors are NOT RESPONSIBLE in any shape or form for any damage inflicted by the negligent use of samples stored in the repository, users must take necessary precautions prior to executing the samples.

This repository consolidates malicious browser extensions identified through:
- Independent security research
- Public incident disclosures
- Security blogs and threat intelligence reports
- Verified media investigations

All CRX samples collected here are used to train and evaluate the AI detection engine behind ExterminAI.
The objective is to centralize fragmented research into a structured dataset for analysis and model development.

# Purpose

This dataset enables:
- Static analysis of malicious extension code
- Permission abuse pattern analysis
- Study of obfuscation and payload injection techniques
- Behavioral modeling for detection systems
- Benchmarking AI-based classification models

The IDs of the browser extensions found in this database are retrivered by news articles realted to Malicious Browser Extensions such as: 
<ul>
<li>https://thehackernews.com/</li>
<li>https://layerxsecurity.com/</li>
<li>https://securelist.com/</li>
<li>https://www.bleepingcomputer.com/</li>
<li>Blogs and many more. </li>
</ul>

All automatically done using n8n

# Getting the samples

The samples are **not stored in git**: the repository only holds the index (`database.json`) and the intel feeds, so it clones in seconds. Each sample is kept in a separate sample store (GitHub Releases of a dedicated repository, see [`storage.json`](storage.json)) as an AES-256 encrypted zip (password `infected`), named by the SHA-256 of the extension package. The design is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Download what you need with the fetch script. It checks every file against the hash in `database.json`:

```bash
# list what matches, without downloading
uv run scripts/fetch_samples.py --list --browser firefox

# one extension
uv run scripts/fetch_samples.py --id nppjmiadmakeigiagilkfffplihgjlec

# everything added since November, or the whole dataset
uv run scripts/fetch_samples.py --since 2026-11-01
uv run scripts/fetch_samples.py --all --jobs 8
```

Without [uv](https://docs.astral.sh/uv/): `pip install pyzipper`, then run the same commands with `python3`.

Files are saved as encrypted zips in `downloaded-samples/`, so antivirus software leaves them alone. Open them with 7-Zip (`7z x file.zip -pinfected`) or pass `--extract` to save the raw `.crx`/`.xpi`. Only extract inside an isolated analysis environment.

You can also download a single sample directly from `<public_base_url>/<key>`, where `key` is `key_template` from [`storage.json`](storage.json) filled in with the hash (for example `samples-ab/ab12…zip`).

# Repository layout

```
database.json             index of every sample (schema: schema/database.schema.json)
database.csv              the same data as CSV
intel-feeds/              STIX 2.1 bundle and Splunk lookups built from the database
storage.json              where the samples are stored and how they are packed
scripts/fetch_samples.py  download samples (researchers)
scripts/ingest.py         add samples: check, upload to the store, update the database
scripts/validate.py       schema and consistency checks, run in CI
scripts/migrate_samples.py  one-time move of the samples from git to the store
docs/ARCHITECTURE.md      how it all fits together, and the choice of host
```

Each record in `database.json`:

| Field | Description |
|---|---|
| `extension_id` | Chrome Web Store ID, or Firefox add-on ID |
| `browser_family` | `chrome`, `firefox`, ... |
| `package_format` | `crx` or `xpi` |
| `source_url` | report where the extension was disclosed |
| `date_reported` | date of that report |
| `date_added` | date the sample was added here |
| `crx_sha256` | SHA-256 of the package file (`.crx` or `.xpi`); also its storage key |
| `size_bytes` | size of the package file |
| `collection_method` | `manual` or `automated` |
| `sample_available` | `false` when there is no valid sample for the record; absent means `true` |

# Adding samples

New samples go through the **Ingest samples** GitHub workflow, never as files in a commit. It downloads the package, rejects empty files and CRX files signed for a different extension ID, uploads the sample to the store and commits the new database record. See [docs/STORAGE.md](docs/STORAGE.md) for the payload and the maintainer setup.


⚠️ Disclaimer

This repository contains malicious software samples.
They are provided strictly for:

- Research
- Detection model development
- Educational analysis

Do not install these extensions in a production browser environment.
Use isolated VMs or sandboxed analysis environments only.

🔐 Legal & Ethical Notice

All samples originate from publicly reported malicious extensions.

This repository does not redistribute proprietary software for exploitation purposes.
It exists solely for defensive cybersecurity research.

More about me: 
https://buio.me/
⭐ if you like it and share it with others to spread awarness of malicious browser extensions.
