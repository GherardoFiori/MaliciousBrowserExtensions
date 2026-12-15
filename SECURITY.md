# Security and abuse contact

This repository indexes **known-malicious browser extensions** for security research and detection-model training. The samples themselves are stored as password-protected archives (password `infected`) outside this repository; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Reporting

- **Abuse or takedown requests**, such as a sample being used outside research or content you believe shouldn't be listed: open a private report through this repository's **Security → Report a vulnerability** form. Maintainers: enable private vulnerability reporting in the repository settings, or replace this line with a monitored email address.
- **Wrong data**, such as a benign extension listed as malicious or a wrong ID or hash: open an issue with the extension ID and evidence.

## Handling samples safely

Open samples only in an isolated analysis environment (a disposable VM or sandbox). Never install them in a browser you use. `scripts/fetch_samples.py` keeps the encrypted archives by default; `--extract` writes runnable packages.
