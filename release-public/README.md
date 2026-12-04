# BearNet public releases

BearNet releases remain **beta and unaudited**. Public installation is currently unavailable: the production release URL and trusted signing fingerprint have not been provisioned. `install.sh` intentionally fails closed and does not download or execute artifacts in this state.

## Public/private boundary

A release staging directory may contain only:

- `install.sh` and this README;
- `manifest.json` and `manifest.json.asc`;
- `SHA256SUMS` and `SHA256SUMS.asc`;
- the intended Linux `x86_64`/`arm64` archives and the separately packaged universal macOS archive;
- `keys/bearnet-release-public.asc` when a signing identity is provisioned.

The Linux manifest contains only the two Linux artifacts. The signed `SHA256SUMS` file separately covers the universal macOS archive and public files; macOS is not added to the Linux manifest schema.

Cargo configuration, Rust/private source, private profiles, CI logs, upload tokens, signing passphrases, private keys, and unrelated repository content must never enter this directory. CI uses the secret names `RELEASE_UPLOAD_TOKEN`, `RELEASE_SIGNING_KEY`, and `RELEASE_SIGNING_PASSPHRASE`; their values are never stored in the repository or public staging.

`publish-public.sh --dry-run` creates only a local fake release tree. It does not create a repository, upload artifacts, or publish a release. A previous `current` symlink remains unchanged if staging, verification, copying, or finalization fails.

Native ARM, native macOS, public ACME, real GitHub-hosted CI, and clean-host OS/version support are not established by local fixtures. They require the corresponding real runners and clean-system tests after repository and trust provisioning.
