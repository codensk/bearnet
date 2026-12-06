# BearNet public releases

BearNet releases remain **beta and unaudited**. Public installation is currently unavailable: the production release URL and trusted signing fingerprint have not been provisioned. `install.sh` intentionally fails closed and does not download or execute artifacts in this state.

## Linux installation

The initial release supports Ubuntu 24.04 LTS and Debian 13 stable on `x86_64` and `arm64`. The server requires a public IPv4 address, outbound HTTPS over IPv4, access to APT repositories, systemd, and root or sudo. IPv6 can be configured alongside IPv4.

Once the public channel opens, run the bootstrap from an interactive Linux SSH session:

```sh
bash -o pipefail -c 'curl -fsSL --proto "=https" --proto-redir "=https" https://raw.githubusercontent.com/codensk/bearnet-releases/main/install.sh | sudo bash'
```

The published entry point must be generated for the signed release with the pinned production fingerprint and public URL. It keeps the terminal available for installer questions and verifies the signed Linux manifest before any binary runs. The installer asks for the VPN and admin ports, public IP addresses, optional domain and an HTTPS decoy URL. Without a domain, compare the entire SHA-256 certificate fingerprint displayed in SSH with the certificate presented by the panel before logging in.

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

Release engineering stages files locally. Public availability depends on the public repository, production keys and a published, verified release.
