# enzimOS Updates

This repository contains the tools that publish and deliver enzimOS system
updates. The publisher signs release metadata, a read-only server distributes
it, and the installed client verifies and stages update packages. A separate
systemd worker applies the verified packages using the same transaction and
recovery machinery as enzimOS Packages.

## Build and test

Requires Linux and Rust 1.95 or newer. The packaging tests also require Python 3.

```sh
cargo build --release --locked
cargo test --locked
python3 -m unittest discover -s tests -p 'test_*.py'
```

Tests use temporary repositories, fixture keys and private sockets. Use a
disposable guest to validate installed updates, boot confirmation and recovery.

## Publish a release

Initialize separate directories for public metadata and signing keys. Publish
from a set of verified packages and its package database.

```sh
enzimos-updates init --repository work/public --keys work/offline-keys
enzimos-updates publish --repository work/public --keys work/offline-keys \
  --packages work/cohort/packages --database work/verified.db
enzimos-updates serve --repository work/public --port 8080
```

The server listens on loopback. For deployment, put it behind HTTPS and copy
only `metadata/` and `targets/` to the server. Keep private signing keys
separate, renew timestamp metadata before it expires and retain each
intermediate root version for clients following key rotations. The
[deployment examples](deploy/) include a systemd unit and nginx configuration.

Metadata follows The Update Framework (TUF). Root and targets each require two
independent signatures. Timestamp and snapshot use separate keys. The client
checks metadata expiry, rollback and hashes, then verifies each Arch package's
identity and GPG signature against the enrolled package authority.

## Configure installed clients

A release package can provision the update URL and the public trust material
at first boot. Supply the initial TUF `root.json`, `package-signer.asc` and
`package-signer.fingerprint` in a public-only directory.

```sh
python3 prepare_package.py --rust-release /path/to/release-build \
  --output /path/to/fresh-output \
  --release-public /path/to/public-trust-material \
  --update-url https://updates.example.org
```

The `enzimos-archive-keyring` package enrolls the archive signer into the
installed public-only Pacman authority. The enrollment service verifies the
package signer fingerprint matches, installs the root under
`/etc/enzimos/updates/` and writes `/etc/enzimos/updates.json`. Run
`package/build-client RUST_RELEASE RELEASE_PUBLIC UPDATE_URL FRESH_OUTPUT`
to produce the unsigned release package. Packaging
without the last two options leaves update delivery unconfigured and the
automatic refresh timer disabled.

On an enrolled system, `enzimos-updates refresh` downloads and verifies update
data. Automatic refresh waits for a connected network that NetworkManager
reports as unmetered. `enzimos-updates apply` hands the verified packages to the
update worker. A reboot is a separate action.

Administrators can route HTTPS update checks and downloads through a proxy by
putting one HTTP or HTTPS proxy URL in the root-owned file
`/etc/enzimos-update-proxy.conf` with mode 0644. For example, use
`http://proxy.example:3128`. Remove the file for direct connections. Invalid
settings stop refresh. The verifier retains TLS checks and origin restrictions,
and accepts no user credentials or desktop PAC scripts.

Plugin catalogs use their own trust root. See the
[plugin catalog guide](docs/PLUGIN_CATALOG.md).

## License

[MIT](LICENSE)
