# Signed plugin catalog

The unprivileged catalog client discovers and downloads the shell's existing
format 1 JSON packages. It never installs, executes, enables or grants a plugin.
There is no default production catalog, bootstrap root or background refresh.
OS update admission remains a separate root-authorized operation.

## Publisher

Use a separate repository and private signing directory for plugins. With the
same development PYTHONPATH used in the README:

```sh
enzimos-updates init --repository ./plugin-public --keys ./plugin-keys
enzimos-updates plugin-publish --repository ./plugin-public --keys ./plugin-keys --packages ./plugin-packages
enzimos-updates serve --repository ./plugin-public --port 8080
```

Keep signing keys offline. Only the public repository is served. Root and targets
require two signatures. Root rotation uses the existing `rotate-root` command.
Loopback HTTP is a laboratory option; production URLs require verified HTTPS.
Each input file is a current-UID-owned regular format 1 package, at most 1MiB;
identifiers and versions are bounded. The publisher does not replace the shell's
full semantic parser or permission review.

## Account configuration

Enroll an independently reviewed root in an owner-private directory and create
an owner-controlled configuration. Paths are explicit, without tilde expansion:

```json
{
  "schema": 1,
  "root": "/home/example/.config/enzui/plugin-root.json",
  "state": "/home/example/.local/state/enzui/plugin-catalog",
  "metadata_url": "https://plugins.example.invalid/metadata/",
  "targets_url": "https://plugins.example.invalid/targets/",
  "lab_http": false
}
```

```sh
enzimos-updates plugin-check --config /absolute/path/catalog.json
enzimos-updates plugin-download --config /absolute/path/catalog.json --id example
```

The response returns verified catalog metadata and, for a download, its private
path, byte count, SHA256, ID and version. A root/URL change requires explicit new
state enrollment. Metadata has expiry and rollback protection. Catalogs contain
at most 32 entries and 128KiB. Downloads retain at most two versions per ID and
64 indexed packages; transfer and local filesystem enumeration are bounded.

The frontend must recheck the downloaded bytes against the returned digest,
call its existing `Package::parse`, then present the native permission review.
Updates must bind the expected previous package, preserve the disabled state
and never silently add permissions. A download response is not installation
approval. Cache ownership protects against other accounts; protecting against
hostile processes with the same UID also requires the app sandbox.

## Qualification

Real local HTTP/TUF tests cover discovery, exact downloads, root rotation,
threshold signatures, expiry, rollback, tampering, origin binding, cache bounds,
ambiguous JSON and signed traversal attempts. Native Settings adoption and
installed guest acceptance remain separate integration checks.
