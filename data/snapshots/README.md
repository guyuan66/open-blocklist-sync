# Local feed snapshots

Each feed is stored as `<vendor-id>/<sha256(feed-url)[0..16]>.<json|txt>`,
making the mapping from `config/vendors.toml` deterministic.

The bundled files are small **illustrative samples in the official feed
formats** so the repository builds fully offline right after cloning:

    cargo run -- build --all --offline

They are NOT authoritative or current. Run `blocklist-sync fetch` to replace
them with the live vendor-published data before deploying any rules.
