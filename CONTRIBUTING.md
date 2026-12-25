# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make build        # cargo build --release
make test         # unit and e2e tests
make e2e          # end-to-end tests against the mock DNS server
make compare      # record sets compared with dnsrecon (if installed)
make check        # everything CI runs
```

The tests start a mock DNS server on loopback (`tests/common/mock.rs`), on
127.0.0.1 and, where it can be bound, 127.0.0.2, so they need no network.
Tests that need the second address are skipped without it. Two live checks
are ignored by default; run them sparingly:

```bash
cargo test --test live -- --ignored
```

You can also run the tools directly:

```bash
cargo run --example mockdns              # prints the port it listens on
cargo run -- -n 127.0.0.1 -p PORT -d example.test -a
```

## Code style

Run these before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Clean-room rule

dnsrecon-rs is a rewrite, not a translation. Do not copy or translate code
from dnsrecon (GPL-2.0). The comparison script runs both programs against the
same mock server and compares what they find.

Only test against domains and name servers you own or are allowed to test.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
