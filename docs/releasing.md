# Releasing

For maintainers. Publishing to crates.io cannot be undone: a version can be yanked, but
never replaced.

## 1. Check

On an up-to-date `main` with green CI:

```bash
scripts/benchmark.py --check
cargo publish --dry-run --locked -p soroban-security-sdk -p soroban-sec
```

`CHANGELOG.md` must have a section for the version with today's date. The release notes
are copied from it.

## 2. Tag

```bash
git tag -a v0.3.0 -m v0.3.0
git push origin v0.3.0
```

The tag starts `.github/workflows/release.yml`, which builds the binaries for Linux, macOS
and Windows and creates the GitHub release. Wait for it to succeed.

## 3. Publish to crates.io

Create a token at <https://crates.io/settings/tokens> with the `publish-new` and
`publish-update` scopes, then:

```bash
cargo login
cargo publish --locked -p soroban-security-sdk -p soroban-sec
```

Cargo publishes the library first, because the command-line tool depends on it.
`soroban-sec-fuzz` is deprecated and marked `publish = false`.

## 4. Afterwards

- Check that `cargo install --locked soroban-sec` works on a clean machine.
- Change the install command in `README.md` to that one.
- Point the GitHub Action example in `README.md` at the new tag instead of `main`.
