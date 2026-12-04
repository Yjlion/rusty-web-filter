---
title: Releasing
nav_order: 12
---

# Releasing
{: .no_toc }

1. TOC
{:toc}

## Versioning

- [Semantic Versioning](https://semver.org/). While the version is `0.x`, a
  **minor** bump (`0.2.0`) marks a breaking change to the config files, the
  REST API or the CLI; everything else is a **patch** (`0.1.4`).
- The version has **one source**: `version` under `[workspace.package]` in the
  root `Cargo.toml`. Both crates inherit it. `Cargo.lock` records it too and
  must agree, because releases build with `--locked`.
- The binary reports it in `webfilter --version`, `/api/version`, `/health`
  and the `webfilter_build_info` metric.
- Tags are `v` + the version (`v0.1.4`), annotated, on a commit of `main`
  whose `Cargo.toml` says that version.
- Pre-releases put the suffix in `Cargo.toml` too (`0.2.0-rc.1`, tag
  `v0.2.0-rc.1`), so the binary says what it is. A tag with a `-` is
  published as a GitHub pre-release.
- Every change worth a user's attention goes into `CHANGELOG.md` under
  `## [Unreleased]` in the same pull request. That section becomes the
  release notes.

## Cutting a release

From an up-to-date, clean `main`:

```bash
git switch main && git pull --ff-only
# 1. make sure CHANGELOG.md [Unreleased] describes the release
# 2. bump, check, commit, tag (runs fmt, clippy and the tests)
scripts/release.sh 0.1.4
# 3. publish
git push origin main v0.1.4          # or: scripts/release.sh --push 0.1.4
```

`scripts/release.sh` refuses to run unless the tree is clean, you are on
`main` at `origin/main`, the version is higher than the current one, the tag
and the GitHub release don't exist yet, and `[Unreleased]` has entries. It
then:

1. sets the version in `Cargo.toml` and updates `Cargo.lock`
   (`cargo update -w`, workspace crates only);
2. renames `[Unreleased]` to `[0.1.4] - <date>` and fixes the compare links;
3. runs `cargo fmt --check`, `cargo clippy -D warnings` and
   `cargo test --workspace` (dev profile; never `--release`);
4. commits `Release v0.1.4` and creates the annotated tag.

`--dry-run` shows the changes and reverts them. `--skip-tests` skips clippy
and the tests (CI runs them again on the tag anyway).

### Through a pull request

If `main` should only change through pull requests:

```bash
scripts/release.sh --pr 0.1.4        # commits on release/v0.1.4, opens a PR
# merge the PR, then:
git switch main && git pull --ff-only
scripts/release.sh --tag 0.1.4       # checks versions + changelog, tags, pushes the tag
```

## What the workflow does

Pushing the tag starts `.github/workflows/release.yml`:

1. **check**: the tag, `Cargo.toml` and `Cargo.lock` must agree and the
   tagged commit must be on `main`; `CHANGELOG.md` must have the version's
   section. Then fmt, clippy and the tests.
2. **build**: Linux musl x86_64 and arm64, Windows x64 (and macOS arm64/x64
   alongside). Each archive holds the binary, README, licence, example
   configuration and, on Linux, `packaging/`.
3. **release**: publishes the GitHub release with the archives,
   `SHA256SUMS`, the changelog section as notes, and GitHub's generated notes.
4. **publish-macos**: adds the macOS archives when they finish, and updates
   `SHA256SUMS`. A missing macOS runner does not block the release.

It takes 15–25 minutes. Follow it with
`gh run watch $(gh run list -w release.yml -L1 --json databaseId -q '.[0].databaseId')`.

Running the workflow by hand (**Actions → Release → Run workflow**) builds
`v<version>-dev` archives as workflow artifacts and publishes nothing.

CI (`ci.yml`) also fails a pull request whose `Cargo.lock` disagrees with
`Cargo.toml`, so a bump can't reach `main` half done.

## After publishing

```bash
gh release view v0.1.4                         # 5 archives + SHA256SUMS
gh release download v0.1.4 -p '*x86_64-unknown-linux-musl*' -p SHA256SUMS -D /tmp/rel
cd /tmp/rel && sha256sum -c --ignore-missing SHA256SUMS
tar xzf webfilter-v0.1.4-x86_64-unknown-linux-musl.tar.gz
./webfilter-v0.1.4-x86_64-unknown-linux-musl/webfilter --version   # webfilter 0.1.4
```

The script leaves an empty `## [Unreleased]` section for the next changes.

## Don'ts

- **Don't create the release or the tag in the GitHub web UI.** "Draft a new
  release → create new tag" tags the current `main` before the version is
  bumped; the workflow then refuses the tag and the release stays empty.
  The workflow creates the release.
- **Don't bump the version in the GitHub web editor.** It changes
  `Cargo.toml` but not `Cargo.lock`, and every `--locked` build fails.
- Don't move a tag that has published binaries. Release the next patch
  instead.
- Don't build releases locally with `--release` to test; CI does it.

## Recovering a failed release

When the workflow failed **before publishing** (no assets were uploaded,
nobody could have downloaded anything), fix `main` and reuse the tag:

```bash
gh release delete v0.1.3 --yes            # only if an empty release exists
git push origin :refs/tags/v0.1.3         # delete the remote tag
git tag -d v0.1.3                         # and the local one
# fix main (e.g. cargo update -w && commit Cargo.lock), merge, then:
git switch main && git pull --ff-only
scripts/release.sh --tag 0.1.3
```

If assets were already published, leave that release alone and ship the next
patch version with the fix.

When only the macOS job failed, re-run it from the Actions page; the
`publish-macos` job uploads the archives to the existing release.

## Hotfixes

Releases come only from `main` (the workflow checks it). Fix on `main` and
ship the next patch version; there are no maintenance branches.
