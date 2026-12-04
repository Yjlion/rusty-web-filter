#!/usr/bin/env bash
# Cut a release. See docs/releasing.md.
#
#   scripts/release.sh 0.2.0             bump, check, commit and tag on main
#   scripts/release.sh --push 0.2.0      ... and push main and the tag
#   scripts/release.sh --pr 0.2.0        bump on release/v0.2.0 and open a PR
#   scripts/release.sh --tag 0.2.0       after that PR merged: tag main, push the tag
#
# Options: --dry-run (show the changes, commit/tag nothing), --skip-tests.
set -euo pipefail

usage() { sed -n '2,10s/^# \{0,1\}//p' "$0"; exit "${1:-0}"; }
die() { echo "release: $*" >&2; exit 1; }

mode=main push=0 dry=0 tests=1 version=
while (($#)); do
  case "$1" in
    --pr) mode=pr ;;
    --tag) mode=tag ;;
    --push) push=1 ;;
    --dry-run) dry=1 ;;
    --skip-tests) tests=0 ;;
    -h|--help) usage ;;
    -*) die "unknown option $1" ;;
    *) [[ -z "$version" ]] || die "one version only"; version="${1#v}" ;;
  esac
  shift
done
[[ -n "$version" ]] || usage 1
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
[[ "$version" =~ $semver ]] || die "'$version' is not a SemVer version (e.g. 0.2.0 or 0.2.0-rc.1)"
tag="v$version"

cd "$(git rev-parse --show-toplevel)"

cargo_version() { sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml; }
lock_version() { grep -A1 "^name = \"$1\"$" Cargo.lock | sed -n 's/^version = "\(.*\)"/\1/p'; }

[[ -z "$(git status --porcelain)" ]] || die "working tree is not clean"
git fetch --quiet --tags origin main
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "tag $tag already exists locally"
[[ -z "$(git ls-remote --tags origin "refs/tags/$tag")" ]] || die "tag $tag already exists on origin"
gh release view "$tag" >/dev/null 2>&1 && die "a GitHub release named $tag already exists (delete it first, see docs/releasing.md)"

branch=$(git branch --show-current)
[[ "$branch" == main ]] || die "run from main (on '$branch')"
[[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || die "main is not at origin/main: git pull --ff-only"

# --tag: the bump was merged through a PR; verify it and tag.
if [[ "$mode" == tag ]]; then
  [[ "$(cargo_version)" == "$version" ]] || die "Cargo.toml says $(cargo_version), not $version"
  for c in webfilter webfilter-core; do
    [[ "$(lock_version "$c")" == "$version" ]] || die "Cargo.lock has $c $(lock_version "$c"), not $version"
  done
  grep -q "^## \[$version\]" CHANGELOG.md || die "CHANGELOG.md has no [$version] section"
  ((dry)) && { echo "would tag $(git rev-parse --short HEAD) as $tag and push it"; exit 0; }
  git tag -a "$tag" -m "$tag"
  git push origin "$tag"
  echo "Pushed $tag. Watch: gh run watch \$(gh run list -w release.yml -L1 --json databaseId -q '.[0].databaseId')"
  exit 0
fi

current=$(cargo_version)
[[ "$current" != "$version" ]] || die "Cargo.toml is already at $version; use --tag if the bump is merged"
newest=$(printf '%s\n%s\n' "$current" "$version" | sed 's/-/~/' | sort -V | tail -1 | sed 's/~/-/')
[[ "$newest" == "$version" ]] || die "$version is lower than the current $current"

unreleased=$(awk '/^## \[Unreleased\]/{f=1;next} /^## \[/{f=0} f' CHANGELOG.md | grep -c '[^[:space:]]' || true)
((unreleased > 0)) || die "CHANGELOG.md [Unreleased] is empty: describe the release first"

if [[ "$mode" == pr ]] && ((!dry)); then git switch -c "release/$tag"; fi

echo "==> $current -> $version"
sed -i.bak "/^\[workspace.package\]/,/^\[/s/^version *= *\".*\"/version = \"$version\"/" Cargo.toml && rm Cargo.toml.bak
cargo update --quiet --workspace
today=$(date +%Y-%m-%d)
repo=https://github.com/Yjlion/rusty-web-filter
awk -v v="$version" -v d="$today" -v r="$repo" -v prev="v$current" '
  /^## \[Unreleased\]/ { print; print ""; print "## [" v "] - " d; next }
  /^\[Unreleased\]:/   { print "[Unreleased]: " r "/compare/v" v "...HEAD";
                         print "[" v "]: " r "/compare/" prev "...v" v; next }
  { print }' CHANGELOG.md > CHANGELOG.md.new && mv CHANGELOG.md.new CHANGELOG.md

for c in webfilter webfilter-core; do
  [[ "$(lock_version "$c")" == "$version" ]] || die "Cargo.lock still has $c $(lock_version "$c")"
done
git --no-pager diff --stat

if ((dry)); then
  git --no-pager diff
  git checkout -- Cargo.toml Cargo.lock CHANGELOG.md
  echo "dry run: changes reverted"
  exit 0
fi

echo "==> checks"
cargo metadata --locked --format-version 1 >/dev/null
cargo fmt --all --check
if ((tests)); then
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked   # dev profile: never --release here (fat LTO)
fi

git commit -q -am "Release $tag"
case "$mode" in
  main)
    git tag -a "$tag" -m "$tag"
    if ((push)); then
      git push origin main "$tag"
      echo "Pushed main and $tag; the Release workflow is building."
    else
      echo "Committed and tagged $tag. Publish with: git push origin main $tag"
    fi ;;
  pr)
    git push -u origin "release/$tag"
    gh pr create --title "Release $tag" --body "Bumps the version to $version. After merging: \`scripts/release.sh --tag $version\`."
    echo "After the PR merges: git switch main && git pull --ff-only && scripts/release.sh --tag $version" ;;
esac
