#!/usr/bin/env bash
# Cut a release: bump the version, date the changelog, build and test, commit, push, wait
# for CI, tag, wait for the GitHub release, and check its assets.
#
# Usage: scripts/release.sh <version> [--test-host user@host]… [--yes]
#        scripts/release.sh <version> --resume   (after "commit and push main": tag if needed, wait for CI, check assets)
#   <version>      e.g. 0.5.1 (must be newer than Cargo.toml)
#   --test-host    dry-run the built package on this host before committing (repeatable;
#                  see scripts/test-host.sh). The release checklist asks for one Debian
#                  and one Ubuntu host.
#   --yes          don't ask before pushing
#   --resume       finish a release whose "Release <version>" commit is pushed (e.g. after a
#                  network error or an interrupted wait): tags it if needed, then continues
#
# Needs: git, docker, gh (logged in), a clean `main` in sync with origin, and the release's
# entries under "## Unreleased" in CHANGELOG.md. If anything fails before the commit, the
# version bump is undone.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "error: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

VERSION=; YES=0; RESUME=0; HOSTS=()
while [ $# -gt 0 ]; do
  case $1 in
    --yes|-y) YES=1 ;;
    --resume) RESUME=1 ;;
    --test-host) HOSTS+=("${2:?--test-host needs user@host}"); shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [ -z "$VERSION" ] || die "one version only"; VERSION=${1#v} ;;
  esac
  shift
done
[ -n "$VERSION" ] || die "usage: scripts/release.sh <version> [--test-host user@host]… [--yes]"
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must look like 1.2.3"
TAG=v$VERSION
CURRENT=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

# ---------------------------------------------------------------- CI helpers
wait_ci() { # <sha> <branch or tag>; polls, so a dropped connection doesn't end the wait
  local id='' state='' fails=0
  for _ in $(seq 1 60); do
    id=$(gh run list --workflow build.yml --commit "$1" --event push --json databaseId,headBranch \
      --jq "[.[] | select(.headBranch == \"$2\")][0].databaseId // empty" 2>/dev/null || true)
    [ -n "$id" ] && break
    sleep 5
  done
  [ -n "$id" ] || die "no CI run appeared for $2"
  echo "waiting for https://github.com/$(gh repo view --json nameWithOwner --jq .nameWithOwner)/actions/runs/$id"
  while :; do
    if state=$(gh run view "$id" --json status,conclusion --jq '.status + " " + .conclusion' 2>/dev/null); then
      fails=0
      case $state in
        "completed success") break ;;
        completed*) die "CI ${state#completed } for $2: gh run view $id --log-failed" ;;
      esac
    else
      fails=$((fails + 1))
      [ $fails -lt 20 ] || die "lost contact with GitHub; finish with: scripts/release.sh $VERSION --resume"
    fi
    sleep 20
  done
  gh run view "$id" --json jobs --jq '.jobs[] | "  \(.name): \(.conclusion)"'
}

check_assets() {
  local assets missing=0 a
  assets=$(gh release view "$TAG" --json assets --jq '.assets[].name')
  for a in "secpipe_${VERSION}_amd64.deb" "secpipe_${VERSION}_arm64.deb" secpipe_amd64.deb secpipe_arm64.deb \
           SHA256SUMS SHA256SUMS.minisig minisign.pub install.sh "secpipe_${VERSION}_macos_arm64.tar.gz" "secpipe_${VERSION}_macos_arm64.tar.gz.sha256"; do
    grep -qx "$a" <<<"$assets" || { echo "missing asset: $a"; missing=1; }
  done
  [ $missing = 0 ] || die "release $TAG is incomplete"
  while read -r a; do echo "  $a"; done <<<"$assets"
  # the signature must verify against the key in this checkout
  local tmp; tmp=$(mktemp -d)
  gh release download "$TAG" -p SHA256SUMS -p SHA256SUMS.minisig -D "$tmp"
  docker run --rm --platform linux/amd64 -v "$tmp":/w:ro -v "$PWD/minisign.pub":/k/minisign.pub:ro "$MINISIGN_IMAGE" -V -p /k/minisign.pub -m /w/SHA256SUMS \
    || { rm -rf "$tmp"; die "SHA256SUMS signature does not verify against minisign.pub"; }
  rm -rf "$tmp"
}

done_msg() {
  cat <<DONE

released $TAG: $(gh release view "$TAG" --json url --jq .url)
Next:
  - hosts: sudo secpipe update          (or SECPIPE_VERSION=$VERSION with install.sh)
  - fleet with auto-update: set the agent version on the secpipe server
  - this machine (if built from source): cargo install --path . --locked
  - add new CHANGELOG entries under "## Unreleased"
DONE
}

# keep in sync with .github/workflows/build.yml
MINISIGN_IMAGE=jedisct1/minisign@sha256:7e50f6eed1996662c553b68f550aa4a45ecc519f40fabd8ff2d5eab4b871b3d3

if [ $RESUME = 1 ]; then
  for t in git docker gh; do command -v $t >/dev/null || die "$t not found"; done
  git fetch -q origin main --tags
  if ! sha=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}"); then
    # stopped between "commit and push main" and the tag: the release commit must be on origin
    sha=$(git rev-parse origin/main)
    [ "$(git log -1 --format=%s "$sha")" = "Release $VERSION" ] \
      || die "tag $TAG not found and origin/main is not the \"Release $VERSION\" commit"
    step "wait for the main build of the release commit"
    wait_ci "$sha" main
    step "tag $TAG and publish"
    git tag "$TAG" "$sha"
    git push -q origin "$TAG"
  fi
  step "wait for the $TAG build"
  wait_ci "$sha" "$TAG"
  step "check release assets"
  check_assets
  done_msg
  exit 0
fi

# ---------------------------------------------------------------- preconditions
for t in git docker gh; do command -v $t >/dev/null || die "$t not found"; done
gh auth status >/dev/null 2>&1 || die "gh is not logged in (gh auth login)"
[ "$(git branch --show-current)" = main ] || die "not on main"
[ -z "$(git status --porcelain)" ] || die "working tree not clean"
git fetch -q origin main --tags
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || die "main is not in sync with origin/main"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && die "tag $TAG already exists"
newer=$(awk -v a="$VERSION" -v b="$CURRENT" 'BEGIN { split(a, x, "."); split(b, y, ".");
  for (i = 1; i <= 3; i++) { if (x[i] + 0 > y[i] + 0) { print 1; exit } if (x[i] + 0 < y[i] + 0) break } print 0 }')
[ "$newer" = 1 ] || die "$VERSION is not newer than $CURRENT"
notes=$(awk '/^## Unreleased/ {p=1; next} /^## / {p=0} p && NF' CHANGELOG.md)
[ -n "$notes" ] || die 'CHANGELOG.md has no entries under "## Unreleased"'

echo "release $CURRENT → $VERSION"
echo "$notes"

# ---------------------------------------------------------------- bump, build, test
COMMITTED=0
undo() { [ $COMMITTED = 1 ] || { git checkout -q -- Cargo.toml Cargo.lock CHANGELOG.md; echo "version bump undone" >&2; }; }
trap undo EXIT

step "bump version and date the changelog"
sed "s/^version = \"$CURRENT\"/version = \"$VERSION\"/" Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml
sed "s/^## Unreleased.*/## $VERSION — $(date +%Y-%m-%d)/" CHANGELOG.md > CHANGELOG.md.tmp && mv CHANGELOG.md.tmp CHANGELOG.md

step "build (tests + .deb packages)"
scripts/build.sh
grep -qx "version = \"$VERSION\"" <<<"$(grep -A1 '^name = "secpipe"$' Cargo.lock)" || die "Cargo.lock was not updated to $VERSION"

if [ ${#HOSTS[@]} -gt 0 ]; then
  step "dry-run on ${HOSTS[*]}"
  scripts/test-host.sh "${HOSTS[@]}" || die "dry-run failed"
else
  echo "note: no --test-host given; only CI's Ubuntu smoke test will run the build on a real system"
fi

step "changes"
git --no-pager diff --stat
if [ $YES = 0 ]; then
  printf 'commit, push and publish %s? [y/N] ' "$TAG"
  read -r answer
  [ "$answer" = y ] || [ "$answer" = Y ] || die "stopped; nothing was pushed"
fi

step "commit and push main"
git add Cargo.toml Cargo.lock CHANGELOG.md
git commit -q -m "Release $VERSION"
COMMITTED=1
git push -q origin main
SHA=$(git rev-parse HEAD)
wait_ci "$SHA" main

step "tag $TAG and publish"
git tag "$TAG"
git push -q origin "$TAG"
wait_ci "$SHA" "$TAG"

step "check release assets"
check_assets
done_msg
