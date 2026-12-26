#!/bin/sh
# Fail unless TAG may be released from COMMIT. Needs the full history.
# Prints --prerelease for tags such as v1.2.0-rc.1.
set -eu
[ $# = 2 ] || { echo "Usage: check-release-tag.sh TAG COMMIT" >&2; exit 2; }
tag=$1 commit=$2

fail() {
    echo "$1" >&2
    exit 1
}

version=$(git show "$commit:blood/agent/package.blood" | sed -n 's/^    version: "\(.*\)"$/\1/p')
[ -n "$version" ] || fail "cannot read the agent version"
case "$tag" in
    "v$version" | "v$version"-?*) ;;
    *) fail "tag $tag does not match agent version $version" ;;
esac
case "$tag" in
    *-*) flags=--prerelease ;;
    *) flags= ;;
esac

# Ask the remote: the tag can have moved since this run began. An annotated
# tag also has a ^{} line, which names its commit.
tagged=$(git ls-remote origin "refs/tags/$tag" "refs/tags/$tag^{}" | sort -k 2 | tail -n 1 | cut -f 1)
[ "$tagged" = "$commit" ] || fail "tag $tag is at ${tagged:-no commit}, not $commit"

git fetch --quiet origin refs/heads/main
git merge-base --is-ancestor "$commit" FETCH_HEAD || fail "$commit is not on main"
echo "$flags"
