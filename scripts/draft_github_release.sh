#!/usr/bin/env bash
# Creates a draft GitHub release with the files that were sent to Maven Central.
# BUNDLE holds the files and checksums.txt. CHECKSUMS_SHA256 is the digest of checksums.txt
# from the publishing job. The owner publishes the draft, and GitHub then creates the tag.
set -euo pipefail
bundle="${1:?usage: draft_github_release.sh BUNDLE}"
: "${CHECKSUMS_SHA256:?}" "${VERSION:?}" "${COMMIT:?}" "${GITHUB_REPOSITORY:?}"
cd "$bundle"
tag="v$VERSION"

printf '%s  checksums.txt\n' "$CHECKSUMS_SHA256" | shasum -a 256 --check --strict
shasum -a 256 --check --strict checksums.txt
listed="$( { awk '{print $2}' checksums.txt; echo checksums.txt; } | LC_ALL=C sort)"
if [[ "$(find . ! -type d | sed 's|^\./||' | LC_ALL=C sort)" != "$listed" ]]; then
  echo "The files differ from checksums.txt" >&2
  exit 1
fi

releases="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[].tag_name')"
if grep -Fxq -- "$tag" <<<"$releases"; then
  echo "A release or a draft for $tag already exists. Check it, or delete the draft and run this job again." >&2
  exit 1
fi

notes="Maven Central: \`ie.klatt.pyloros:pyloros:$VERSION\`

The files are the same as on Maven Central. Check them with \`sha256sum -c checksums.txt\`,
the \`.asc\` signatures, or \`gh attestation verify <file> --repo $GITHUB_REPOSITORY\`."
gh release create "$tag" ./* --repo "$GITHUB_REPOSITORY" --draft --target "$COMMIT" \
  --title "$tag" --notes "$notes" --generate-notes

# GitHub computes these digests from the files it received. A new draft can be missing from
# the list for a moment.
expected="$(shasum -a 256 ./* | sed -E 's|^([0-9a-f]+)  \./|sha256:\1  |' | LC_ALL=C sort)"
for delay in 2 5 10 0; do
  uploaded="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" \
    --jq ".[] | select(.tag_name == \"$tag\") | .assets[] | \"\(.digest)  \(.name)\"" | LC_ALL=C sort)"
  if [[ "$uploaded" == "$expected" ]]; then exit 0; fi
  sleep "$delay"
done
echo "The uploaded files differ. Do not publish the draft $tag." >&2
exit 1
