#!/usr/bin/env bash
# Publish only after checking every draft asset's integrity and GitHub attestation.
# Args: tag (string), source commit (SHA), artifact directory (path).
# Requires GH_TOKEN and the GitHub workflow identity variables.
set -euo pipefail

tag="$1"
commit="$2"
directory="$3"
if [[ "$GITHUB_REF" != refs/heads/main ]]; then
  echo "Release publication requires the workflow on main" >&2
  exit 1
fi
if gh release view "$tag" --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
  echo "Release already exists; refusing to replace its assets" >&2
  exit 1
fi

verify_remote_tag() {
  local ref="refs/tags/$tag" refs resolved
  if ! refs=$(git ls-remote --exit-code -- "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" "$ref" "$ref^{}"); then
    echo "Cannot resolve release tag $tag on the remote" >&2
    return 1
  fi
  resolved=$(awk -v ref="$ref" '
    $2 == ref { tag = $1 }
    $2 == ref "^{}" { peeled = $1 }
    END { print peeled ? peeled : tag }
  ' <<< "$refs")
  if [[ -z "$resolved" || "$resolved" != "$commit" ]]; then
    echo "Remote release tag $tag does not match source commit $commit" >&2
    return 1
  fi
}

release_flags=()
if [[ "$tag" == *-* ]]; then
  release_flags+=(--prerelease)
fi
verify_remote_tag
gh release create "$tag" "$directory"/* \
  --repo "$GITHUB_REPOSITORY" --verify-tag --draft \
  --title "$tag" --generate-notes "${release_flags[@]}"
download_dir="$(mktemp -d)"
trap 'rm -rf "$download_dir"' EXIT
gh release download "$tag" --repo "$GITHUB_REPOSITORY" --dir "$download_dir"
just release-verify "$tag" "$commit" "$download_dir"
for artifact in "$download_dir"/*; do
  gh attestation verify "$artifact" --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" \
    --cert-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/heads/main" \
    --source-digest "$GITHUB_SHA" --source-ref refs/heads/main \
    --deny-self-hosted-runners
done
verify_remote_tag
gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --draft=false
