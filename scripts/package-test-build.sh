#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
publish_dir="$repo_root/SSO-Auth/bin/Release/net9.0/publish"
dist_dir="$repo_root/dist"
version="$(grep -E '^version:' "$repo_root/build.yaml" | head -1 | sed -E 's/version:[[:space:]]*"([^"]+)"/\1/')"
package="$dist_dir/jellyfin-plugin-sso-auth-$version-pocketid.zip"

"$repo_root/scripts/build-in-sdk-container.sh"

rm -rf "$dist_dir"
mkdir -p "$dist_dir"

(
  cd "$publish_dir"
  zip -q "$package" \
    SSO-Auth.dll \
    Duende.IdentityModel.OidcClient.dll \
    Duende.IdentityModel.dll \
    Lib.dll \
    FSharp.Core.dll
)

sha256sum "$package" > "$package.sha256"
printf '%s\n' "$package"
