#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${DOTNET_SDK_IMAGE:-mcr.microsoft.com/dotnet/sdk:9.0}"

docker run --rm \
  -v "$repo_root:/src" \
  -w /src \
  "$image" \
  bash -lc 'dotnet restore SSO-Auth.Tests/SSO-Auth.Tests.csproj && dotnet test SSO-Auth.Tests/SSO-Auth.Tests.csproj -c Release --no-restore && dotnet publish SSO-Auth/SSO-Auth.csproj -c Release --no-restore'
