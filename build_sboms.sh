#!/usr/bin/env bash
# Regenerate the CycloneDX SBOMs in out/sbom/ from the cloned sample repos.
# Each SBOM is scoped to the repo's root lockfile/manifest so test-fixture
# lockfiles inside the repos are not counted as project dependencies.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p out/sbom out/cache

# npm: root package-lock.json
syft file:sample/axios/package-lock.json -o cyclonedx-json=out/sbom/axios.cdx.json -q
syft file:sample/koa/package-lock.json   -o cyclonedx-json=out/sbom/koa.cdx.json -q

# PyPI: root requirements.txt / uv.lock
syft file:sample/httpx/requirements.txt -o cyclonedx-json=out/sbom/httpx.cdx.json -q
syft file:sample/flask/uv.lock         -o cyclonedx-json=out/sbom/flask.cdx.json -q

# Go: root go.mod
syft file:sample/gin/go.mod  -o cyclonedx-json=out/sbom/gin.cdx.json -q
syft file:sample/echo/go.mod -o cyclonedx-json=out/sbom/echo.cdx.json -q

# Maven: no root lockfile; scan multi-module POMs, excluding test modules
syft dir:sample/gson --exclude './test-*' \
  -o cyclonedx-json=out/sbom/gson.cdx.json -q
syft dir:sample/guava \
  --exclude './guava-tests/**' --exclude './android/guava-tests/**' \
  --exclude './guava-testlib/**' --exclude './android/guava-testlib/**' \
  --exclude './integration-tests/**' --exclude './futures/listenablefuture9999/**' \
  -o cyclonedx-json=out/sbom/guava.cdx.json -q

# Cargo: root Cargo.lock
syft file:sample/ripgrep/Cargo.lock -o cyclonedx-json=out/sbom/ripgrep.cdx.json -q
syft file:sample/bat/Cargo.lock     -o cyclonedx-json=out/sbom/bat.cdx.json -q

echo "wrote SBOMs to out/sbom/"
