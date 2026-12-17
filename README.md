# Inherited supply-chain risk — miniature BEAR prototype

A small end-to-end prototype for the kind of pipeline described in the OpenSSF BEAR mentorship
project: take SBOMs of real projects, map every dependency to its upstream repository, pull OpenSSF
Scorecard results and OSV advisories, and look at the **risk a project inherits from its
dependencies** — not just its own score.

It is intentionally tiny (10 repositories, 5 ecosystems) and runs entirely against public APIs
with no credentials: OpenSSF Scorecard (`api.securityscorecards.dev`), OSV (`api.osv.dev`), and
package-registry metadata (npm, PyPI, Maven Central, crates.io). Python uses only the standard
library.

Final generated output: [`out/summary.md`](out/summary.md) and [`out/dataset.json`](out/dataset.json).

## Sample

Two well-known repositories per ecosystem (root manifests only):

| Ecosystem | Project | Repo | Manifest |
|---|---|---|---|
| npm | axios | `axios/axios` | `package-lock.json` |
| npm | koa | `koajs/koa` | `package-lock.json` |
| PyPI | httpx | `encode/httpx` | `requirements.txt` |
| PyPI | flask | `pallets/flask` | `uv.lock` |
| Go | gin | `gin-gonic/gin` | `go.mod` |
| Go | echo | `labstack/echo` | `go.mod` |
| Maven | gson | `google/gson` | `pom.xml` (multi-module) |
| Maven | guava | `google/guava` | `pom.xml` (multi-module) |
| Cargo | ripgrep | `BurntSushi/ripgrep` | `Cargo.lock` |
| Cargo | bat | `sharkdp/bat` | `Cargo.lock` |

## Pipeline

1. **SBOM** — `syft` emits CycloneDX JSON for each project's root manifest
   ([`build_sboms.sh`](build_sboms.sh) → `out/sbom/*.cdx.json`).
2. **Package → repo resolution** — for every package purl in the SBOMs, resolve the GitHub
   `owner/repo` from ecosystem metadata:
   - npm: `registry.npmjs.org` (`repository` field, per version or package root)
   - PyPI: `pypi.org/pypi/<name>/json` (`project_urls` / `home_page`)
   - Go: module path (`github.com/owner/repo/...`; `golang.org/x/...` → `golang/...`)
   - Maven: `.pom` `<scm>` block from Maven Central
   - Cargo: `crates.io/api/v1/crates/<name>` (`repository` / `homepage`)
3. **Scorecard** — fetch the project's and every resolved dependency repo's score and per-check
   scores. A `404` ("no Scorecard data") is recorded as its own category, never dropped.
4. **OSV** — batch-query `api.osv.dev/v1/querybatch` for every `package@version`, with a
   per-package `/v1/query` fallback.
5. **Analysis** — aggregate into `out/dataset.json` and generate `out/summary.md` around three
   questions: weakest Scorecard checks per ecosystem, risk inherited by well-scored projects, and
   weak packages shared across projects.

All HTTP responses are cached in `out/cache/`, so reruns are fast. Delete the cache to refresh
live Scorecard/OSV/registry data.

## Reproduce

```bash
# requirements: syft (tested with 1.58.0), python3 (3.12, stdlib only), curl/git
cd bear-supply-chain-demo

# 1. clone sample repos into sample/<name> (depth 1), then build SBOMs
./build_sboms.sh

# 2. run the pipeline (writes out/dataset.json + out/summary.md)
python3 scan.py
```

The 10 sample clones are in `sample/`; `repos/` holds shallow reference clones of
`ossf/scorecard`, `anchore/syft`, `guacsec/guac`, `ossf/wg-bear`, `ossf/criticality_score`, and
`google/osv.dev` used while exploring the tools.

## What the miniature run shows (10 repos, 584 package versions)

- 544/584 package versions (93.2%) resolved to a GitHub repository.
- 421 package versions had a Scorecard score; **123 (22.6% of resolved package versions) had no
  Scorecard data at all (404)**. Missing coverage is concentrated in long-tail dependencies.
- 21 package versions (3.6%) matched at least one public OSV advisory; 193 scored package versions
  scored below 5.0.
- **212 package versions (36.3%) carried inherited risk** (OSV advisory on that version, or
  dependency Scorecard < 5.0).
- High-scoring projects still inherit weak dependencies. Example: `axios` itself scores 7.4, but
  its 17 scored dependencies have a median score of 3.80 and 13 fall below 5.0. `flask` (7.1) has
  21/62 scored dependencies below 5.0 and 7 vulnerable package versions.
- Shared weak points exist even in this tiny sample: e.g. `golang.org/x/net` is used by both `gin`
  and `echo` (11 advisories across two versions), `serde_json` by `bat` and `ripgrep` (3
  advisories), and `cryptography` by `flask` and `httpx` (15 advisories).
- Scorecard check weaknesses on dependencies are dominated by low-coverage/process checks
  (`CII-Best-Practices`, `Branch-Protection`, `SAST`, `Fuzzing`); inconclusive `-1` checks are kept
  separate from real 0–10 scores.

Full tables and per-project breakdown: [`out/summary.md`](out/summary.md).

## Honest caveats

- **Illustrative sample, not stratified.** Two repos per ecosystem cannot support ecosystem-wide
  claims; it is meant to validate the mechanics and surface the design questions BEAR cares about.
- **Missing data is informative, not dropped.** Scorecard 404s are a separate category. Treating
  them as zero or as safe would bias conclusions in opposite directions.
- **SBOM scope.** SBOMs come from each repo's root manifest. Directory scans would pull in
  test-fixture lockfiles (e.g. axios's docs site lockfile, bat's syntax-test requirements).
- **Ecosystem comparability.** `syft`'s npm cataloger reports runtime packages and omits
  devDependencies from `package-lock.json`, while `Cargo.lock`, `uv.lock`, and `requirements.txt`
  include the dev/test packages listed in those files. Maven POMs only expose direct declarations
  (no transitive resolution via syft).
- **Package→repo resolution is a heuristic** based on registry metadata; some packages have no
  GitHub URL, use another host, or point at a mirror/monorepo. 40/584 package versions did not
  resolve to a GitHub repo.
- **Only public OSV advisories are reported.** Nothing here singles out individual maintainers;
  all analysis is package/repository aggregate.
- Scorecard and OSV are live services; results change over time.
