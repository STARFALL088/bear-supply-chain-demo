# Inherited supply-chain risk — miniature scan

Generated 2026-12-17T16:16:10Z · 10 sample repositories · SBOMs from syft, scores from the OpenSSF Scorecard public API, advisories from OSV.

## Headline

- 584 package versions in the 10 dependency trees; 544 (93.2%) resolved to a GitHub repository.
- 421 package versions have a Scorecard score; **123 (22.6% of resolved repos) have no Scorecard data at all (404)**.
- 21 (3.6%) package versions match at least one public OSV advisory; 193 scored packages are below 5.0.
- **212 (36.3%) package versions carry inherited risk** (OSV advisory on that version, or Scorecard < 5.0).

## Per project

| project | eco | score | deps | scored | no Scorecard (404) | median dep score | < 5.0 | vulnerable pkgs | inherited risk |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| axios (axios/axios) | npm | 7.4 | 25 | 17 | 8 (32.0%) | 3.80 | 13 | 0 | 13 |
| koa (koajs/koa) | npm | 7.7 | 35 | 35 | 0 (0%) | 6.20 | 14 | 0 | 14 |
| httpx (encode/httpx) | pypi | 5.7 | 15 | 11 | 4 (26.7%) | 6.60 | 3 | 3 | 6 |
| flask (pallets/flask) | pypi | 7.1 | 78 | 62 | 15 (19.5%) | 5.95 | 21 | 7 | 28 |
| gin (gin-gonic/gin) | golang | 6.2 | 36 | 30 | 2 (6.2%) | 4.60 | 18 | 2 | 20 |
| echo (labstack/echo) | golang | 6.2 | 8 | 6 | 0 (0%) | 3.95 | 4 | 2 | 5 |
| gson (google/gson) | maven | 9.4 | 17 | 3 | 0 (0%) | 7.80 | 0 | 0 | 0 |
| guava (google/guava) | maven | 8.7 | 17 | 2 | 0 (0%) | 5.15 | 1 | 0 | 1 |
| ripgrep (BurntSushi/ripgrep) | cargo | 5.4 | 54 | 50 | 4 (7.4%) | 5.00 | 22 | 1 | 23 |
| bat (sharkdp/bat) | cargo | 5.4 | 299 | 205 | 90 (30.5%) | 5.00 | 97 | 6 | 102 |

## Q1 — Which Scorecard checks are weakest on dependencies?

Deduplicated by dependency repository. `below 5` = check score under 5 of 10. Scorecard's `-1` (inconclusive) checks are counted separately and excluded from means. Only repositories with Scorecard data are counted.

| check | scored repos | mean score | below 5 | <5 % | zero | inconclusive (-1) |
|---|---:|---:|---:|---:|---:|---:|
| CII-Best-Practices | 289 | 0.23 | 277 | 95.8% | 274 | 0 |
| Branch-Protection | 197 | 0.92 | 188 | 95.4% | 145 | 92 |
| SAST | 286 | 1.51 | 238 | 83.2% | 235 | 3 |
| Fuzzing | 289 | 2.35 | 221 | 76.5% | 221 | 0 |
| Pinned-Dependencies | 247 | 2.44 | 180 | 72.9% | 159 | 42 |
| Security-Policy | 289 | 3.55 | 188 | 65.1% | 173 | 0 |
| Code-Review | 289 | 3.70 | 178 | 61.6% | 79 | 0 |
| Token-Permissions | 244 | 4.55 | 132 | 54.1% | 132 | 45 |
| Maintained | 289 | 4.60 | 155 | 53.6% | 120 | 0 |
| Signed-Releases | 19 | 4.32 | 10 | 52.6% | 9 | 270 |

By ecosystem (three weakest checks scored for at least half of that ecosystem's dependency repos, to avoid ranking checks with only one or two data points):

| ecosystem | dep repos | weakest checks (mean score, n repos) |
|---|---:|---|
| npm | 44 | CII-Best-Practices (0.0, n=44), Fuzzing (0.0, n=44), Branch-Protection (0.7, n=35) |
| pypi | 68 | CII-Best-Practices (0.8, n=68), Branch-Protection (2.0, n=44), SAST (2.4, n=68) |
| golang | 31 | CII-Best-Practices (0.2, n=31), Branch-Protection (0.7, n=23), SAST (1.1, n=28) |
| maven | 5 | CII-Best-Practices (0.4, n=5), Code-Review (3.0, n=5), SAST (3.2, n=5) |
| cargo | 141 | CII-Best-Practices (0.0, n=141), Branch-Protection (0.6, n=93), SAST (0.7, n=141) |

## Q2 — Do well-scored projects depend on low-scoring or vulnerable packages?

- **axios** scores 7.4 itself; its 17 scored dependencies have median 3.80. 13 fall below 5.0, 0 carry OSV advisories, 14 score >2 points below the project.
- **koa** scores 7.7 itself; its 35 scored dependencies have median 6.20. 14 fall below 5.0, 0 carry OSV advisories, 15 score >2 points below the project.
- **httpx** scores 5.7 itself; its 11 scored dependencies have median 6.60. 3 fall below 5.0, 3 carry OSV advisories, 0 score >2 points below the project.
- **flask** scores 7.1 itself; its 62 scored dependencies have median 5.95. 21 fall below 5.0, 7 carry OSV advisories, 22 score >2 points below the project.
- **gin** scores 6.2 itself; its 30 scored dependencies have median 4.60. 18 fall below 5.0, 2 carry OSV advisories, 11 score >2 points below the project.
- **echo** scores 6.2 itself; its 6 scored dependencies have median 3.95. 4 fall below 5.0, 2 carry OSV advisories, 3 score >2 points below the project.
- **gson** scores 9.4 itself; its 3 scored dependencies have median 7.80. 0 fall below 5.0, 0 carry OSV advisories, 1 score >2 points below the project.
- **guava** scores 8.7 itself; its 2 scored dependencies have median 5.15. 1 fall below 5.0, 0 carry OSV advisories, 2 score >2 points below the project.
- **ripgrep** scores 5.4 itself; its 50 scored dependencies have median 5.00. 22 fall below 5.0, 1 carry OSV advisories, 8 score >2 points below the project.
- **bat** scores 5.4 itself; its 205 scored dependencies have median 5.00. 97 fall below 5.0, 6 carry OSV advisories, 41 score >2 points below the project.

Worst individual dependencies of well-scored projects (score < 5.0 or any OSV advisory):

| project | package@version | Scorecard | OSV advisories |
|---|---|---:|---:|
| bat | heapless@0.8.0 | — | 9 |
| flask | uv@0.12.0 | — | 2 |
| bat | bincode@1.3.3 | — | 1 |
| bat | proc-macro-error2@2.0.1 | — | 1 |
| bat | unsafe-libyaml@0.2.11 | — | 1 |
| axios | agent-base@6.0.2 | 1.6 | 0 |
| axios | asynckit@0.4.0 | 2 | 0 |
| axios | delayed-stream@1.0.0 | 2 | 0 |
| koa | ee-first@1.1.1 | 2 | 0 |
| koa | escape-html@1.0.3 | 2 | 0 |
| koa | keygrip@1.1.0 | 2 | 0 |
| gin | github.com/go-playground/assert/v2@v2.2.0 | 2 | 0 |
| gin | github.com/modern-go/concurrent@v0.0.0-20180306012644-bacd9c7ef1dd | 2 | 0 |
| bat | ansi_colours@1.2.3 | 2 | 0 |
| bat | content_inspector@0.2.4 | 2 | 0 |

(`—` in the Scorecard column means the package has no GitHub repository resolution or no Scorecard data (404), not a zero score.)

## Q3 — Do many projects rely on the same weak packages?

507 distinct package names; 57 appear in 2 or more of the 10 trees; 20 of those are weak in at least one version (OSV advisory or Scorecard < 5).

Shared weak packages (sorted by number of projects, then advisories, then lowest Scorecard):

| package | eco | projects | versions | Scorecard | vuln versions / advisories |
|---|---|---:|---:|---:|---:|
| cryptography | pypi | 2 (flask, httpx) | 2 | 8.5 | 2 / 15 |
| golang.org/x/net | golang | 2 (echo, gin) | 2 | 5.5 | 2 / 11 |
| serde_json | cargo | 2 (bat, ripgrep) | 2 | 6.5 | 1 / 3 |
| pytest | pypi | 2 (flask, httpx) | 2 | 7.9 | 1 / 2 |
| golang.org/x/text | golang | 2 (echo, gin) | 2 | 4.4 | 1 / 1 |
| r-efi | cargo | 2 (bat, ripgrep) | 1 | 2.8 | 0 / 0 |
| github.com/davecgh/go-spew | golang | 2 (echo, gin) | 1 | 2.9 | 0 / 0 |
| same-file | cargo | 2 (bat, ripgrep) | 1 | 3.1 | 0 / 0 |
| termcolor | cargo | 2 (bat, ripgrep) | 1 | 3.1 | 0 / 0 |
| shlex | cargo | 2 (bat, ripgrep) | 2 | 3.5 | 0 / 0 |
| scopeguard | cargo | 2 (bat, ripgrep) | 1 | 3.7 | 0 / 0 |
| cfg-if | cargo | 2 (bat, ripgrep) | 1 | 3.9 | 0 / 0 |
| rustversion | cargo | 2 (bat, ripgrep) | 1 | 4 | 0 / 0 |
| winapi-util | cargo | 2 (bat, ripgrep) | 1 | 4 | 0 / 0 |
| memmap2 | cargo | 2 (bat, ripgrep) | 2 | 4.1 | 0 / 0 |
| pkg-config | cargo | 2 (bat, ripgrep) | 2 | 4.3 | 0 / 0 |
| quote | cargo | 2 (bat, ripgrep) | 1 | 4.3 | 0 / 0 |
| encoding_rs | cargo | 2 (bat, ripgrep) | 2 | 4.7 | 0 / 0 |
| glob | cargo | 2 (bat, ripgrep) | 2 | 4.7 | 0 / 0 |
| bstr | cargo | 2 (bat, ripgrep) | 2 | 4.9 | 0 / 0 |

With two repositories per ecosystem, the maximum shared count is 2; a larger stratified sample would be needed to rank packages by breadth of use.

## Coverage and missing data

- No GitHub repository could be resolved for 40 package versions:
  - `unresolved:no-github-url-in-pom`: 15
  - `unresolved:snapshot-or-missing-version`: 14
  - `unresolved:no-github-url-in-cratesio-metadata`: 4
  - `unresolved:non-github-module-host(gopkg.in)`: 2
  - `unresolved:no-github-url-in-pypi-metadata`: 1
  - `unresolved:non-github-module-host(go.mongodb.org)`: 1
  - `unresolved:non-github-module-host(go.uber.org)`: 1
  - `unresolved:non-github-module-host(go.yaml.in)`: 1
  - `unresolved:non-github-module-host(google.golang.org)`: 1
- Scorecard 404 (no data) for 123 dependency repositories. These are kept as their own category rather than dropped — dropping them biases toward well-instrumented (safer) packages.
- OSV: queried every versioned package version; 21 matched at least one advisory.

## Method and limitations

- Sample: 10 well-known repositories across five ecosystems (cargo, golang, maven, npm, pypi). This is an illustrative demo, not a stratified sample.
- SBOMs come from syft on each repo's root lockfile/manifest (not the whole directory, which would pull in test-fixture lockfiles). Maven has no root lockfile, so multi-module POMs are scanned with test modules excluded where possible; Maven POM cataloging only sees direct declarations.
- syft's npm cataloger reports runtime packages from `package-lock.json` and omits devDependencies, whereas `Cargo.lock`, `uv.lock` and `requirements.txt` include the dev/test packages listed there. Ecosystem dependency counts are therefore not perfectly comparable.
- Go package paths include sub-packages, so some Go rows may not match an OSV module entry. Maven versions that are SNAPSHOTs cannot be resolved on Central.
- Only vulnerabilities already public in OSV are reported. Everything here is package/repository aggregate — no ranking of individual maintainers.
