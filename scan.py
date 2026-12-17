#!/usr/bin/env python3
"""Miniature OpenSSF inherited-supply-chain-risk pipeline.

For a sample of repositories:
  SBOM (syft, already produced in out/sbom/*.cdx.json)
    -> every package purl
    -> resolve each package to its GitHub repository (registry metadata / module path / POM)
    -> OpenSSF Scorecard score for every project and dependency repo (public API)
    -> OSV vulnerability matches for every package@version (querybatch API)
    -> out/dataset.json + out/summary.md

Design choices mirror the BEAR project's open design questions:
  * missing Scorecard data is kept as its own category ("no-scorecard-data"), never dropped
  * per-check scores are kept, not just the aggregate
  * reporting is aggregate / package level, no maintainer rankings
  * only public OSV advisories are reported
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import re
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "out"
CACHE = OUT / "cache"
CACHE.mkdir(parents=True, exist_ok=True)
UA = "bear-supply-chain-demo/0.1 (+https://github.com/STARFALL088)"

PURL_TYPES = {"npm", "pypi", "golang", "maven", "cargo"}
OSV_ECO = {"npm": "npm", "pypi": "PyPI", "golang": "Go", "maven": "Maven", "cargo": "crates.io"}

SAMPLE = json.loads((BASE / "sample_projects.json").read_text())


# --------------------------------------------------------------------------- HTTP

def _http(url, headers=None, timeout=30, retries=4):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    delay = 1.0
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            code = e.code
            try:
                body = e.read()
            except Exception:
                body = b""
            if code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            return code, body
        except Exception as e:  # noqa: BLE001
            if attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            return 0, str(e).encode()
    return 0, b""


def _post_json(url, payload, timeout=90):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, None
    except Exception as e:  # noqa: BLE001
        return 0, {"error": str(e)}


def _cache_file(kind, key):
    h = hashlib.sha1(key.encode()).hexdigest()[:10]
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", key)[:50]
    return CACHE / f"{kind}-{h}-{safe}.json"


def cached(kind, key, fn):
    p = _cache_file(kind, key)
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            pass
    val = fn()
    p.write_text(json.dumps(val))
    return val


# --------------------------------------------------------------------------- purl

def parse_purl(purl):
    """Tiny purl parser: pkg:type/namespace/name@version."""
    if not purl or not purl.startswith("pkg:"):
        return None
    p = purl[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in p:
        return None
    typ, rest = p.split("/", 1)
    if "@" in rest:
        name_enc, version = rest.rsplit("@", 1)
    else:
        name_enc, version = rest, None
    parts = name_enc.split("/")
    name = urllib.parse.unquote(parts[-1])
    ns = urllib.parse.unquote("/".join(parts[:-1])) if len(parts) > 1 else None
    return {"type": typ, "namespace": ns, "name": name, "version": version}


def native_name(pkg):
    """Name as the ecosystem's own registries / OSV expect it."""
    t, ns, name = pkg["type"], pkg["namespace"], pkg["name"]
    if t == "npm":
        return f"{ns}/{name}" if ns else name
    if t == "golang":
        return f"{ns}/{name}" if ns else name
    if t == "maven":
        return f"{ns}:{name}" if ns else name
    return name  # pypi, cargo


GITHUB_RE = re.compile(r"github\.com[/:]([^/\s#?]+)/([^/\s#?]+)")


def github_slug(url):
    """Normalise any GitHub URL / shorthand to 'owner/repo', or None."""
    if not url:
        return None
    u = str(url).strip()
    if u.startswith("github:"):
        u = "https://github.com/" + u[len("github:"):]
    u = u.replace("git+", "")
    m = GITHUB_RE.search(u)
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    repo = re.sub(r"\.git$", "", repo).strip("/")
    if not owner or not repo or owner.startswith("."):
        return None
    return f"{owner}/{repo}"


def _repo_field(v):
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        return v.get("url")
    return None


# --------------------------------------------------------------------------- resolution

def _resolve_npm(ns, name, version):
    full = f"{ns}/{name}" if ns else name

    def fetch():
        st, body = _http("https://registry.npmjs.org/" + urllib.parse.quote(full, safe="@"))
        res = {"status": st, "root": None, "versions": {}}
        if st == 200:
            try:
                d = json.loads(body)
            except Exception:  # noqa: BLE001
                return res
            res["root"] = github_slug(_repo_field(d.get("repository")))
            for v, info in (d.get("versions") or {}).items():
                if not isinstance(info, dict):
                    continue
                s = github_slug(_repo_field(info.get("repository")))
                if s:
                    res["versions"][v] = s
        return res

    meta = cached("npm", full, fetch)
    if meta.get("status") != 200:
        return None, f"npm-registry-http-{meta.get('status')}"
    slug = meta.get("versions", {}).get(version) or meta.get("root")
    if slug:
        return slug, "npm-registry.repository"
    return None, "no-github-url-in-registry"


def _resolve_pypi(ns, name, version):
    def fetch():
        st, body = _http(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        out = {"status": st, "slug": None}
        if st != 200:
            return out
        try:
            info = json.loads(body).get("info", {})
        except Exception:  # noqa: BLE001
            return out
        urls = []
        for k, v in (info.get("project_urls") or {}).items():
            urls.append((str(k), v))
        if info.get("home_page"):
            urls.append(("home_page", info["home_page"]))
        urls.sort(key=lambda kv: 0 if re.search(r"source|code|repo|github|home", kv[0], re.I) else 1)
        for _, v in urls:
            s = github_slug(v)
            if s:
                out["slug"] = s
                break
        return out

    meta = cached("pypi", name, fetch)
    if meta.get("status") != 200:
        return None, f"pypi-http-{meta.get('status')}"
    if meta.get("slug"):
        return meta["slug"], "pypi-project-urls"
    return None, "no-github-url-in-pypi-metadata"


def _resolve_golang(ns, name, version):
    full = f"{ns}/{name}" if ns else name
    seg = full.split("/")
    if seg[0].lower() == "github.com" and len(seg) >= 3:
        return f"{seg[1]}/{seg[2]}", "go-module-path"
    if full.startswith("golang.org/x/"):
        sub = full[len("golang.org/x/"):].split("/")[0]
        return f"golang/{sub}", "golang.org/x mapped to github.com/golang"
    return None, f"non-github-module-host({seg[0]})"


def _resolve_maven(ns, name, version):
    if not version or version.endswith("-SNAPSHOT"):
        return None, "snapshot-or-missing-version"
    group = ns or ""

    def fetch():
        gp = group.replace(".", "/")
        url = f"https://repo1.maven.org/maven2/{gp}/{name}/{version}/{name}-{version}.pom"
        st, body = _http(url)
        out = {"status": st, "slug": None}
        if st != 200:
            return out
        txt = body.decode("utf-8", "replace")
        m = re.search(r"<scm>.*?</scm>", txt, re.S | re.I)
        scopes = ([m.group(0)] if m else []) + [txt]
        for chunk in scopes:
            mm = re.search(r"https?://[^<\s\"]*github\.com[^<\s\"]*", chunk)
            if mm:
                s = github_slug(mm.group(0))
                if s:
                    out["slug"] = s
                    break
        return out

    meta = cached("maven", f"{group}:{name}:{version}", fetch)
    if meta.get("status") != 200:
        return None, f"maven-pom-http-{meta.get('status')}"
    if meta.get("slug"):
        return meta["slug"], "pom-scm-url"
    return None, "no-github-url-in-pom"


def _resolve_cargo(ns, name, version):
    def fetch():
        st, body = _http(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}")
        out = {"status": st, "slug": None}
        if st != 200:
            return out
        try:
            c = json.loads(body).get("crate", {})
        except Exception:  # noqa: BLE001
            return out
        out["slug"] = github_slug(c.get("repository")) or github_slug(c.get("homepage"))
        return out

    meta = cached("cargo", name, fetch)
    if meta.get("status") != 200:
        return None, f"cratesio-http-{meta.get('status')}"
    if meta.get("slug"):
        return meta["slug"], "crate.repository"
    return None, "no-github-url-in-cratesio-metadata"


RESOLVERS = {
    "npm": _resolve_npm,
    "pypi": _resolve_pypi,
    "golang": _resolve_golang,
    "maven": _resolve_maven,
    "cargo": _resolve_cargo,
}


def _resolve_pkg(pkg):
    """-> {"slug": "owner/repo"|None, "via": "..."}"""
    fn = RESOLVERS[pkg["type"]]
    try:
        slug, via = fn(pkg["namespace"], pkg["name"], pkg["version"])
    except Exception as e:  # noqa: BLE001
        slug, via = None, f"resolver-error({type(e).__name__}: {e})"
    return {"slug": slug, "via": via}


# --------------------------------------------------------------------------- scorecard

def _scorecard(slug):
    def fetch():
        st, body = _http(f"https://api.securityscorecards.dev/projects/github.com/{slug}")
        out = {"status": st, "score": None, "date": None, "checks": {}}
        if st == 200:
            try:
                d = json.loads(body)
            except Exception:  # noqa: BLE001
                return out
            out["score"] = d.get("score")
            out["date"] = d.get("date")
            out["checks"] = {
                c.get("name"): c.get("score")
                for c in (d.get("checks") or [])
                if c.get("name")
            }
        return out

    return cached("sc", slug.lower(), fetch)


# --------------------------------------------------------------------------- OSV

def _osv_queries(pkgs):
    """pkgs: list of dicts with type, native name, version. Returns key -> {count, ids}."""
    cache_file = CACHE / "osv-results.json"
    store = {}
    if cache_file.exists():
        try:
            store = json.loads(cache_file.read_text())
        except Exception:  # noqa: BLE001
            store = {}

    keys = {}
    todo = []
    for p in pkgs:
        eco = OSV_ECO.get(p["type"])
        if not eco or not p.get("version"):
            continue
        k = f"{eco}|{p['native']}|{p['version']}"
        keys[k] = (p["type"], p["native"], p["version"], eco)
        if k not in store or not store[k].get("ok"):
            todo.append(k)

    def save():
        cache_file.write_text(json.dumps(store))

    chunk_size = 200
    for i in range(0, len(todo), chunk_size):
        chunk = todo[i:i + chunk_size]
        payload = {"queries": [
            {"package": {"name": keys[k][1], "ecosystem": keys[k][3]}, "version": keys[k][2]}
            for k in chunk
        ]}
        st, resp = _post_json("https://api.osv.dev/v1/querybatch", payload)
        if st == 200 and isinstance(resp, dict) and "results" in resp:
            for k, r in zip(chunk, resp["results"]):
                vulns = r.get("vulns") or []
                store[k] = {"ok": True, "count": len(vulns), "ids": sorted(v.get("id", "") for v in vulns)}
        else:
            # fall back to one-by-one /v1/query so one bad query does not sink the chunk
            for k in chunk:
                _, name, ver, eco = keys[k]
                qst, qresp = _post_json("https://api.osv.dev/v1/query",
                                        {"package": {"name": name, "ecosystem": eco}, "version": ver})
                if qst == 200 and isinstance(qresp, dict):
                    vulns = qresp.get("vulns") or []
                    store[k] = {"ok": True, "count": len(vulns), "ids": sorted(v.get("id", "") for v in vulns)}
                else:
                    store[k] = {"ok": False, "error": qst, "detail": qresp if isinstance(qresp, dict) else None,
                                "count": None, "ids": []}
        save()

    return store


# --------------------------------------------------------------------------- load

def load_sbom(path):
    data = json.loads(Path(path).read_text())
    seen = set()
    out = []
    for c in data.get("components", []):
        purl = c.get("purl")
        if not purl:
            continue
        p = parse_purl(purl)
        if not p or p["type"] not in PURL_TYPES:
            continue  # drops GitHub Actions & other non-package purls
        key = (p["type"], p["namespace"] or "", p["name"], p["version"] or "")
        if key in seen:
            continue
        seen.add(key)
        p["purl"] = purl
        p["native"] = native_name(p)
        out.append(p)
    return out


def pct(num, den):
    return round(100.0 * num / den, 1) if den else None


# --------------------------------------------------------------------------- main

def main():
    projects_in = []
    for s in SAMPLE:
        deps = load_sbom(OUT / "sbom" / f"{s['dir']}.cdx.json")
        projects_in.append({**s, "deps": deps})
        print(f"  sbom {s['dir']}: {len(deps)} package purls", flush=True)

    # unique package identities across the whole sample
    uniq = {}
    for p in projects_in:
        for d in p["deps"]:
            k = (d["type"], d["namespace"] or "", d["name"], d["version"] or "")
            uniq[k] = {"type": d["type"], "namespace": d["namespace"], "name": d["name"],
                       "version": d["version"], "native": d["native"], "name_ns": d["native"]}
    print(f"resolving {len(uniq)} unique packages to GitHub repos ...", flush=True)
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(_resolve_pkg, list(uniq.values())))
    resolved = {k: r for k, r in zip(uniq.keys(), res)}
    n_with_repo = sum(1 for r in res if r["slug"])
    print(f"  resolved {n_with_repo}/{len(res)} packages to a GitHub repo", flush=True)

    # scorecard for the sample projects + every resolved dependency repo
    slugs = {}
    for s in SAMPLE:
        slugs[s["repo"].lower()] = s["repo"]
    for k, r in resolved.items():
        if r["slug"]:
            slugs.setdefault(r["slug"].lower(), r["slug"])
    print(f"fetching Scorecard for {len(slugs)} repos ...", flush=True)
    with cf.ThreadPoolExecutor(max_workers=5) as ex:
        sc_list = list(ex.map(_scorecard, list(slugs.values())))
    sc = {slug.lower(): out for slug, out in zip(slugs.values(), sc_list)}
    n_found = sum(1 for v in sc.values() if v.get("status") == 200 and v.get("score") is not None)
    n_miss = sum(1 for v in sc.values() if v.get("status") == 404)
    print(f"  scorecard found {n_found}, 404 {n_miss}, other {len(sc) - n_found - n_miss}", flush=True)

    # OSV for every package@version
    print("querying OSV ...", flush=True)
    all_pkgs = list(uniq.values())
    osv = _osv_queries(all_pkgs)
    print(f"  osv entries {len(osv)}", flush=True)

    # ---------------- assemble dataset
    def osv_for(d):
        eco = OSV_ECO.get(d["type"])
        if not eco or not d.get("version"):
            return None
        k = f"{eco}|{d['native']}|{d['version']}"
        return osv.get(k)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dataset = {"generated_at": now, "sample": [], "projects": {}}

    for s in projects_in:
        pkey = s["dir"]
        project_repo = s["repo"]
        project_sc = sc.get(project_repo.lower(), {})
        deps_out = []

        for d in s["deps"]:
            k = (d["type"], d["namespace"] or "", d["name"], d["version"] or "")
            r = resolved[k]
            slug = r["slug"]
            if slug and slug.lower() == project_repo.lower():
                continue  # project depending on itself / monorepo internal modules
            osv_res = osv_for(d)
            sc_res = sc.get(slug.lower()) if slug else None

            entry = {
                "purl": d["purl"],
                "ecosystem": s["ecosystem"],
                "purl_type": d["type"],
                "name": d["native"],
                "version": d["version"],
                "repo": slug,
                "repo_status": "resolved" if slug else f"unresolved:{r['via']}",
                "repo_via": r["via"] if slug else None,
                "scorecard_score": None,
                "scorecard_date": None,
                "checks": None,
                "scorecard_status": "no-github-repo" if not slug else None,
                "osv_count": None,
                "osv_ids": [],
            }
            if slug and sc_res:
                if sc_res.get("status") == 200 and sc_res.get("score") is not None:
                    entry["scorecard_score"] = sc_res["score"]
                    entry["scorecard_date"] = sc_res.get("date")
                    entry["checks"] = sc_res.get("checks") or {}
                    entry["scorecard_status"] = "found"
                elif sc_res.get("status") == 404:
                    entry["scorecard_status"] = "no-scorecard-data(404)"
                else:
                    entry["scorecard_status"] = f"scorecard-http-{sc_res.get('status')}"
            if osv_res is not None:
                if osv_res.get("ok"):
                    entry["osv_count"] = osv_res.get("count")
                    entry["osv_ids"] = osv_res.get("ids", [])
                else:
                    entry["osv_count"] = None
                    entry["osv_error"] = osv_res.get("error")
            deps_out.append(entry)

        project_entry = {
            "dir": s["dir"],
            "ecosystem": s["ecosystem"],
            "repo": project_repo,
            "project_score": project_sc.get("score") if project_sc.get("status") == 200 else None,
            "project_scorecard_status": ("found" if project_sc.get("status") == 200 else
                                         f"http-{project_sc.get('status')}"),
            "project_checks": project_sc.get("checks") if project_sc.get("status") == 200 else None,
            "deps": deps_out,
        }
        dataset["projects"][pkey] = project_entry
        dataset["sample"].append({
            "dir": pkey, "ecosystem": s["ecosystem"], "repo": project_repo,
            "project_score": project_entry["project_score"],
        })

    (OUT / "dataset.json").write_text(json.dumps(dataset, indent=1))
    print(f"wrote {OUT / 'dataset.json'}", flush=True)

    summary = build_summary(dataset, projects_in)
    (OUT / "summary.md").write_text(summary)
    print(summary)
    print(f"wrote {OUT / 'summary.md'}", flush=True)


# --------------------------------------------------------------------------- analysis

def build_summary(dataset, projects_in):
    L = []
    A = L.append

    projs = dataset["projects"]
    sample = dataset["sample"]

    A("# Inherited supply-chain risk — miniature scan")
    A("")
    A(f"Generated {dataset['generated_at']} · {len(sample)} sample repositories · "
      "SBOMs from syft, scores from the OpenSSF Scorecard public API, advisories from OSV.")
    A("")

    A("## Headline")
    A("")

    # aggregate numbers
    all_deps = [d for p in projs.values() for d in p["deps"]]
    n_pkgs = len(all_deps)
    resolved_deps = [d for d in all_deps if d["repo"]]
    found = [d for d in all_deps if d["scorecard_score"] is not None]
    missing = [d for d in resolved_deps if d["scorecard_score"] is None and "404" in (d["scorecard_status"] or "")]
    vuln_deps = [d for d in all_deps if (d.get("osv_count") or 0) > 0]
    low_deps = [d for d in found if d["scorecard_score"] < 5]
    risk_deps = [d for d in all_deps
                 if (d.get("osv_count") or 0) > 0 or (d["scorecard_score"] is not None and d["scorecard_score"] < 5)]

    A(f"- {n_pkgs} package versions in the {len(sample)} dependency trees; "
      f"{len(resolved_deps)} ({pct(len(resolved_deps), n_pkgs)}%) resolved to a GitHub repository.")
    A(f"- {len(found)} package versions have a Scorecard score; "
      f"**{len(missing)} ({pct(len(missing), len(resolved_deps))}% of resolved repos) have no Scorecard data at all (404)**.")
    A(f"- {len(vuln_deps)} ({pct(len(vuln_deps), n_pkgs)}%) package versions match at least one public OSV advisory; "
      f"{len(low_deps)} scored packages are below 5.0.")
    A(f"- **{len(risk_deps)} ({pct(len(risk_deps), n_pkgs)}%) package versions carry inherited risk** "
      "(OSV advisory on that version, or Scorecard < 5.0).")
    A("")

    A("## Per project")
    A("")
    A("| project | eco | score | deps | scored | no Scorecard (404) | median dep score | < 5.0 | vulnerable pkgs | inherited risk |")
    A("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for s in sample:
        p = projs[s["dir"]]
        deps = p["deps"]
        res = [d for d in deps if d["repo"]]
        sc = [d["scorecard_score"] for d in deps if d["scorecard_score"] is not None]
        miss = [d for d in res if d["scorecard_score"] is None and "404" in (d["scorecard_status"] or "")]
        low = [x for x in sc if x < 5]
        vul = [d for d in deps if (d.get("osv_count") or 0) > 0]
        risk = [d for d in deps if (d.get("osv_count") or 0) > 0 or (d["scorecard_score"] is not None and d["scorecard_score"] < 5)]
        med = f"{statistics.median(sc):.2f}" if sc else "—"
        A(f"| {s['dir']} ({s['repo']}) | {p['ecosystem']} | "
          f"{p['project_score'] if p['project_score'] is not None else '—'} | {len(deps)} | {len(sc)} | "
          f"{len(miss)} ({pct(len(miss), len(res)) or 0}%) | {med} | {len(low)} | {len(vul)} | {len(risk)} |")
    A("")

    # ---- Q1: which checks fail most often, per ecosystem
    A("## Q1 — Which Scorecard checks are weakest on dependencies?")
    A("")
    A("Deduplicated by dependency repository. `below 5` = check score under 5 of 10. "
      "Scorecard's `-1` (inconclusive) checks are counted separately and excluded from means. "
      "Only repositories with Scorecard data are counted.")
    A("")
    # Scorecard uses -1 for "inconclusive" checks; keep those separate from real
    # 0..10 scores so they are not counted as failures (or zeros).
    repo_checks = {}
    for p in projs.values():
        for d in p["deps"]:
            if d.get("repo") and d.get("checks"):
                repo_checks.setdefault((d["ecosystem"], d["repo"].lower()),
                                       (d["ecosystem"], d["repo"], d["checks"]))
    overall = defaultdict(lambda: {"scores": [], "na": 0})
    by_eco = defaultdict(lambda: defaultdict(lambda: {"scores": [], "na": 0}))
    for eco, slug, checks in repo_checks.values():
        for name, score in checks.items():
            if score is None:
                continue
            for bucket in (overall[name], by_eco[eco][name]):
                if score < 0:
                    bucket["na"] += 1
                else:
                    bucket["scores"].append(score)

    def stat_row(name, bucket):
        scores = bucket["scores"]
        n = len(scores)
        below5 = sum(1 for x in scores if x < 5)
        zero = sum(1 for x in scores if x == 0)
        mean = statistics.mean(scores) if scores else 0.0
        return name, n, mean, below5, zero, bucket["na"]

    eco_repo_count = defaultdict(set)
    for (eco, repo_low), (_, slug, checks) in repo_checks.items():
        if any(v is not None and v >= 0 for v in checks.values()):
            eco_repo_count[eco].add(repo_low)

    rows = [stat_row(name, b) for name, b in overall.items()]
    rows.sort(key=lambda r: (-(r[3] / r[1] if r[1] else 0), r[2]))
    A("| check | scored repos | mean score | below 5 | <5 % | zero | inconclusive (-1) |")
    A("|---|---:|---:|---:|---:|---:|---:|")
    for name, n, mean, b5, zero, na in rows[:10]:
        A(f"| {name} | {n} | {mean:.2f} | {b5} | {pct(b5, n)}% | {zero} | {na} |")
    A("")
    A("By ecosystem (three weakest checks scored for at least half of that ecosystem's dependency repos, "
      "to avoid ranking checks with only one or two data points):")
    A("")
    A("| ecosystem | dep repos | weakest checks (mean score, n repos) |")
    A("|---|---:|---|")
    for eco in ["npm", "pypi", "golang", "maven", "cargo"]:
        if eco not in by_eco:
            continue
        total_repos = len(eco_repo_count.get(eco, ()))
        items = []
        for name, bucket in by_eco[eco].items():
            n = len(bucket["scores"])
            if not n or n < 0.5 * total_repos:
                continue
            _, n, mean, b5, zero, na = stat_row(name, bucket)
            items.append((mean, b5 / n if n else 0, name, n))
        items.sort(key=lambda x: (x[0], -x[1]))
        txt = ", ".join(f"{name} ({mean:.1f}, n={n})" for mean, _, name, n in items[:3])
        A(f"| {eco} | {total_repos} | {txt} |")
    A("")

    # ---- Q2: hidden dependency risk
    A("## Q2 — Do well-scored projects depend on low-scoring or vulnerable packages?")
    A("")
    for s in sample:
        p = projs[s["dir"]]
        deps = p["deps"]
        sc = [d["scorecard_score"] for d in deps if d["scorecard_score"] is not None]
        low = [d for d in deps if d["scorecard_score"] is not None and d["scorecard_score"] < 5]
        vul = [d for d in deps if (d.get("osv_count") or 0) > 0]
        below_proj = [d for d in deps
                      if p["project_score"] is not None and d["scorecard_score"] is not None
                      and d["scorecard_score"] < p["project_score"] - 2]
        if not sc:
            continue
        A(f"- **{s['dir']}** scores {p['project_score']} itself; its {len(sc)} scored dependencies have median "
          f"{statistics.median(sc):.2f}. {len(low)} fall below 5.0, {len(vul)} carry OSV advisories, "
          f"{len(below_proj)} score >2 points below the project.")
    A("")
    A("Worst individual dependencies of well-scored projects (score < 5.0 or any OSV advisory):")
    A("")
    A("| project | package@version | Scorecard | OSV advisories |")
    A("|---|---|---:|---:|")
    worst = []
    for s in sample:
        for d in projs[s["dir"]]["deps"]:
            scv = d["scorecard_score"]
            vc = d.get("osv_count") or 0
            if vc > 0 or (scv is not None and scv < 5):
                worst.append((s["dir"], d["name"], d["version"], scv, vc))
    worst.sort(key=lambda x: (-(x[3] is None), x[3] if x[3] is not None else 99, -x[4]))
    for proj, name, ver, scv, vc in worst[:15]:
        A(f"| {proj} | {name}@{ver} | {scv if scv is not None else '—'} | {vc} |")
    A("")
    A("(`—` in the Scorecard column means the package has no GitHub repository resolution or no "
      "Scorecard data (404), not a zero score.)")
    A("")

    # ---- Q3: shared weak points
    A("## Q3 — Do many projects rely on the same weak packages?")
    A("")
    pkgs = defaultdict(lambda: {"projects": set(), "versions": set(), "scores": set(),
                                "osv_total": 0, "vuln_versions": 0, "ecosystem": None})
    for pname, p in projs.items():
        for d in p["deps"]:
            key = (d["ecosystem"], d["name"])
            x = pkgs[key]
            x["ecosystem"] = d["ecosystem"]
            x["projects"].add(pname)
            x["versions"].add(d["version"] or "")
            if d["scorecard_score"] is not None:
                x["scores"].add(d["scorecard_score"])
            if (d.get("osv_count") or 0) > 0:
                x["vuln_versions"] += 1
                x["osv_total"] += d["osv_count"]
    shared = [(k, v) for k, v in pkgs.items() if len(v["projects"]) >= 2]
    weak_shared = [(k, v) for k, v in shared
                   if v["vuln_versions"] > 0 or (v["scores"] and min(v["scores"]) < 5)]
    A(f"{len(pkgs)} distinct package names; {len(shared)} appear in 2 or more of the {len(sample)} trees; "
      f"{len(weak_shared)} of those are weak in at least one version (OSV advisory or Scorecard < 5).")
    A("")
    A("Shared weak packages (sorted by number of projects, then advisories, then lowest Scorecard):")
    A("")
    A("| package | eco | projects | versions | Scorecard | vuln versions / advisories |")
    A("|---|---|---:|---:|---:|---:|")
    weak_sorted = sorted(weak_shared, key=lambda kv: (
        -len(kv[1]["projects"]), -kv[1]["vuln_versions"], -kv[1]["osv_total"],
        min(kv[1]["scores"]) if kv[1]["scores"] else 99))
    for (eco, name), v in weak_sorted[:20]:
        scvals = sorted(v["scores"])
        sctxt = ", ".join(str(x) for x in scvals) if scvals else "—"
        A(f"| {name} | {eco} | {len(v['projects'])} ({', '.join(sorted(v['projects']))}) | "
          f"{len(v['versions'])} | {sctxt} | {v['vuln_versions']} / {v['osv_total']} |")
    A("")
    A("With two repositories per ecosystem, the maximum shared count is 2; a larger stratified sample "
      "would be needed to rank packages by breadth of use.")
    A("")

    # ---- coverage / missing data
    A("## Coverage and missing data")
    A("")
    reasons = defaultdict(int)
    for d in all_deps:
        if not d["repo"]:
            reasons[d["repo_status"]] += 1
    A(f"- No GitHub repository could be resolved for {len(all_deps) - len(resolved_deps)} package versions:")
    for reason, n in sorted(reasons.items(), key=lambda kv: -kv[1])[:12]:
        A(f"  - `{reason}`: {n}")
    A(f"- Scorecard 404 (no data) for {len(missing)} dependency repositories. These are kept as their own "
      "category rather than dropped — dropping them biases toward well-instrumented (safer) packages.")
    A(f"- OSV: queried every versioned package version; {len(vuln_deps)} matched at least one advisory.")
    A("")
    A("## Method and limitations")
    A("")
    A(f"- Sample: {len(sample)} well-known repositories across five ecosystems "
      f"({', '.join(sorted({s['ecosystem'] for s in sample}))}). This is an illustrative demo, not a stratified sample.")
    A("- SBOMs come from syft on each repo's root lockfile/manifest (not the whole directory, which would "
      "pull in test-fixture lockfiles). Maven has no root lockfile, so multi-module POMs are scanned with "
      "test modules excluded where possible; Maven POM cataloging only sees direct declarations.")
    A("- syft's npm cataloger reports runtime packages from `package-lock.json` and omits devDependencies, "
      "whereas `Cargo.lock`, `uv.lock` and `requirements.txt` include the dev/test packages listed there. "
      "Ecosystem dependency counts are therefore not perfectly comparable.")
    A("- Go package paths include sub-packages, so some Go rows may not match an OSV module entry. "
      "Maven versions that are SNAPSHOTs cannot be resolved on Central.")
    A("- Only vulnerabilities already public in OSV are reported. Everything here is package/repository "
      "aggregate — no ranking of individual maintainers.")
    A("")
    return "\n".join(L)


if __name__ == "__main__":
    main()
