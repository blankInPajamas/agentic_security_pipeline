#!/usr/bin/env python3
"""
security_scan.py - run the dockerized scanners from docker-compose.yml against
the repos in ./workspace and build a consolidated report in ./results/report.

Layout (relative to the directory that holds docker-compose.yml):
    workspace/<repo>/...             repos to scan (one sub-directory per repo)
    results/<repo>/raw/<tool>/...    untouched tool output
    results/<repo>/logs/<tool>.log   container stdout/stderr per run
    results/<repo>/report/           report.html, findings.json, findings.csv, runs.json
    results/_combined/report/        all repos together (created when more than one repo has results)
    mappings/*.json                  CWE -> framework mappings (OWASP Top 10:2025 is built in)

Usage:
    python3 security_scan.py static                       # trivy, gitleaks, semgrep, sonar + report
    python3 security_scan.py static --tools trivy,semgrep --repos myapp api
    python3 security_scan.py dynamic --name juice-shop --zap-target http://juice-shop:3000 --nmap-target juice-shop
    python3 security_scan.py report                       # rebuild report from results/raw
    python3 security_scan.py --dry-run static             # print docker commands only

Requirements: Python 3.9+, Docker with the compose plugin. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
PRIMARY_FRAMEWORK = "OWASP Top 10:2025"
DEFAULT_SEMGREP_CONFIGS = ["p/owasp-top-ten", "p/security-audit", "p/cwe-top-25"]
STATIC_TOOLS = ["trivy", "gitleaks", "semgrep", "sonar"]
# Used when a finding carries no CWE that maps to the primary framework.
CATEGORY_DEFAULTS = {
    "SCA": "A03:2025 - Software Supply Chain Failures",
    "IaC": "A02:2025 - Security Misconfiguration",
    "Network": "A02:2025 - Security Misconfiguration",
}
NMAP_DOCKERFILE = """FROM debian:stable-slim
RUN apt-get update \\
 && apt-get install -y --no-install-recommends nmap ca-certificates \\
 && rm -rf /var/lib/apt/lists/*
"""
# OWASP Top 10:2025 CWE mapping (zlib+base64 JSON), built from github.com/OWASP/Top10 2025/docs/en.
# Used when mappings/owasp_top10_2025.json is absent; it is then written to disk so you can edit it.
_OWASP_2025_Z = (
    "eNqdWk2PGzcM/SuDPfTUAPogKSm37aYFAqSnHIseDGfWO6nhMexZNIui/7322kqwDVZ5T7cB9EhR/BJJzT833jm5efvHza0L"
    "b4MLOrwZPo7rx8O0PA2/T8f1vLufNo+H1TLNu5s/fz7hg7/greLf745ninF4Nx6nTUUFBBUvIP0G+jyuv20V9bIev4o23y9/"
    "r05MPj7u99un4e5hNe2G31bT9sT5eCGSJk9PHfYrN0YCH9oSBAVU49uq8T84pbaXrb2cLsvlOyV9mDebabcZfhput+NhOX++"
    "PHrinCmIu+Cl4u8OT/tl3hxW+4dp/ZJ5EE+A01UFvoJ/Ocx/jbvhdr0ej8fhbt4th3l7wZamOiJ1pFi5MS4TNXUQlavyUiW6"
    "fVwext0yrZ/F+T/aU+hAoSOF7ghrpYygbYsaxSzHH8drcK0Ng3OoMwbncejllN5V6En8h9Xu0/Ycl/P98OuX9bg/y7Danuk+"
    "TefvZ3WGqz67SAssYMCRvjPlhBB7KSMsXZRubcV+RUvuJtXQT2qAt2vG4z3UYITA5pjYDIZfCcGQk1kBQKnfH5LBXpdd9y4Z"
    "TyIZD9KMR0wWHKo4FLFgToS7ZcaRM+PIzOUcmLs5MJdtKMKAlQEbHnqFsUlhbFIIm0TnGHBgwJEBCwNWBmwMODHgzIAZo3ig"
    "n4w+IKCIgKhKMnpDeBY4FGJwBNYT2EBgI4EVAqsE1ghsIrCZwBJ2i4TdImG3SNgtEraIhC0iYYtI2CIStiAmAVEInclVD/m7"
    "ZnM+DO9Wy+oU0cu4ec4ALwmZXCqEVpS5hRQuz6LGzpMq3NFFw5FIxrbuDjamBIuS8PNlROrM3N+lu4qvE5suUukntX7S1Esq"
    "DvZz8UCLJgFuQCQoDrW+EJN6g9GENeU3DxuBIkUE7glFkE2FH1mKArWeKLK7dYeVpOasThKQAiRZ//bdYx3J0k9amLJXSvP5"
    "QWpXSbtzgbM2Vaara9pUHeB3WlMQeyh11ktYOgkDMS9Q5ClOiZZAkQcsDdSQXWsZTI9xtRaZgEtF4OZQgWf1WlMgeEbBJdXu"
    "9KZ4xajWfEVU6yyd1eAyES89tY6FWsYz/PXEHBAWhrPzzQxk3MOzeWKeZF443nC9Y4FoVSwgBordF6dF2FdMGLkFcQRpXogm"
    "0l4GCjTDzaIRYQftmQCQwXnLErJpAcRP14lqh6MkhH2Es2RqmjYJ7JVJu8u3pNpPav2k+FQjKT5LS83fT5Lhk6A6BHiFU6Jq"
    "kHStzPkapBK+IkYmDpQ7K+vU/OMhMW8qqQBlUm5ed9kBeSWHzvI3N3NxrpNamq0AXUJu+m42OK1kg19Tc9O9ctPypWmn+u74"
    "2mpnAVg8PlAuPrVlgC+fgv9vUnoHOe2+uEh7lahKingGHJhEV5p/B5amh5e2tZqeWhqe+u9/zbpqLQ=="
)
GIT_SAFE_DIR_ENV = [
    "GIT_CONFIG_COUNT=1",
    "GIT_CONFIG_KEY_0=safe.directory",
    "GIT_CONFIG_VALUE_0=*",
]


# --------------------------------------------------------------------------- helpers
def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s)


def read_dotenv(path: Path) -> dict:
    out = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def load_json(path: Path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        log(f"  ! could not read {path}: {exc}")
        return None


def cwe_ids(value) -> list:
    """Extract CWE ids from strings/lists in any common format -> ['CWE-79', ...]."""
    if value is None:
        return []
    text = " ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
    found = re.findall(r"CWE[-_ ]?(\d+)", text, re.I)
    if not found and re.fullmatch(r"\s*\d+\s*", text):
        found = [text.strip()]
    out = []
    for x in found:
        if int(x) > 0 and f"CWE-{int(x)}" not in out:
            out.append(f"CWE-{int(x)}")
    return out


def strip_html(s: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s or ""))).strip()


def mk(tool, repo, category, rule, title, severity, file="", line=0, message="",
       cwe=None, tool_owasp=None, refs=None, extra=None, key=""):
    fid = hashlib.sha1("|".join(map(str, [tool, repo, rule, file, line, key])).encode()).hexdigest()[:12]
    try:
        line = int(line or 0)
    except (TypeError, ValueError):
        line = 0
    return {
        "id": fid, "tool": tool, "repo": repo, "category": category,
        "rule_id": str(rule or ""), "title": str(title or rule or "")[:300],
        "severity": severity if severity in SEVERITIES else "INFO",
        "file": str(file or ""), "line": line, "message": str(message or "")[:600],
        "cwe": cwe or [], "tool_owasp": [str(x) for x in (tool_owasp or [])],
        "references": [r for r in (refs or []) if r][:3], "extra": extra or {},
    }


# --------------------------------------------------------------------------- context
class Ctx:
    """Output layout (everything is kept per repo):
        results/<repo>/raw/<tool>/<tool>.json|xml   raw tool output
        results/<repo>/logs/<tool>.log              container stdout/stderr
        results/<repo>/report/                      report.html, findings.json/csv, runs.json
        results/_combined/report/                   all repos together (when more than one)
    """

    def __init__(self, root: Path, compose_file: Path, dry_run: bool):
        self.root = root
        self.compose_file = compose_file
        self.dry_run = dry_run
        self.workspace = root / "workspace"
        self.results = root / "results"
        self.cache = root / "cache"
        self.mappings_dir = root / "mappings"
        self.dotenv = read_dotenv(root / ".env")
        self.env = os.environ.copy()
        # Compose does not export the shell's UID/GID; the scanner containers run as these.
        if hasattr(os, "getuid"):
            for k, v in (("LOCAL_UID", os.getuid()), ("LOCAL_GID", os.getgid())):
                if k not in os.environ and k not in self.dotenv:
                    self.env[k] = str(v)
        # docker-compose.yml uses ${SONAR_DB_PASSWORD:?...}, which Compose evaluates for the
        # whole file, even for services outside the active profile. Provide a placeholder
        # so non-sonar runs work; the real value is enforced before SonarQube is started.
        self.sonar_pw = os.environ.get("SONAR_DB_PASSWORD") or self.dotenv.get("SONAR_DB_PASSWORD")
        if not self.sonar_pw:
            self.env["SONAR_DB_PASSWORD"] = "unused-placeholder"
        self.sonar_token = (os.environ.get("SONAR_TOKEN") or self.dotenv.get("SONAR_TOKEN") or "").strip()
        if self.sonar_token:
            self.env["SONAR_TOKEN"] = self.sonar_token
        self.sonar_port = os.environ.get("SONARQUBE_PORT") or self.dotenv.get("SONARQUBE_PORT") or "19000"
        self.compose = ["docker", "compose", "--project-directory", str(root), "-f", str(compose_file)]
        self.runs = []
        for f in sorted(self.results.glob("*/report/runs.json")):
            self.runs += load_json(f) or []
        self.failed_now = 0

    # --- per-repo paths
    def rdir(self, repo) -> Path:
        return self.results / safe_name(repo)

    def raw_dir(self, repo, tool) -> Path:
        d = self.rdir(repo) / "raw" / tool
        if not self.dry_run:
            d.mkdir(parents=True, exist_ok=True)
        return d

    def log_path(self, repo, tool) -> Path:
        d = self.rdir(repo) / "logs"
        if not self.dry_run:
            d.mkdir(parents=True, exist_ok=True)
        return d / f"{tool}.log"

    def report_dir(self, repo) -> Path:
        return self.rdir(repo) / "report"

    def cpath(self, p: Path) -> str:
        """Path of a file under results/ as seen inside containers that mount ./results at /reports."""
        return "/reports/" + p.relative_to(self.results).as_posix()

    def clear(self, path: Path):
        """Remove a stale output before a run (never during --dry-run)."""
        if not self.dry_run:
            path.unlink(missing_ok=True)

    def ensure_dirs(self):
        self.results.mkdir(parents=True, exist_ok=True)
        for d in ["sonar-scanner", "sonar-work", "trivy", "semgrep"]:
            (self.cache / d).mkdir(parents=True, exist_ok=True)

    def list_repos(self) -> list:
        if not self.workspace.is_dir():
            return []
        return sorted(p.name for p in self.workspace.iterdir()
                      if p.is_dir() and not p.name.startswith("."))

    def repos(self, wanted=None) -> list:
        if not self.workspace.is_dir():
            sys.exit(f"workspace/ not found at {self.workspace}")
        found = self.list_repos()
        if wanted:
            missing = [w for w in wanted if w not in found]
            if missing:
                sys.exit(f"repo(s) not in workspace/: {', '.join(missing)} (found: {', '.join(found) or 'none'})")
            found = [r for r in found if r in wanted]
        if not found:
            sys.exit("no repos found in workspace/ (expected one sub-directory per repo)")
        return found

    def record(self, tool, repo, status, rc, secs, output, logfile, note=""):
        self.runs = [r for r in self.runs if not (r["tool"] == tool and safe_name(r["repo"]) == safe_name(repo))]
        self.runs.append({
            "tool": tool, "repo": repo, "status": status, "exit_code": rc,
            "seconds": round(secs, 1), "output": output, "log": str(logfile) if logfile else "",
            "note": note, "finished": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        })
        if status == "failed":
            self.failed_now += 1
        if not self.dry_run:
            d = self.report_dir(repo)
            d.mkdir(parents=True, exist_ok=True)
            mine = [r for r in self.runs if safe_name(r["repo"]) == safe_name(repo)]
            (d / "runs.json").write_text(json.dumps(mine, indent=2), encoding="utf-8")


def tail(path, n=15) -> str:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    except OSError:
        return ""
    return "\n".join("      | " + l for l in lines)


def compose_run(ctx, profile, service, args, *, logfile: Path, workdir=None, env_flags=(), timeout=3600):
    cmd = ctx.compose + ["--profile", profile, "run", "--rm", "--no-deps", "-T"]
    if workdir:
        cmd += ["-w", workdir]
    for e in env_flags:
        cmd += ["-e", e]
    cmd += [service] + list(args)
    if ctx.dry_run:
        print("DRY-RUN:", " ".join(subprocess.list2cmdline([c]) if " " in c else c for c in cmd))
        return 0, 0.0, logfile
    t0 = time.time()
    with open(logfile, "wb") as fh:
        try:
            rc = subprocess.run(cmd, cwd=ctx.root, env=ctx.env, stdout=fh,
                                stderr=subprocess.STDOUT, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            rc = 124
        except FileNotFoundError:
            sys.exit("docker not found on PATH")
    return rc, time.time() - t0, logfile


def finish(ctx, tool, repo, rc, secs, out_path: Path, logfile, ok_codes=(0,), require_output=True):
    if ctx.dry_run:
        return True
    ok = rc in ok_codes and (out_path.is_file() or not require_output)
    status = "ok" if ok else "failed"
    ctx.record(tool, repo, status, rc, secs, str(out_path.relative_to(ctx.root)), logfile,
               "" if ok else f"exit code {rc}; see log")
    log(f"  {tool:<9} {repo}: {status} (exit {rc}, {secs:.0f}s)" + ("" if ok else f" -> {logfile}"))
    if not ok:
        print(tail(logfile))
    return ok


# --------------------------------------------------------------------------- static runners
def run_trivy(ctx, repo, args):
    out = ctx.raw_dir(repo, "trivy") / "trivy.json"
    ctx.clear(out)
    rc, secs, lf = compose_run(
        ctx, "scanners", "trivy",
        ["fs", "--scanners", "vuln,secret,misconfig", "--format", "json", "--no-progress",
         "--timeout", "30m", "--output", ctx.cpath(out), f"/src/{repo}"],
        logfile=ctx.log_path(repo, "trivy"))
    finish(ctx, "trivy", repo, rc, secs, out, lf)


def run_gitleaks(ctx, repo, args):
    out = ctx.raw_dir(repo, "gitleaks") / "gitleaks.json"
    ctx.clear(out)
    sub = "git" if (ctx.workspace / repo / ".git").exists() else "dir"
    rc, secs, lf = compose_run(
        ctx, "scanners", "gitleaks",
        [sub, "--report-format", "json", "--report-path", ctx.cpath(out),
         "--exit-code", "0", "--redact", "--no-banner", f"/src/{repo}"],
        logfile=ctx.log_path(repo, "gitleaks"), env_flags=GIT_SAFE_DIR_ENV)
    finish(ctx, "gitleaks", repo, rc, secs, out, lf, require_output=False)


def run_semgrep(ctx, repo, args):
    out = ctx.raw_dir(repo, "semgrep") / "semgrep.json"
    ctx.clear(out)
    cmd = ["scan", "--json", "--output", ctx.cpath(out), "--metrics=off",
           "--quiet", "--disable-version-check", "--timeout", "60"]
    for c in args.semgrep_config or DEFAULT_SEMGREP_CONFIGS:
        cmd += ["--config", c]
    cmd.append(f"/src/{repo}")
    rc, secs, lf = compose_run(ctx, "scanners", "semgrep", cmd, logfile=ctx.log_path(repo, "semgrep"),
                               env_flags=GIT_SAFE_DIR_ENV)
    finish(ctx, "semgrep", repo, rc, secs, out, lf, ok_codes=(0, 1))


# --- SonarQube
def sonar_api(ctx, path, params=None, token=None, timeout=60):
    url = f"http://127.0.0.1:{ctx.sonar_port}{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{token}:".encode()).decode())
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def sonar_paged(ctx, path, params, key):
    items, page = [], 1
    while True:
        data = sonar_api(ctx, path, {**params, "p": page, "ps": 500}, ctx.sonar_token)
        items += data.get(key, [])
        total = data.get("paging", {}).get("total", len(items))
        if page * 500 >= total or page * 500 >= 10000:
            return items
        page += 1


def sonar_start(ctx) -> bool:
    if not ctx.sonar_pw:
        log("  ! SONAR_DB_PASSWORD is not set in .env/environment; skipping sonar")
        return False
    if not ctx.sonar_token:
        log("  ! SONAR_TOKEN is not set (SonarQube > My Account > Security > generate a token); skipping sonar")
        return False
    if ctx.dry_run:
        print("DRY-RUN: docker compose --profile sonar up -d sonar-db sonarqube")
        return True
    log("  starting SonarQube (profile sonar)...")
    rc = subprocess.run(ctx.compose + ["--profile", "sonar", "up", "-d", "sonar-db", "sonarqube"],
                        cwd=ctx.root, env=ctx.env).returncode
    if rc != 0:
        log("  ! could not start SonarQube")
        return False
    deadline = time.time() + 600
    while time.time() < deadline:
        try:
            if sonar_api(ctx, "/api/system/status", timeout=5).get("status") == "UP":
                break
        except (urllib.error.URLError, OSError, ValueError):
            pass
        time.sleep(5)
    else:
        log("  ! SonarQube did not become UP within 10 min. Check `docker compose --profile sonar logs sonarqube`;"
            " on Linux the host needs vm.max_map_count>=524288.")
        return False
    src = "shell environment" if os.environ.get("SONAR_TOKEN") else ".env"
    envtok, filetok = os.environ.get("SONAR_TOKEN"), ctx.dotenv.get("SONAR_TOKEN")
    if envtok and filetok and envtok != filetok:
        log("  ! SONAR_TOKEN in your shell differs from .env; the shell value wins (run `unset SONAR_TOKEN`)")
    try:
        if not sonar_api(ctx, "/api/authentication/validate", token=ctx.sonar_token).get("valid"):
            log(f"  ! SONAR_TOKEN (from {src}, {len(ctx.sonar_token)} chars) was rejected by SonarQube. Common causes: "
                "token created before a `down -v` reset, stale value, or stray whitespace/quotes. "
                "Create a new one: SonarQube > My Account > Security. Skipping sonar.")
            return False
    except urllib.error.HTTPError as exc:
        log(f"  ! SonarQube answered HTTP {exc.code} to token validation; skipping sonar")
        return False
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log(f"  ! token validation failed: {exc}")
        return False
    return True


def sonar_rule_info(ctx, cache, rule_key):
    if rule_key not in cache:
        try:
            rule = sonar_api(ctx, "/api/rules/show", {"key": rule_key}, ctx.sonar_token).get("rule", {})
            # CWE ids only appear in the rule description's references section.
            cache[rule_key] = {"name": rule.get("name", ""), "cwe": cwe_ids(json.dumps(rule))}
        except (urllib.error.URLError, OSError, ValueError):
            cache[rule_key] = {"name": "", "cwe": []}
    return cache[rule_key]


def run_sonar(ctx, repos, args):
    if not sonar_start(ctx):
        for r in repos:
            ctx.record("sonar", r, "skipped", None, 0, "", None, "SonarQube not available/configured")
        return
    for repo in repos:
        safe = safe_name(repo)
        key = f"agentic-{safe}"
        work = ctx.cache / "sonar-work" / safe
        if not ctx.dry_run:
            shutil.rmtree(work, ignore_errors=True)
        out = ctx.raw_dir(repo, "sonarqube") / "sonarqube.json"
        ctx.clear(out)
        # The workspace is mounted read-only, so the scanner's working dir must live elsewhere.
        cmd = [f"-Dsonar.projectKey={key}", f"-Dsonar.projectName={repo}", "-Dsonar.sources=.",
               f"-Dsonar.working.directory=/tmp/sonar-work/{safe}", "-Dsonar.scm.disabled=true",
               "-Dsonar.sourceEncoding=UTF-8"] + list(args.sonar_arg or [])
        rc, secs, lf = compose_run(ctx, "sonar", "sonar-scanner", cmd, logfile=ctx.log_path(repo, "sonar"),
                                   workdir=f"/usr/src/{repo}", timeout=7200)
        if ctx.dry_run:
            continue
        if rc != 0:
            ctx.record("sonar", repo, "failed", rc, secs, "", lf, f"scanner exit code {rc}; see log")
            log(f"  sonar     {repo}: failed (exit {rc}) -> {lf}")
            print(tail(lf, 25))
            continue
        try:
            task_file = work / "report-task.txt"
            task_id = dict(l.split("=", 1) for l in task_file.read_text().splitlines() if "=" in l)["ceTaskId"]
            for _ in range(180):  # wait for server-side processing (up to 15 min)
                status = sonar_api(ctx, "/api/ce/task", {"id": task_id}, ctx.sonar_token)["task"]["status"]
                if status in ("SUCCESS", "FAILED", "CANCELED"):
                    break
                time.sleep(5)
            if status != "SUCCESS":
                raise RuntimeError(f"compute-engine task ended as {status}")
            base = {"resolved": "false"}
            try:
                issues = sonar_paged(ctx, "/api/issues/search",
                                     {**base, "projects": key, "impactSoftwareQualities": "SECURITY"}, "issues")
            except urllib.error.HTTPError:  # older servers
                issues = sonar_paged(ctx, "/api/issues/search",
                                     {**base, "projects": key, "types": "VULNERABILITY"}, "issues")
            hotspots = sonar_paged(ctx, "/api/hotspots/search",
                                   {"projectKey": key, "project": key, "status": "TO_REVIEW"}, "hotspots")
            rules, cache = {}, {}
            for rk in {i["rule"] for i in issues} | {h["ruleKey"] for h in hotspots}:
                rules[rk] = sonar_rule_info(ctx, cache, rk)
            out.write_text(json.dumps({"projectKey": key, "issues": issues, "hotspots": hotspots,
                                       "rules": rules}), encoding="utf-8")
            ctx.record("sonar", repo, "ok", rc, secs, str(out.relative_to(ctx.root)), lf)
            log(f"  sonar     {repo}: ok ({len(issues)} security issues, {len(hotspots)} hotspots)")
        except (OSError, KeyError, RuntimeError, ValueError, urllib.error.URLError) as exc:
            ctx.record("sonar", repo, "failed", rc, secs, "", lf, f"result fetch failed: {exc}")
            log(f"  sonar     {repo}: failed to fetch results: {exc}")


# --------------------------------------------------------------------------- dynamic runners
def host_of(target: str) -> str:
    return urllib.parse.urlparse(target if "://" in target else "//" + target).hostname or target


def adopt(src: Path, dst: Path):
    """Move a tool-written file from a fixed compose mount into the per-repo results folder."""
    if src.is_file():
        dst.unlink(missing_ok=True)
        shutil.move(str(src), str(dst))


def run_zap(ctx, args, name):
    script = "zap-full-scan.py" if args.zap_mode == "full" else "zap-baseline.py"
    base = ctx.results / "raw" / "zap"           # fixed by the compose volume (./results/raw/zap)
    tmp_json, tmp_html = f"zap-{safe_name(name)}.json", f"zap-{safe_name(name)}.html"
    if not ctx.dry_run:
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base, 0o777)  # the ZAP image runs as its own 'zap' user, not LOCAL_UID
        (base / tmp_json).unlink(missing_ok=True)
    out = ctx.raw_dir(name, "zap") / "zap.json"
    ctx.clear(out)
    cmd = [script, "-t", args.zap_target, "-J", tmp_json, "-r", tmp_html, "-I"]
    if args.zap_minutes:
        cmd += ["-m", str(args.zap_minutes)]
    log(f"  ZAP {args.zap_mode} scan against {args.zap_target} (target must be attached to the target network)")
    rc, secs, lf = compose_run(ctx, "dynamic", "zap", cmd, logfile=ctx.log_path(name, "zap"), timeout=6 * 3600)
    if not ctx.dry_run:
        adopt(base / tmp_json, out)
        adopt(base / tmp_html, out.with_suffix(".html"))
    finish(ctx, "zap", name, rc, secs, out, lf, ok_codes=(0, 1, 2))


def run_nmap(ctx, args, name):
    dockerfile = ctx.root / "scanners" / "nmap" / "Dockerfile"
    if not dockerfile.is_file():
        if ctx.dry_run:
            print(f"DRY-RUN: would create {dockerfile}")
        else:
            dockerfile.parent.mkdir(parents=True, exist_ok=True)
            dockerfile.write_text(NMAP_DOCKERFILE, encoding="utf-8")
            log(f"  created missing {dockerfile.relative_to(ctx.root)}")
    if not ctx.dry_run:
        subprocess.run(ctx.compose + ["--profile", "dynamic", "build", "nmap"], cwd=ctx.root, env=ctx.env)
    base = ctx.results / "raw" / "nmap"          # fixed by the compose volume (./results/raw/nmap)
    tmp = f"nmap-{safe_name(name)}.xml"
    if not ctx.dry_run:
        base.mkdir(parents=True, exist_ok=True)
        (base / tmp).unlink(missing_ok=True)
    out = ctx.raw_dir(name, "nmap") / "nmap.xml"
    ctx.clear(out)
    ports = ["-p", args.nmap_ports] if args.nmap_ports else ["--top-ports", "1000"]
    cmd = ["-sT", "-sV", "-Pn", "-T4", "--open", "--script", "default and safe"] + ports + \
          ["-oX", f"/reports/{tmp}", args.nmap_target]
    rc, secs, lf = compose_run(ctx, "dynamic", "nmap", cmd, logfile=ctx.log_path(name, "nmap"), timeout=3600)
    if not ctx.dry_run:
        adopt(base / tmp, out)
    finish(ctx, "nmap", name, rc, secs, out, lf)


# --------------------------------------------------------------------------- parsers
def parse_trivy(path, repo):
    data, out = load_json(path), []
    for res in (data or {}).get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            vid, pkg = v.get("VulnerabilityID", ""), v.get("PkgName", "")
            fixed = v.get("FixedVersion") or "no fix available"
            out.append(mk("trivy", repo, "SCA", vid, v.get("Title") or f"{pkg}: {vid}",
                          (v.get("Severity") or "INFO").upper().replace("UNKNOWN", "INFO"),
                          target, 0, f"{pkg} {v.get('InstalledVersion', '')} -> {fixed}. "
                          f"{strip_html(v.get('Description', ''))}", cwe_ids(v.get("CweIDs")),
                          [], ([v.get("PrimaryURL")] + (v.get("References") or [])),
                          {"package": pkg, "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion")},
                          key=f"{pkg}@{v.get('InstalledVersion')}"))
        for m in res.get("Misconfigurations") or []:
            cm = m.get("CauseMetadata") or {}
            out.append(mk("trivy", repo, "IaC", m.get("ID") or m.get("AVDID"), m.get("Title"),
                          (m.get("Severity") or "INFO").upper(), target, cm.get("StartLine", 0),
                          f"{m.get('Message', '')} {m.get('Resolution', '')}".strip(), [], [],
                          [m.get("PrimaryURL")] + (m.get("References") or []), {"type": res.get("Type")}))
        for s in res.get("Secrets") or []:
            out.append(mk("trivy", repo, "Secrets", s.get("RuleID"), s.get("Title"),
                          (s.get("Severity") or "HIGH").upper(), target, s.get("StartLine", 0),
                          f"{s.get('Category', '')} detected (value not stored).", ["CWE-798"]))
    return out


def parse_gitleaks(path, repo):
    data, out = load_json(path), []
    prefix = f"/src/{repo}/"
    for leak in data or []:
        out.append(mk("gitleaks", repo, "Secrets", leak.get("RuleID"), leak.get("Description"), "HIGH",
                      str(leak.get("File", "")).removeprefix(prefix), leak.get("StartLine", 0),
                      "Hard-coded secret found (value redacted).", ["CWE-798"], [], [],
                      {"commit": (leak.get("Commit") or "")[:10], "date": leak.get("Date", "")},
                      key=leak.get("Fingerprint", "")))
    return out


def parse_semgrep(path, repo):
    data, out = load_json(path), []
    prefix = f"/src/{repo}/"
    for r in (data or {}).get("results", []):
        ex, md = r.get("extra", {}), r.get("extra", {}).get("metadata") or {}
        sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(str(ex.get("severity")).upper(), "LOW")
        owasp = md.get("owasp") or []
        refs = md.get("references") or []
        out.append(mk("semgrep", repo, "SAST", r.get("check_id"), (r.get("check_id") or "").split(".")[-1],
                      sev, str(r.get("path", "")).removeprefix(prefix), (r.get("start") or {}).get("line", 0),
                      ex.get("message", ""), cwe_ids(md.get("cwe")),
                      owasp if isinstance(owasp, list) else [owasp],
                      refs if isinstance(refs, list) else [refs],
                      {"confidence": md.get("confidence"), "likelihood": md.get("likelihood"),
                       "impact": md.get("impact")}))
    return out


def parse_sonar(path, repo):
    data, out = load_json(path), []
    if not data:
        return out
    key, rules = data.get("projectKey", ""), data.get("rules", {})
    legacy = {"BLOCKER": "CRITICAL", "CRITICAL": "HIGH", "MAJOR": "MEDIUM", "MINOR": "LOW", "INFO": "INFO"}
    impact_map = {"BLOCKER": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "INFO"}

    def rel(component):
        return component.split(":", 1)[1] if ":" in component else component

    for i in data.get("issues", []):
        sec = [x["severity"] for x in i.get("impacts", []) if x.get("softwareQuality") == "SECURITY"]
        sev = impact_map.get(sec[0]) if sec else legacy.get(i.get("severity"), "MEDIUM")
        out.append(mk("sonarqube", repo, "SAST", i["rule"], rules.get(i["rule"], {}).get("name") or i["rule"],
                      sev, rel(i.get("component", "")), i.get("line", 0), i.get("message", ""),
                      rules.get(i["rule"], {}).get("cwe", []), [t for t in i.get("tags", []) if t.startswith("owasp")],
                      [], {"status": i.get("status")}, key=i.get("key", "")))
    for h in data.get("hotspots", []):
        sev = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}.get(h.get("vulnerabilityProbability"), "MEDIUM")
        rk = h.get("ruleKey", "")
        out.append(mk("sonarqube", repo, "SAST", rk, rules.get(rk, {}).get("name") or h.get("securityCategory"),
                      sev, rel(h.get("component", "")), h.get("line", 0),
                      f"[Security hotspot - needs review] {h.get('message', '')}",
                      rules.get(rk, {}).get("cwe", []), [], [],
                      {"hotspot_category": h.get("securityCategory")}, key=h.get("key", "")))
    return out


def parse_zap(path, label):
    data, out = load_json(path), []
    risk = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
    for site in (data or {}).get("site", []):
        for a in site.get("alerts", []):
            inst = a.get("instances") or []
            uris = sorted({i.get("uri", "") for i in inst if i.get("uri")})
            refs = re.findall(r"https?://[^\s<\"]+", a.get("reference", ""))
            out.append(mk("zap", label, "DAST", a.get("alertRef") or a.get("pluginid"),
                          a.get("alert") or a.get("name"), risk.get(str(a.get("riskcode")), "INFO"),
                          uris[0] if uris else site.get("@name", ""), 0,
                          f"{strip_html(a.get('desc', ''))} Fix: {strip_html(a.get('solution', ''))}",
                          cwe_ids(a.get("cweid")), [], refs,
                          {"instances": int(a.get("count") or len(inst) or 0), "sample_uris": uris[:5],
                           "confidence": a.get("confidence"), "wasc": a.get("wascid")}))
    return out


def parse_nmap(path, label):
    out = []
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as exc:
        log(f"  ! could not parse {path}: {exc}")
        return out
    for host in root.findall("host"):
        a = host.find("address")
        addr = a.get("addr", label) if a is not None else label
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            pid, proto = port.get("portid"), port.get("protocol")
            svc = port.find("service")
            sv = svc.attrib if svc is not None else {}
            banner = " ".join(x for x in (sv.get("product"), sv.get("version")) if x)
            scripts = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
            vuln = any("VULNERABLE" in o for o in scripts.values())
            msg = f"{sv.get('name', 'unknown')} {banner}".strip()
            if scripts:
                msg += " | " + "; ".join(f"{k}: {' '.join(v.split())[:120]}" for k, v in list(scripts.items())[:4])
            out.append(mk("nmap", label, "Network", f"open-port-{pid}/{proto}",
                          f"Open port {pid}/{proto} ({sv.get('name', 'unknown')})",
                          "MEDIUM" if vuln else "INFO", f"{addr}:{pid}", 0, msg, [], [], [],
                          {"service": sv.get("name"), "product": banner}))
    return out


# --------------------------------------------------------------------------- enrichment
def load_mappings(ctx) -> dict:
    maps = {}
    for f in sorted(ctx.mappings_dir.glob("*.json")) if ctx.mappings_dir.is_dir() else []:
        d = load_json(f)
        if d and "framework" in d and "cwe_to_ids" in d:
            maps[d["framework"]] = d["cwe_to_ids"]
    if PRIMARY_FRAMEWORK not in maps:
        maps[PRIMARY_FRAMEWORK] = json.loads(zlib.decompress(base64.b64decode("".join(_OWASP_2025_Z))))
        target = ctx.mappings_dir / "owasp_top10_2025.json"
        try:
            ctx.mappings_dir.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps({"framework": PRIMARY_FRAMEWORK, "cwe_to_ids": maps[PRIMARY_FRAMEWORK]},
                                         indent=1, sort_keys=True), encoding="utf-8")
            log(f"  wrote default {PRIMARY_FRAMEWORK} mapping to {target.relative_to(ctx.root)}")
        except OSError:
            pass
    return maps


def enrich(findings, maps):
    for f in findings:
        fw = {}
        for name, cmap in maps.items():
            ids = []
            for c in f["cwe"]:
                for i in cmap.get(c.split("-")[-1], []):
                    if i not in ids:
                        ids.append(i)
            fw[name] = ids
        prim = fw.setdefault(PRIMARY_FRAMEWORK, [])
        default = CATEGORY_DEFAULTS.get(f["category"])
        if default and f["category"] == "SCA":      # vulnerable dependency => supply-chain category first
            if default in prim:
                prim.remove(default)
            prim.insert(0, default)
        elif default and not prim:
            prim.append(default)
        f["frameworks"] = fw
        f["owasp_primary"] = prim[0] if prim else "Unmapped"


def repo_dirs(ctx) -> list:
    if not ctx.results.is_dir():
        return []
    return sorted(d for d in ctx.results.iterdir() if d.is_dir() and (d / "raw").is_dir())


def collect(ctx) -> list:
    spec = [("trivy", "trivy.json", parse_trivy), ("gitleaks", "gitleaks.json", parse_gitleaks),
            ("semgrep", "semgrep.json", parse_semgrep), ("sonarqube", "sonarqube.json", parse_sonar),
            ("zap", "zap.json", parse_zap), ("nmap", "nmap.xml", parse_nmap)]
    findings = []
    for d in repo_dirs(ctx):
        for sub, fname, fn in spec:
            p = d / "raw" / sub / fname
            if p.is_file():
                findings += fn(p, d.name)
    return findings


# --------------------------------------------------------------------------- report
def sev_rank(s):
    return SEVERITIES.index(s)


def write_report(out_dir: Path, title, findings, maps, runs):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(json.dumps(findings, indent=1), encoding="utf-8")
    with open(out_dir / "findings.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "tool", "repo", "category", "severity", "rule_id", "title", "file", "line", "cwe",
                    PRIMARY_FRAMEWORK, "tool_reported_owasp", "message"])
        for f in findings:
            w.writerow([f["id"], f["tool"], f["repo"], f["category"], f["severity"], f["rule_id"], f["title"],
                        f["file"], f["line"], ";".join(f["cwe"]),
                        ";".join(f["frameworks"].get(PRIMARY_FRAMEWORK, [])), ";".join(f["tool_owasp"]),
                        f["message"]])
    (out_dir / "report.html").write_text(render_html(title, findings, maps, runs), encoding="utf-8")


def build_report(ctx, only=None):
    ctx.ensure_dirs()
    maps = load_mappings(ctx)
    findings = collect(ctx)
    enrich(findings, maps)
    findings.sort(key=lambda f: (sev_rank(f["severity"]), f["repo"], f["tool"], f["file"], f["line"]))
    existing = [d.name for d in repo_dirs(ctx)]
    wanted = {safe_name(o) for o in only} if only else None
    for repo in existing:
        if wanted and repo not in wanted:
            continue
        mine = [f for f in findings if f["repo"] == repo]
        runs = [r for r in ctx.runs if safe_name(r["repo"]) == repo]
        write_report(ctx.report_dir(repo), f"Security scan report - {repo}", mine, maps, runs)
        counts = ", ".join(f"{s}={sum(1 for f in mine if f['severity'] == s)}" for s in SEVERITIES)
        log(f"report [{repo}]: {len(mine)} findings ({counts})")
        log(f"  -> {ctx.report_dir(repo) / 'report.html'}")
    if len(existing) > 1:
        write_report(ctx.results / "_combined" / "report", "Security scan report - all repos", findings, maps, ctx.runs)
        log(f"report [all repos]: {len(findings)} findings -> {ctx.results / '_combined' / 'report' / 'report.html'}")


def count_table(title, header, rows):
    th = "".join(f"<th>{html.escape(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<section><h2>{html.escape(title)}</h2><div class='scroll'><table><tr>{th}</tr>{body}</table></div></section>"


def sev_badge(s):
    return f"<span class='sev {s}'>{s}</span>"


def render_html(title, findings, maps, runs) -> str:
    e = html.escape
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    cards = "".join(f"<div class='card {s}'><b>{n}</b><span>{s}</span></div>" for s, n in sev_counts.items())

    by_repo = {}
    for f in findings:
        by_repo.setdefault(f["repo"], {s: 0 for s in SEVERITIES})[f["severity"]] += 1
    repo_rows = [[e(r)] + [str(c[s]) for s in SEVERITIES] + [str(sum(c.values()))] for r, c in sorted(by_repo.items())]

    by_tool = {}
    for f in findings:
        by_tool.setdefault((f["tool"], f["category"]), 0)
        by_tool[(f["tool"], f["category"])] += 1
    tool_rows = [[e(t), e(c), str(n)] for (t, c), n in sorted(by_tool.items())]

    owasp_counts = {}
    for f in findings:
        owasp_counts[f["owasp_primary"]] = owasp_counts.get(f["owasp_primary"], 0) + 1
    owasp_rows = [[e(k), str(v)] for k, v in sorted(owasp_counts.items())]

    cwe_counts = {}
    for f in findings:
        for c in f["cwe"]:
            cwe_counts[c] = cwe_counts.get(c, 0) + 1
    cwe_rows = [[e(c), str(n)] for c, n in sorted(cwe_counts.items(), key=lambda x: -x[1])[:15]]

    run_rows = []
    for r in sorted(runs, key=lambda r: (r["tool"], r["repo"])):
        cls = {"ok": "ok", "failed": "bad", "skipped": "warn"}.get(r["status"], "")
        run_rows.append([e(r["tool"]), e(r["repo"]), f"<span class='st {cls}'>{e(r['status'])}</span>",
                         str(r.get("exit_code")), str(r.get("seconds")), e(r.get("note", ""))])

    slim = [{k: f[k] for k in ("id", "tool", "repo", "category", "severity", "rule_id", "title", "file", "line",
                               "message", "cwe", "tool_owasp", "owasp_primary", "references")} for f in findings]
    data = json.dumps(slim).replace("</", "<\\/")
    frameworks = ", ".join(maps) or "none loaded"
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title>
<style>
:root{{--bg:#fff;--fg:#1b1f24;--mut:#59636e;--line:#d0d7de;--card:#f6f8fa;--ok:#1a7f37;--bad:#cf222e;--warn:#9a6700}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--line:#30363d;--card:#161b22;--ok:#3fb950;--bad:#f85149;--warn:#d29922}}}}
body{{font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:1300px;margin:auto}}
h1{{margin:0 0 4px}} h2{{margin:28px 0 8px;font-size:17px}} .mut{{color:var(--mut)}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--line);border-radius:6px;padding:10px 18px;min-width:90px}}
.card b{{display:block;font-size:24px}} .card span{{color:var(--mut);font-size:12px}}
.CRITICAL{{--c:#8250df}}.HIGH{{--c:#cf222e}}.MEDIUM{{--c:#bf8700}}.LOW{{--c:#1f6feb}}.INFO{{--c:#6e7781}}
.card.CRITICAL,.card.HIGH,.card.MEDIUM,.card.LOW,.card.INFO{{border-left-color:var(--c)}}
.sev{{color:#fff;background:var(--c);border-radius:10px;padding:1px 8px;font-size:11px;font-weight:600}}
.scroll{{overflow-x:auto}} table{{border-collapse:collapse;width:100%}}
th,td{{border-bottom:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}}
th{{background:var(--card);position:sticky;top:0}} td.n{{text-align:right}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:0 28px}}
.st.ok{{color:var(--ok)}}.st.bad{{color:var(--bad)}}.st.warn{{color:var(--warn)}}
.filters{{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}} select,input{{padding:5px 8px;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:4px}}
code{{font-size:12px;word-break:break-all}} .msg{{color:var(--mut);font-size:12px;max-width:520px}}
</style></head><body>
<h1>{e(title)}</h1>
<div class="mut">Generated {now} &middot; Frameworks: {e(frameworks)} &middot; {len(findings)} findings</div>
<div class="cards">{cards}</div>
<div class="grid">
{count_table("Findings per repo", ["Repo"] + SEVERITIES + ["Total"], repo_rows)}
{count_table("Findings per tool", ["Tool", "Category", "Findings"], tool_rows)}
{count_table(PRIMARY_FRAMEWORK + " (primary category)", ["Category", "Findings"], owasp_rows)}
{count_table("Top CWEs", ["CWE", "Findings"], cwe_rows)}
</div>
{count_table("Scan coverage (a tool that failed or was skipped is NOT a clean result)", ["Tool", "Repo/target", "Status", "Exit", "Seconds", "Note"], run_rows)}
<section><h2>All findings</h2>
<div class="filters">
<select id="fs"><option value="">All severities</option></select>
<select id="ft"><option value="">All tools</option></select>
<select id="fr"><option value="">All repos</option></select>
<select id="fo"><option value="">All OWASP categories</option></select>
<input id="q" placeholder="Search rule, file, message..." size="32"><span id="cnt" class="mut"></span>
</div>
<div class="scroll"><table id="t"><thead><tr><th>Severity</th><th>Tool</th><th>Repo</th><th>Rule / title</th>
<th>Location</th><th>CWE</th><th>{e(PRIMARY_FRAMEWORK)}</th></tr></thead><tbody></tbody></table></div>
</section>
<script id="data" type="application/json">{data}</script>
<script>
const D=JSON.parse(document.getElementById('data').textContent), LIMIT=1000;
const $=id=>document.getElementById(id);
const fill=(id,vals)=>[...new Set(vals)].sort().forEach(v=>{{const o=document.createElement('option');o.value=o.textContent=v;$(id).appendChild(o)}});
fill('fs',D.map(d=>d.severity));fill('ft',D.map(d=>d.tool));fill('fr',D.map(d=>d.repo));fill('fo',D.map(d=>d.owasp_primary));
function td(tr,text,cls){{const c=document.createElement('td');if(cls)c.className=cls;c.textContent=text;tr.appendChild(c);return c}}
function render(){{
  const s=$('fs').value,t=$('ft').value,r=$('fr').value,o=$('fo').value,q=$('q').value.toLowerCase();
  const rows=D.filter(d=>(!s||d.severity===s)&&(!t||d.tool===t)&&(!r||d.repo===r)&&(!o||d.owasp_primary===o)&&
    (!q||(d.rule_id+' '+d.title+' '+d.file+' '+d.message).toLowerCase().includes(q)));
  const tb=document.querySelector('#t tbody');tb.textContent='';
  rows.slice(0,LIMIT).forEach(d=>{{
    const tr=document.createElement('tr');
    const c=td(tr,'');const b=document.createElement('span');b.className='sev '+d.severity;b.textContent=d.severity;c.appendChild(b);
    td(tr,d.tool);td(tr,d.repo);
    const c2=td(tr,d.title);c2.appendChild(document.createElement('br'));
    const m=document.createElement('span');m.className='msg';m.textContent=d.rule_id+(d.message?' - '+d.message.slice(0,220):'');c2.appendChild(m);
    td(tr,d.file+(d.line?':'+d.line:''));td(tr,d.cwe.join(', '));td(tr,d.owasp_primary);
    tb.appendChild(tr);
  }});
  $('cnt').textContent=rows.length+' matching'+(rows.length>LIMIT?' (showing first '+LIMIT+'; use findings.csv for all)':'');
}}
['fs','ft','fr','fo'].forEach(i=>$(i).addEventListener('change',render));$('q').addEventListener('input',render);render();
</script></body></html>"""


# --------------------------------------------------------------------------- CLI
def preflight(ctx, needs_docker=True):
    if needs_docker and not ctx.compose_file.is_file():
        sys.exit(f"compose file not found: {ctx.compose_file}")
    if needs_docker and not ctx.dry_run:
        try:
            subprocess.run(["docker", "compose", "version"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError):
            sys.exit("`docker compose` is not available - install Docker with the compose plugin")
    ctx.ensure_dirs()


def cmd_static(ctx, args):
    tools = [t.strip() for t in args.tools.split(",") if t.strip()]
    bad = [t for t in tools if t not in STATIC_TOOLS]
    if bad:
        sys.exit(f"unknown tool(s): {', '.join(bad)} (choose from {', '.join(STATIC_TOOLS)})")
    repos = ctx.repos(args.repos)
    log(f"static scan: {len(repos)} repo(s) x tools {', '.join(tools)}")
    runners = {"trivy": run_trivy, "gitleaks": run_gitleaks, "semgrep": run_semgrep}
    for repo in repos:
        for t in tools:
            if t in runners:
                runners[t](ctx, repo, args)
    if "sonar" in tools:
        run_sonar(ctx, repos, args)
    if not args.no_report and not ctx.dry_run:
        build_report(ctx, only=repos)


def cmd_dynamic(ctx, args):
    if not (args.zap_target or args.nmap_target):
        sys.exit("dynamic needs --zap-target URL and/or --nmap-target HOST "
                 "(the target must be running and attached to the target network)")
    name = args.name or host_of(args.zap_target or args.nmap_target)
    log(f"dynamic scan results are stored under results/{safe_name(name)}/ (override with --name <repo>)")
    if args.nmap_target:
        run_nmap(ctx, args, name)
    if args.zap_target:
        run_zap(ctx, args, name)
    if not args.no_report and not ctx.dry_run:
        build_report(ctx, only=[name])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent),
                    help="project directory containing docker-compose.yml (default: script directory)")
    ap.add_argument("--compose-file", default="docker-compose.yml")
    ap.add_argument("--dry-run", action="store_true", help="print docker commands without running them")
    sub = ap.add_subparsers(dest="cmd", required=True)

    st = sub.add_parser("static", aliases=["all"], help="run static scanners, then build the report")
    st.add_argument("--tools", default=",".join(STATIC_TOOLS), help="comma list of: " + ",".join(STATIC_TOOLS))
    st.add_argument("--repos", nargs="*", help="limit to these workspace sub-directories")
    st.add_argument("--semgrep-config", action="append",
                    help=f"Semgrep config/ruleset, repeatable (default: {' '.join(DEFAULT_SEMGREP_CONFIGS)})")
    st.add_argument("--sonar-arg", action="append",
                    help="extra scanner property, repeatable, e.g. --sonar-arg=-Dsonar.java.binaries=target/classes")
    st.add_argument("--no-report", action="store_true")

    dy = sub.add_parser("dynamic", help="run ZAP and/or Nmap against a running target on the target network")
    dy.add_argument("--name", help="repo/results folder to file these results under (e.g. juice-shop); "
                                   "default: the target's hostname")
    dy.add_argument("--zap-target", help="e.g. http://myapp:8080 (hostname as seen from the target network)")
    dy.add_argument("--zap-mode", choices=["baseline", "full"], default="baseline",
                    help="baseline = passive; full = ACTIVE attacks (only against disposable targets)")
    dy.add_argument("--zap-minutes", type=int, default=5, help="spider duration for ZAP (default 5)")
    dy.add_argument("--nmap-target", help="hostname/IP on the target network")
    dy.add_argument("--nmap-ports", help="e.g. 1-65535 (default: top 1000)")
    dy.add_argument("--no-report", action="store_true")

    rp = sub.add_parser("report", help="rebuild reports from results/<repo>/raw without scanning")
    rp.add_argument("--repos", nargs="*", help="only rebuild these repos (default: all)")

    args = ap.parse_args()
    root = Path(args.root).resolve()
    ctx = Ctx(root, root / args.compose_file, args.dry_run)
    preflight(ctx, needs_docker=args.cmd != "report")
    if args.cmd in ("static", "all"):
        cmd_static(ctx, args)
    elif args.cmd == "dynamic":
        cmd_dynamic(ctx, args)
    else:
        build_report(ctx, only=args.repos)
    if ctx.failed_now:
        log(f"{ctx.failed_now} tool run(s) failed - see results/<repo>/logs/ (reports list them under 'Scan coverage')")
        sys.exit(2)


if __name__ == "__main__":
    main()