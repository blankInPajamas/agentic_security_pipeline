# Agentic Security Pipeline — README

This document describes the tools currently defined in
`docker-compose.yml`: their purpose, place in the pipeline,
configuration, run commands, and alternatives.

**Scope:** authorised assessment of open-source projects in an isolated
Docker environment. The commands below explain how to operate the tools.
Do not scan a project or target until its selection, commit, and testing
tasks have been approved.

## 1. Current tool inventory

| Compose service | Tool/component            | Image/build                                       | Profile    | Main purpose                                                           |
|-----------------|---------------------------|---------------------------------------------------|------------|------------------------------------------------------------------------|
| `trivy`         | Trivy                     | `aquasec/trivy:0.76.2`                            | `scanners` | Dependencies, filesystem, IaC/configuration, secrets, SBOMs and images |
| `gitleaks`      | Gitleaks                  | `ghcr.io/gitleaks/gitleaks:v8.30.1`               | `scanners` | Secrets in current files and Git history                               |
| `semgrep`       | Semgrep CE                | `semgrep/semgrep:1.185.0`                         | `scanners` | Static application security testing (SAST)                             |
| `sonar-db`      | PostgreSQL                | `postgres:17-alpine`                              | `sonar`    | Persistent SonarQube database                                          |
| `sonarqube`     | SonarQube Community Build | `sonarqube:26.11.0.134175-community`              | `sonar`    | Code quality, bugs, security hotspots and analysis dashboard           |
| `sonar-scanner` | SonarScanner CLI          | `sonarsource/sonar-scanner-cli:12.4.0.4321_8.4.0` | `sonar`    | Runs analysis and submits it to SonarQube                              |
| `zap`           | OWASP ZAP                 | `${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}`    | `dynamic`  | Dynamic web/API security testing (DAST)                                |
| `nmap`          | Nmap                      | Locally built from `scanners/nmap/Dockerfile`     | `dynamic`  | Network discovery, ports and service/version detection                 |

Versions reflect the current Compose configuration and the verification
output shared for this environment. The observed Nmap version was
`7.93`; the SonarScanner CLI reported `8.4.0.16527`.

Trivy, Gitleaks, Semgrep, ZAP and Nmap are scanners. SonarQube is the
analysis server, SonarScanner is its analysis client, and PostgreSQL is
its database.

## 2. Pipeline position

1.  **Source acquisition:** clone a selected repository, record its URL
    and exact commit SHA.
2.  **Static analysis:** run Trivy, Gitleaks and Semgrep; submit
    SonarScanner analysis to SonarQube.
3.  **Build and functional checks:** build/deploy the application in an
    isolated environment and verify expected functionality.
4.  **Dynamic analysis:** run ZAP against the running web app/API and
    Nmap against approved target services.
5.  **Collection and normalisation:** preserve raw reports, parse
    supported formats, map findings and de-duplicate while retaining
    original evidence.
6.  **Validation:** human-review findings and establish
    true-positive/false-positive labels and a ground-truth dataset.

A scanner alert is not automatically a confirmed vulnerability. An open
port or SonarQube security hotspot is not, by itself, proof of an
exploitable vulnerability.

## 3. Requirements and directory layout

The environment has been exercised on Arch Linux x86_64 with Docker
Compose, 4 vCPUs and 16 GB RAM.

Host requirements: - Docker Engine and Docker Compose v2
(`docker compose`) - Git, `curl`, `python3`, and `openssl`

Run commands from the directory containing `docker-compose.yml`.

``` text
agentic_sec_coding/
├── docker-compose.yml
├── .env
├── .env.example
├── .gitignore
├── scanners/
│   └── nmap/
│       └── Dockerfile
├── workspace/
│   └── <project-name>/
├── results/
│   └── raw/
│       ├── zap/
│       ├── nmap/
│       └── <run-id>/
└── cache/
    ├── trivy/
    ├── semgrep/
    ├── sonar-scanner/
    └── sonar-work/
```

The `workspace` directory is mounted read-only into source scanners.
Reports and caches are mounted separately.

### Nmap build context

Compose expects `scanners/nmap/Dockerfile`. A Dockerfile matching the
current build design is:

``` dockerfile
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       nmap \
       ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["nmap"]
```

Build context paths are relative to the Compose file’s directory. The
Buildx warning seen on the host is separate from a missing build
context; this simple Dockerfile has built successfully with the classic
builder.

## 4. Configuration

### 4.1 `.env`

Create the file if it does not exist:

``` bash
cp .env.example .env
openssl rand -hex 32
id -u
id -g
```

Example values (replace the password and UID/GID):

``` dotenv
SONAR_DB_NAME=sonarqube
SONAR_DB_USER=sonar
SONAR_DB_PASSWORD=REPLACE_WITH_GENERATED_PASSWORD
SONARQUBE_PORT=19000
LOCAL_UID=1000
LOCAL_GID=1000
TARGET_NETWORK=agentic-security-target
SONAR_TOKEN=
```

`SONAR_DB_PASSWORD` is required by Compose. Set `LOCAL_UID` and
`LOCAL_GID` to the outputs of `id -u` and `id -g`. Generate a SonarQube
user token in **My Account → Security** and place it in `SONAR_TOKEN`
before analysis. Never commit `.env`, disclose tokens, or put
credentials in source code.

### 4.2 SonarScanner entrypoint recommendation

Prefer retaining the official SonarScanner image entrypoint and default
UID rather than overriding them. The official image entrypoint performs
runtime setup; its default user is UID 1000, so mounted source/cache
paths must be readable and scanner cache/work paths writable by that
user.

Recommended service settings:

``` yaml
  sonar-scanner:
    image: sonarsource/sonar-scanner-cli:12.4.0.4321_8.4.0
    profiles: ["sonar"]
    init: true
    depends_on:
      sonarqube:
        condition: service_started
    working_dir: /usr/src
    environment:
      HOME: /tmp
      SONAR_USER_HOME: /tmp/sonar-user-home
      SCANNER_WORKDIR_PATH: /tmp/sonar-work
      SONAR_HOST_URL: http://sonarqube:9000
      SONAR_TOKEN: ${SONAR_TOKEN:-}
    volumes:
      - ./workspace:/usr/src:ro
      - ./cache/sonar-scanner:/tmp/sonar-user-home
      - ./cache/sonar-work:/tmp/sonar-work
    networks:
      - scanner-egress
    security_opt:
      - no-new-privileges:true
    mem_limit: 1g
    command: ["--version"]
```

If the current service still has `entrypoint: ["sonar-scanner"]` or an
explicit `user:` override, consider applying the settings above. The
version command may work with an overridden entrypoint, but preserving
the image entrypoint is preferable. `depends_on: service_started` does
not mean SonarQube is ready; check the status API before analysis.

### 4.3 Directories and permissions

``` bash
mkdir -p workspace results/raw/zap results/raw/nmap
mkdir -p cache/trivy cache/semgrep cache/sonar-scanner cache/sonar-work
```

ZAP and Nmap ran as UID/GID 1000 in the verified environment. Their
report directories must be writable by that identity:

``` bash
sudo chown -R 1000:1000 results/raw/zap results/raw/nmap
sudo chmod u+rwx results/raw/zap results/raw/nmap
```

Static scanner containers use `LOCAL_UID`/`LOCAL_GID`; ensure the host
user can write to `results/` and relevant cache directories. Do not use
`chmod 777` as a workaround. Inspect directory ownership and effective
container UID/GID if a write test fails.

## 5. Compose profiles and common commands

| Profile    | Services                            | Use                                         |
|------------|-------------------------------------|---------------------------------------------|
| `scanners` | Trivy, Gitleaks, Semgrep            | On-demand static scans                      |
| `sonar`    | PostgreSQL, SonarQube, SonarScanner | Persistent SonarQube and on-demand analysis |
| `dynamic`  | ZAP, Nmap                           | On-demand dynamic/network checks            |

Validate Compose:

``` bash
docker compose config --quiet
```

List services with all profiles enabled:

``` bash
docker compose \
  --profile scanners \
  --profile sonar \
  --profile dynamic \
  config --services
```

Without profiles, `config --services` may show no services because all
services are profile-gated.

Pull images and build Nmap:

``` bash
docker compose --profile scanners pull
docker compose --profile sonar pull sonar-db sonarqube sonar-scanner
docker compose --profile dynamic pull zap
docker compose --profile dynamic build --pull nmap
```

Start SonarQube:

``` bash
docker compose --profile sonar up -d sonar-db sonarqube
docker compose --profile sonar ps
docker compose logs --tail=100 sonarqube
curl -fsS http://127.0.0.1:19000/api/system/status
```

The API should return a status containing `"UP"`. PostgreSQL health can
be checked with:

``` bash
docker inspect "$(docker compose ps -q sonar-db)" \
  --format '{{.State.Health.Status}}'
```

Stop SonarQube without deleting persistent data:

``` bash
docker compose --profile sonar stop sonarqube sonar-db
```

Do not use `docker compose down -v` unless you intentionally want to
delete named-volume data.

## 6. Tool guides

### 6.1 Trivy

**Use case:** scans dependencies, filesystem contents, supported
IaC/configuration, secrets, container images and SBOMs. It can identify
known vulnerabilities in packages and misconfigurations in supported
files.

**Pipeline stage:** static analysis after cloning; optionally scan a
built container image later.

**Compose setup:** `aquasec/trivy:0.76.2`; profile `scanners`;
entrypoint `trivy`; source mount `./workspace:/src:ro`; report mount
`./results:/reports`; cache `./cache/trivy:/tmp/.cache`.

Version check:

``` bash
docker compose --profile scanners run --rm --no-deps trivy --version
```

Filesystem/dependency, misconfiguration and secret scan (after a project
is approved and placed under `workspace/`):

``` bash
RUN_ID="baseline-001"
mkdir -p "results/raw/$RUN_ID"

docker compose --profile scanners run --rm --no-deps trivy \
  fs --scanners vuln,misconfig,secret \
  --format json \
  --output "/reports/raw/$RUN_ID/trivy-fs.json" \
  "/src/<project-name>"
```

Generate a CycloneDX SBOM:

``` bash
docker compose --profile scanners run --rm --no-deps trivy \
  fs --format cyclonedx \
  --output "/reports/raw/$RUN_ID/trivy-sbom.cdx.json" \
  "/src/<project-name>"
```

Scan an image available from a registry:

``` bash
docker compose --profile scanners run --rm --no-deps trivy \
  image --format json \
  --output "/reports/raw/$RUN_ID/trivy-image.json" \
  <registry>/<image>:<tag>
```

The current service does not mount the host Docker socket, so do not
assume it can inspect arbitrary images stored only in the host daemon.
Use a registry image or a deliberately exported image archive.

**Alternatives:** Syft + Grype. Syft generates an SBOM; Grype scans
filesystems, images and SBOMs for known vulnerabilities. Grype is a
useful independent SCA comparison, but does not replace every Trivy
secret/misconfiguration feature.

**Recommendation:** retain Trivy as primary; evaluate Syft + Grype on a
subset if independent matching is useful.

### 6.2 Gitleaks

**Use case:** detects likely credentials such as API keys, tokens and
passwords. `git` mode examines Git history/patches; `dir` mode examines
current files.

**Pipeline stage:** immediately after cloning, before build or
deployment.

**Compose setup:** `ghcr.io/gitleaks/gitleaks:v8.30.1`; profile
`scanners`; entrypoint `gitleaks`; source mount `./workspace:/src:ro`;
report mount `./results:/reports`.

Version check:

``` bash
docker compose --profile scanners run --rm --no-deps gitleaks version
```

Git-history scan:

``` bash
RUN_ID="baseline-001"
mkdir -p "results/raw/$RUN_ID"

docker compose --profile scanners run --rm --no-deps gitleaks \
  git --report-format json \
  --report-path "/reports/raw/$RUN_ID/gitleaks-git.json" \
  --redact \
  "/src/<project-name>"
```

Current-files scan:

``` bash
docker compose --profile scanners run --rm --no-deps gitleaks \
  dir --report-format json \
  --report-path "/reports/raw/$RUN_ID/gitleaks-dir.json" \
  --redact \
  "/src/<project-name>"
```

Keep history and current-file results separate. A directory scan is not
a substitute for scanning Git history.

**Alternatives:** TruffleHog scans Git, filesystems and other sources,
and can attempt credential verification. Betterleaks is a related
secrets-scanning project from the Gitleaks maintainer. Credential
verification must only be performed with explicit authorisation.

**Recommendation:** retain Gitleaks for the baseline, record its
version, and evaluate one alternative before freezing the main dataset.

### 6.3 Semgrep Community Edition

**Use case:** SAST using language-aware rules to identify insecure code
patterns. Depending on the selected rule and edition, analysis can
include data-flow/taint-oriented checks. Examples include unsafe SQL
construction, command injection patterns, insecure deserialisation and
weak cryptographic usage.

**Pipeline stage:** static analysis after source acquisition and before
deployment.

**Compose setup:** `semgrep/semgrep:1.185.0`; profile `scanners`;
entrypoint `semgrep`; source mount `./workspace:/src:ro`; report mount
`./results:/reports`; cache `./cache/semgrep:/tmp/.cache`.

Version check:

``` bash
docker compose --profile scanners run --rm --no-deps semgrep --version
```

Automatic ruleset scan:

``` bash
RUN_ID="baseline-001"
mkdir -p "results/raw/$RUN_ID"

docker compose --profile scanners run --rm --no-deps semgrep \
  scan --config auto --json \
  --output "/reports/raw/$RUN_ID/semgrep.json" \
  "/src/<project-name>"
```

Security-audit ruleset in SARIF:

``` bash
docker compose --profile scanners run --rm --no-deps semgrep \
  scan --config p/security-audit --sarif \
  --output "/reports/raw/$RUN_ID/semgrep.sarif" \
  "/src/<project-name>"
```

Ruleset availability depends on the selected Semgrep configuration and
network access. The `scanner-egress` network allows outbound access for
rule retrieval.

**Alternatives:** CodeQL builds a semantic database of source code and
runs queries against it; it is a strong additional SAST candidate, but
build/language support requires preparation. Bearer is another
source-code security scanner, including sensitive-data-flow analysis.

**Recommendation:** keep Semgrep as the lightweight rule-based SAST
baseline; consider CodeQL as a separate analysis technique rather than
an immediate replacement.

### 6.4 SonarQube Community Build and SonarScanner CLI

**Use case:** SonarQube provides code-quality analysis, bugs,
maintainability metrics, security hotspots and a results dashboard.
SonarScanner CLI runs analysis from the project directory and submits it
to the server. A security hotspot requires review; it is not
automatically a confirmed vulnerability.

**Pipeline stage:** static analysis after the server is healthy and
project analysis properties are configured.

**Compose setup:** - SonarQube: `sonarqube:26.11.0.134175-community` -
Database: `postgres:17-alpine` - Scanner:
`sonarsource/sonar-scanner-cli:12.4.0.4321_8.4.0` - Profile: `sonar` -
Host port: `127.0.0.1:19000` - Internal scanner URL:
`http://sonarqube:9000`

Start the server and database:

``` bash
docker compose --profile sonar up -d sonar-db sonarqube
```

Check readiness:

``` bash
curl -fsS http://127.0.0.1:19000/api/system/status
```

Generate a token in SonarQube under **My Account → Security**, then set
`SONAR_TOKEN` in `.env`.

Create `sonar-project.properties` inside the project:

``` properties
sonar.projectKey=example-project
sonar.projectName=Example Project
sonar.sources=.
sonar.sourceEncoding=UTF-8
```

Adjust `sonar.sources` to the actual source directories.

Check the CLI:

``` bash
docker compose --profile sonar run --rm --no-deps sonar-scanner --version
```

Submit analysis:

``` bash
docker compose --profile sonar run --rm --no-deps sonar-scanner \
  -Dsonar.projectBaseDir=/usr/src/<project-name>
```

Confirm the analysis in the SonarQube project page and scanner logs.

**Alternatives/complements:** CodeQL provides semantic query-based code
analysis; Semgrep provides rule-based security checks. Neither is a
complete replacement for SonarQube’s code-quality dashboard. Additional
SonarQube capabilities may require commercial editions.

**Recommendation:** keep SonarQube for quality/hotspot metrics and use
Semgrep (and potentially CodeQL) for security-focused analysis.

### 6.5 OWASP ZAP

**Use case:** DAST for a running web application or API. ZAP discovers
endpoints, observes HTTP traffic and performs passive or active checks.

**Pipeline stage:** after the project has been built and deployed in the
isolated target environment.

**Compose setup:** `${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}`;
profile `dynamic`; working directory `/zap/wrk`; report mount
`./results/raw/zap:/zap/wrk:rw`; network `target-net`; effective user
UID/GID 1000 in the verified environment.

Check the packaged baseline scanner help:

``` bash
docker compose --profile dynamic run --rm --no-deps zap
```

Prepare the report directory:

``` bash
mkdir -p results/raw/zap
sudo chown -R 1000:1000 results/raw/zap
```

Baseline scan against an approved running target:

``` bash
TARGET_URL="http://<target-service-name>:<port>"
RUN_ID="baseline-001"

docker compose --profile dynamic run --rm --no-deps zap \
  zap-baseline.py \
  -t "$TARGET_URL" \
  -r "/zap/wrk/$RUN_ID.html" \
  -J "/zap/wrk/$RUN_ID.json"
```

The target name must resolve on `target-net`, and the target application
must be attached to that network.

- **Baseline:** spidering and passive analysis; does not deliberately
  attack the target.
- **Full scan:** includes active testing and may send attack payloads or
  change application state.
- **API scan:** can use an OpenAPI/Swagger or GraphQL definition.

Do not run active scans until the target is isolated, test data is
disposable, and active testing has been explicitly approved.

**Alternatives:** Burp Suite (advanced automated scanning is
commercial), Nuclei (template-based checks; supplementary rather than a
full DAST replacement), and Wapiti (black-box web application scanner).

**Recommendation:** keep ZAP as primary DAST; consider Nuclei later for
targeted checks.

### 6.6 Nmap

**Use case:** discovers hosts, open ports and services; identifies
service versions and can run selected NSE scripts. It measures network
exposure, not application business logic.

**Pipeline stage:** after deployment, against approved services and
explicitly selected ports.

**Compose setup:** locally built `agentic-security-nmap:local`; profile
`dynamic`; entrypoint `nmap`; report mount
`./results/raw/nmap:/reports:rw`; network `target-net`; all Linux
capabilities dropped. The current configuration is designed for
unprivileged TCP connect scans (`-sT`).

Build and check version:

``` bash
docker compose --profile dynamic build --pull nmap
docker compose --profile dynamic run --rm --no-deps nmap --version
```

Prepare report directory:

``` bash
mkdir -p results/raw/nmap
sudo chown -R 1000:1000 results/raw/nmap
```

Controlled TCP connect/service-version scan:

``` bash
TARGET_HOST="<target-service-name>"
RUN_ID="baseline-001"

docker compose --profile dynamic run --rm --no-deps nmap \
  -sT -sV -p 80,443,8000 \
  -oX "/reports/$RUN_ID.xml" \
  "$TARGET_HOST"
```

Replace the hostname and ports with the actual approved target. XML
output is suitable for later parsing.

The internal `target-net` allows Nmap to reach services attached to that
Docker network. It does not automatically assess every port published on
the host interface; host-exposure testing needs a separately designed
controlled route.

**Alternatives:** RustScan provides fast port discovery and can be
paired with Nmap. Masscan is designed for high-speed scans over large
address ranges and is unnecessary for the initial single-project
sandbox.

**Recommendation:** keep Nmap.

## 7. Alternatives summary

| Current tool | Alternatives                                   | Why consider them?                                             | Recommendation                                    |
|--------------|------------------------------------------------|----------------------------------------------------------------|---------------------------------------------------|
| Trivy        | Syft + Grype                                   | Independent SBOM generation and vulnerability matching         | Optional comparison                               |
| Gitleaks     | TruffleHog, Betterleaks                        | Different secret detection/verification capabilities           | Evaluate one                                      |
| Semgrep CE   | CodeQL, Bearer                                 | Different static-analysis and data-flow approaches             | CodeQL is the strongest additional SAST candidate |
| SonarQube    | CodeQL, Semgrep; commercial SonarQube editions | Complementary security analysis or broader commercial features | Keep SonarQube for quality/hotspot metrics        |
| OWASP ZAP    | Burp Suite, Nuclei, Wapiti                     | Alternative proxy, template checks or DAST                     | Keep ZAP; consider Nuclei later                   |
| Nmap         | RustScan, Masscan                              | Faster discovery or large-scale scanning                       | Keep Nmap                                         |

Do not install every alternative at once. Establish a reproducible
baseline with the current tools first. Add alternatives only when they
answer a defined research question.

## 8. Network and safety model

The Compose file defines:

| Network          | Purpose                                            | Expected exposure           |
|------------------|----------------------------------------------------|-----------------------------|
| `scanner-egress` | Static scanners and SonarQube outbound access      | Bridge with outbound access |
| `sonar-backend`  | Private SonarQube/PostgreSQL communication         | Internal                    |
| `target-net`     | Disposable target application and dynamic scanners | Internal                    |

Check target network:

``` bash
docker network inspect agentic-security-target \
  --format 'Internal={{.Internal}}'
```

Expected: `Internal=true`.

Check SonarQube host binding:

``` bash
docker compose port sonarqube 9000
```

Expected: `127.0.0.1:19000`.

PostgreSQL should not have a host-published port.

Safety rules:

1.  Scan only repositories and targets that are authorised for testing.
2.  Keep the target application and test data disposable.
3.  Do not expose the target network to unrelated networks or the public
    Internet.
4.  Do not mount the Docker socket into scanner or target containers.
5.  Keep source repositories read-only inside scanners wherever
    possible.
6.  Treat active DAST and intrusive NSE scripts as potentially
    disruptive.
7.  Do not test discovered credentials by attempting to use them; redact
    and report them for review.
8.  Preserve raw scanner output unchanged; write normalised data
    separately.
9.  Keep tokens and passwords out of Git and reports.
10. Record repository commit SHA, scanner version, image digest,
    rule/database state, command, timestamp and run ID for each
    experiment.

## 9. Verification checklist

Compose validation and service listing:

``` bash
docker compose config --quiet

docker compose \
  --profile scanners \
  --profile sonar \
  --profile dynamic \
  config --services
```

Scanner executable checks:

``` bash
docker compose --profile scanners run --rm --no-deps trivy --version
docker compose --profile scanners run --rm --no-deps gitleaks version
docker compose --profile scanners run --rm --no-deps semgrep --version
docker compose --profile sonar run --rm --no-deps sonar-scanner --version
docker compose --profile dynamic run --rm --no-deps zap
docker compose --profile dynamic run --rm --no-deps nmap --version
```

SonarQube health:

``` bash
docker compose --profile sonar up -d sonar-db sonarqube
docker inspect "$(docker compose ps -q sonar-db)" \
  --format '{{.State.Health.Status}}'
curl -fsS http://127.0.0.1:19000/api/system/status
```

Report write tests:

``` bash
docker compose --profile dynamic run --rm --no-deps \
  --entrypoint /bin/sh nmap \
  -c 'touch /reports/write-test && rm /reports/write-test'

docker compose --profile dynamic run --rm --no-deps \
  --entrypoint /bin/sh zap \
  -c 'touch /zap/wrk/write-test && rm /zap/wrk/write-test'
```

Resource usage:

``` bash
docker stats --no-stream
```

The environment has already passed the executable checks for Trivy,
Gitleaks, Semgrep, SonarScanner CLI, ZAP and Nmap. PostgreSQL and
SonarQube readiness have been confirmed, and ZAP/Nmap report-directory
write tests passed after correcting host ownership. An actual
SonarScanner analysis submission and full end-to-end project scan remain
separate integration/assessment steps.

## 10. Reproducibility and version policy

Some image tags are mutable: - `ghcr.io/zaproxy/zaproxy:stable` -
`postgres:17-alpine` - `debian:bookworm-slim`

The Nmap Dockerfile also installs the Debian repository’s package
version rather than pinning an exact package version.

Before the formal experiment:

1.  Record each image’s repository digest.
2.  Pin images by digest where practical.
3.  Pin the Nmap base image digest and Debian package version.
4.  Record exact scanner version output.
5.  Record vulnerability database and ruleset update state where
    available.
6.  Save the full command line and scanner configuration for each run.
7.  Keep raw reports and derived/normalised reports separately.

Do not silently update scanners or rulesets during a comparative
experiment. Record any update as a new toolchain version.

## 11. Official documentation

- [Trivy documentation](https://trivy.dev/latest/)
- [Trivy filesystem
  scanning](https://trivy.dev/docs/latest/target/filesystem/)
- [Trivy SBOM
  generation](https://trivy.dev/docs/latest/docs/supply-chain/sbom/)
- [Gitleaks repository and usage](https://github.com/gitleaks/gitleaks)
- [Semgrep documentation](https://semgrep.dev/docs/)
- [SonarQube Server
  documentation](https://docs.sonarsource.com/sonarqube-server/)
- [SonarScanner CLI
  documentation](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/scanners/sonarscanner)
- [OWASP ZAP Docker documentation](https://www.zaproxy.org/docs/docker/)
- [ZAP Baseline
  Scan](https://www.zaproxy.org/docs/docker/baseline-scan/)
- [Nmap documentation](https://nmap.org/docs.html)
- [CodeQL CLI
  documentation](https://docs.github.com/en/code-security/codeql-cli)
- [Syft and Grype documentation](https://oss.anchore.com/docs/)

## 12. Current scope and next phase

This README documents the tools currently present in Compose. It does
not add CodeQL, Grype, Syft, TruffleHog, Betterleaks, Nuclei, DefectDojo
or a research orchestrator to the current Compose file.

After infrastructure verification and configuration freeze, the next
phase is to select an open-source project, clone it into `workspace/`,
record its exact commit SHA, identify its build/run procedure, and
define functional and security assessment tasks.

**Do not treat a project scan as part of the baseline until the project,
commit, scan configuration and run manifest have been recorded.**
