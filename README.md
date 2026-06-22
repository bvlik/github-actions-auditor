<div align="center">

# 🛠️ github-actions-auditor

**Catch insecure GitHub Actions workflows before they ship a supply-chain hole.**

Flags `pull_request_target` foot-guns, actions pinned to mutable tags instead of
commit SHAs, `${{ }}` script injection from untrusted input, overly broad
`GITHUB_TOKEN` permissions, secrets exposed to fork PRs, and `curl | bash` steps.

[![CI](https://github.com/bvlik/github-actions-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/bvlik/github-actions-auditor/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10+-0A1929?style=for-the-badge&logo=python&logoColor=12ABDB)
![Type](https://img.shields.io/badge/Type-DevSecOps-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)

</div>

> 🛡️ **Defensive / static.** Parses workflow YAML, never executes anything.

---

## Why

CI workflows run with a privileged token and your secrets, yet they're rarely
reviewed like production code. The classic mistakes are well known — this tool
encodes them as checks so they fail your pipeline instead of an attacker's report.

```mermaid
flowchart LR
    W[".github/workflows/*.yml"] --> P["parse YAML<br/>(cli.py)"]
    P --> R["6 pure rules<br/>(rules.py)"]
    R --> F["findings<br/>HIGH / MEDIUM"]
    F --> X["exit 1 on HIGH<br/>(CI gate)"]
```

## Install

```bash
git clone https://github.com/bvlik/github-actions-auditor
cd github-actions-auditor && pip install .
# or run straight from source:
PYTHONPATH=src python -m ghaaudit .github/workflows
```

## Use

```console
$ gha-audit examples/insecure.yml

examples/insecure.yml
  [HIGH] GHA001: uses 'pull_request_target': it runs with repository secrets ...
  [HIGH] GHA003 (build): untrusted context 'github.event.pull_request.title' ...
  [HIGH] GHA004: permissions: write-all grants the GITHUB_TOKEN full write scope ...
  [HIGH] GHA005 (build): secrets are referenced in a pull_request_target workflow ...
  [MED ] GHA002 (build): action 'actions/checkout@v4' is pinned to a tag/branch ...
  [MED ] GHA006 (build): downloads a script and pipes it straight to a shell ...
```

Audit a whole repo's workflows (the default path), list the rules, or emit JSON:

```bash
gha-audit                       # audits .github/workflows/
gha-audit --list-rules
gha-audit .github/workflows --json | jq '.[][].rule'
```

Drop it into your own pipeline:

```yaml
- run: pip install github-actions-auditor && gha-audit   # exit 1 on any HIGH
```

## Rules

| ID | Severity | Catches |
|----|----------|---------|
| `GHA001` | HIGH | `pull_request_target` trigger (secrets + write token on fork PRs) |
| `GHA002` | MEDIUM | action pinned to a tag/branch instead of a full commit SHA |
| `GHA003` | HIGH | untrusted `${{ github.event.* }}` interpolated into a `run:` step |
| `GHA004` | HIGH / MED | `permissions: write-all`, or no `permissions` block at all |
| `GHA005` | HIGH | secrets referenced in a `pull_request_target` workflow |
| `GHA006` | MEDIUM | `curl`/`wget` piped straight into a shell |

## The `on:` gotcha

PyYAML parses the bare key `on` as the boolean `True` (YAML 1.1), so a naively
loaded workflow has its triggers under the key `True`, not `"on"`. This auditor
handles both — see `get_on()` in `rules.py`. It's exactly the kind of thing that
makes hand-rolled grep checks miss `pull_request_target`.

## License

MIT — see [LICENSE](LICENSE).
