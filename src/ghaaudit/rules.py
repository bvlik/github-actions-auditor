"""Pure security rules over a *parsed* GitHub Actions workflow (a ``dict``).

Nothing here reads files or runs anything - every rule takes the already-parsed
workflow mapping and returns ``Finding``s, so the whole rule set is unit-testable
with plain dicts. The CLI layer handles YAML loading.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator

from .models import Finding, Severity

# A full git commit SHA (what an action ref *should* be pinned to).
_SHA = re.compile(r"^[0-9a-f]{40}$")

# Expression contexts an attacker controls; interpolating them into `run:` is a
# script-injection sink. (https://securitylab.github.com/research/github-actions-untrusted-input/)
_UNTRUSTED_CONTEXTS = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.commits",
    "github.event.head_commit.message",
    "github.head_ref",
)


# --- workflow helpers -------------------------------------------------------

def get_on(workflow: dict) -> object:
    """Return the workflow's ``on:`` value.

    YAML 1.1 parses the bare key ``on`` as the boolean ``True``, so a workflow
    loaded by PyYAML has its triggers under the key ``True``, not ``"on"``. We
    look up both - a real gotcha that trips up naive linters.
    """
    if "on" in workflow:
        return workflow["on"]
    return workflow.get(True)


def triggers(workflow: dict) -> set[str]:
    """The set of event names this workflow triggers on."""
    on = get_on(workflow)
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(e) for e in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _jobs(workflow: dict) -> Iterator[tuple[str, dict]]:
    jobs = workflow.get("jobs")
    if isinstance(jobs, dict):
        for name, job in jobs.items():
            if isinstance(job, dict):
                yield str(name), job


def iter_steps(workflow: dict) -> Iterator[tuple[str, dict]]:
    """Yield ``(job_name, step)`` for every step in every job."""
    for name, job in _jobs(workflow):
        steps = job.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict):
                    yield name, step


def _has_any_permissions(workflow: dict) -> bool:
    if "permissions" in workflow:
        return True
    return any("permissions" in job for _, job in _jobs(workflow))


# --- rules ------------------------------------------------------------------

def rule_pull_request_target(workflow: dict) -> list[Finding]:
    if "pull_request_target" in triggers(workflow):
        return [Finding(
            "GHA001", Severity.HIGH,
            "uses 'pull_request_target': it runs with repository secrets and a "
            "write token while handling fork PRs - never check out and build "
            "untrusted PR code in this context.",
        )]
    return []


def rule_unpinned_action(workflow: dict) -> list[Finding]:
    out: list[Finding] = []
    for job, step in iter_steps(workflow):
        uses = step.get("uses")
        if not isinstance(uses, str) or uses.startswith(("./", "docker://")) or "@" not in uses:
            continue
        ref = uses.split("@", 1)[1]
        if not _SHA.match(ref):
            out.append(Finding(
                "GHA002", Severity.MEDIUM,
                f"action '{uses}' is pinned to a tag/branch, not a full commit "
                "SHA - a moved tag can ship malicious code (supply chain).",
                job,
            ))
    return out


def rule_script_injection(workflow: dict) -> list[Finding]:
    out: list[Finding] = []
    for job, step in iter_steps(workflow):
        run = step.get("run")
        if not isinstance(run, str):
            continue
        for ctx in _UNTRUSTED_CONTEXTS:
            if ctx in run:
                out.append(Finding(
                    "GHA003", Severity.HIGH,
                    f"untrusted context '{ctx}' is interpolated into a run step - "
                    "script injection; pass it through an env var instead.",
                    job,
                ))
                break
    return out


def rule_permissions(workflow: dict) -> list[Finding]:
    perms = workflow.get("permissions")
    if perms == "write-all":
        return [Finding(
            "GHA004", Severity.HIGH,
            "permissions: write-all grants the GITHUB_TOKEN full write scope - "
            "set least-privilege permissions instead.",
        )]
    if not _has_any_permissions(workflow):
        return [Finding(
            "GHA004", Severity.MEDIUM,
            "no 'permissions' block: the GITHUB_TOKEN falls back to broad default "
            "scopes - declare least-privilege permissions (e.g. contents: read).",
        )]
    return []


def rule_secrets_in_pr_target(workflow: dict) -> list[Finding]:
    if "pull_request_target" not in triggers(workflow):
        return []
    for job, step in iter_steps(workflow):
        for field in ("run", "with", "env"):
            if "secrets." in str(step.get(field, "")):
                return [Finding(
                    "GHA005", Severity.HIGH,
                    "secrets are referenced in a pull_request_target workflow - a "
                    "malicious fork PR can exfiltrate them.",
                    job,
                )]
    return []


def rule_curl_pipe_shell(workflow: dict) -> list[Finding]:
    out: list[Finding] = []
    for job, step in iter_steps(workflow):
        run = step.get("run")
        if not isinstance(run, str):
            continue
        low = run.lower()
        if ("curl" in low or "wget" in low) and any(p in low for p in ("| sh", "| bash", "|sh", "|bash")):
            out.append(Finding(
                "GHA006", Severity.MEDIUM,
                "downloads a script and pipes it straight to a shell "
                "(curl|bash) - pin a version and verify a checksum instead.",
                job,
            ))
    return out


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    max_severity: Severity
    func: Callable[[dict], list[Finding]]


ALL_RULES: tuple[Rule, ...] = (
    Rule("GHA001", "pull_request_target trigger", Severity.HIGH, rule_pull_request_target),
    Rule("GHA002", "action not pinned to a commit SHA", Severity.MEDIUM, rule_unpinned_action),
    Rule("GHA003", "script injection from untrusted input", Severity.HIGH, rule_script_injection),
    Rule("GHA004", "missing / overly broad permissions", Severity.HIGH, rule_permissions),
    Rule("GHA005", "secrets used in pull_request_target", Severity.HIGH, rule_secrets_in_pr_target),
    Rule("GHA006", "curl|bash in a run step", Severity.MEDIUM, rule_curl_pipe_shell),
)


def catalog() -> list[tuple[str, str, str]]:
    """``(id, severity, title)`` for every rule - for --list-rules."""
    return [(r.id, r.max_severity.name, r.title) for r in ALL_RULES]


def audit(workflow: object) -> list[Finding]:
    """Run every rule against a parsed workflow; returns findings (sorted)."""
    if not isinstance(workflow, dict):
        return []
    findings: list[Finding] = []
    for rule in ALL_RULES:
        findings.extend(rule.func(workflow))
    return sorted(findings, key=lambda f: (-f.severity, f.rule_id, f.location or ""))
