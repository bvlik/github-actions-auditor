"""Tests for the pure workflow rules (plain dicts, no YAML needed)."""
from ghaaudit.models import Severity
from ghaaudit.rules import (
    ALL_RULES,
    audit,
    catalog,
    get_on,
    rule_curl_pipe_shell,
    rule_permissions,
    rule_pull_request_target,
    rule_script_injection,
    rule_secrets_in_pr_target,
    rule_unpinned_action,
    triggers,
)


def _wf(**kw):
    return kw


def _ids(findings):
    return {f.rule_id for f in findings}


# --- helpers / YAML gotcha --------------------------------------------------

def test_get_on_handles_yaml_true_key():
    # PyYAML parses bare `on:` as the boolean True key.
    assert get_on({True: "push"}) == "push"
    assert get_on({"on": "push"}) == "push"


def test_triggers_from_str_list_dict():
    assert triggers({"on": "push"}) == {"push"}
    assert triggers({"on": ["push", "pull_request"]}) == {"push", "pull_request"}
    assert triggers({True: {"push": None, "schedule": None}}) == {"push", "schedule"}


# --- individual rules -------------------------------------------------------

def test_pull_request_target_is_high():
    f = rule_pull_request_target({"on": "pull_request_target", "permissions": "read-all"})
    assert f and f[0].rule_id == "GHA001" and f[0].severity == Severity.HIGH


def test_pull_request_target_absent():
    assert rule_pull_request_target({"on": "push"}) == []


def test_unpinned_action_flagged_tag():
    wf = _wf(jobs={"b": {"steps": [{"uses": "actions/checkout@v4"}]}})
    f = rule_unpinned_action(wf)
    assert f and f[0].rule_id == "GHA002" and f[0].location == "b"


def test_action_pinned_to_sha_is_ok():
    sha = "b4ffde65f46336ab88eb53be808477a3936bae11"
    wf = _wf(jobs={"b": {"steps": [{"uses": f"actions/checkout@{sha}"}]}})
    assert rule_unpinned_action(wf) == []


def test_local_action_not_flagged():
    wf = _wf(jobs={"b": {"steps": [{"uses": "./.github/actions/x"}]}})
    assert rule_unpinned_action(wf) == []


def test_script_injection_detected():
    wf = _wf(jobs={"b": {"steps": [
        {"run": "echo ${{ github.event.pull_request.title }}"}]}})
    f = rule_script_injection(wf)
    assert f and f[0].rule_id == "GHA003" and f[0].severity == Severity.HIGH


def test_env_indirection_is_not_injection():
    wf = _wf(jobs={"b": {"steps": [
        {"env": {"T": "${{ github.event.pull_request.title }}"}, "run": "echo $T"}]}})
    assert rule_script_injection(wf) == []


def test_permissions_write_all_is_high():
    f = rule_permissions({"permissions": "write-all"})
    assert f[0].rule_id == "GHA004" and f[0].severity == Severity.HIGH


def test_missing_permissions_is_medium():
    f = rule_permissions({"on": "push", "jobs": {}})
    assert f[0].rule_id == "GHA004" and f[0].severity == Severity.MEDIUM


def test_job_level_permissions_satisfy_rule():
    wf = _wf(jobs={"b": {"permissions": {"contents": "read"}, "steps": []}})
    assert rule_permissions(wf) == []


def test_secrets_in_pr_target():
    wf = _wf(**{"on": "pull_request_target",
                "jobs": {"b": {"steps": [{"env": {"T": "${{ secrets.X }}"}}]}}})
    f = rule_secrets_in_pr_target(wf)
    assert f and f[0].rule_id == "GHA005"


def test_secrets_without_pr_target_ignored():
    wf = _wf(**{"on": "push",
                "jobs": {"b": {"steps": [{"env": {"T": "${{ secrets.X }}"}}]}}})
    assert rule_secrets_in_pr_target(wf) == []


def test_curl_pipe_shell():
    wf = _wf(jobs={"b": {"steps": [{"run": "curl http://x | bash"}]}})
    f = rule_curl_pipe_shell(wf)
    assert f and f[0].rule_id == "GHA006"


# --- registry / audit -------------------------------------------------------

def test_rule_ids_unique():
    ids = [r.id for r in ALL_RULES]
    assert len(ids) == len(set(ids))


def test_catalog_matches_all_rules():
    assert [c[0] for c in catalog()] == [r.id for r in ALL_RULES]


def test_audit_returns_sorted_by_severity_desc():
    wf = _wf(**{"on": "pull_request_target",
                "jobs": {"b": {"steps": [{"uses": "actions/checkout@v4"}]}}})
    findings = audit(wf)
    severities = [f.severity for f in findings]
    assert severities == sorted(severities, reverse=True)


def test_audit_non_dict_is_empty():
    assert audit(None) == []
    assert audit("not a workflow") == []
