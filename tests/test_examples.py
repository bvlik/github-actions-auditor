"""Integration test: the shipped example workflows behave as documented."""
from pathlib import Path

import yaml

from ghaaudit.rules import ALL_RULES, audit

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load(name):
    with (EXAMPLES / name).open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_insecure_example_triggers_every_rule():
    findings = audit(_load("insecure.yml"))
    fired = {f.rule_id for f in findings}
    expected = {r.id for r in ALL_RULES}
    assert fired == expected, f"missing {expected - fired}, extra {fired - expected}"


def test_secure_example_is_clean():
    assert audit(_load("secure.yml")) == []
