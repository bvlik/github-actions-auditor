# Contributing

Thanks for your interest in `github-actions-auditor`.

## Design

- **Static only.** The tool parses workflow YAML and never executes anything.
- **Pure rules.** Every rule in `rules.py` takes a parsed workflow `dict` and
  returns `Finding`s - no I/O. The CLI is the only layer that reads files. This
  means rules are unit-tested with plain dicts (`tests/test_rules.py`), and the
  shipped `examples/` are covered by an integration test.
- **Mind the `on:` gotcha.** PyYAML parses the bare key `on` as the boolean
  `True`, so triggers live under the key `True`. Use `get_on()` / `triggers()`,
  never `workflow["on"]`.
- **ASCII output** (`[HIGH]`/`[MED ]`/`[LOW ]`): safe on a Windows cp1252 console.

## Adding a rule

1. Write a pure `rule_xxx(workflow: dict) -> list[Finding]`.
2. Append a `Rule(...)` to `ALL_RULES`.
3. Add it to `examples/insecure.yml` (the integration test asserts every rule
   fires there) and keep `examples/secure.yml` clean.
4. Add focused unit tests.

## Dev

```bash
PYTHONPATH=src pytest -q
ruff check .
```

CI runs ruff, bandit, compileall, pytest and a self-audit of the secure example.
