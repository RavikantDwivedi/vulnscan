# vulnscan

A small Python security scanner. It has no dependencies beyond the standard library (Python 3.9+).

It checks a codebase for:
- **Hardcoded secrets:** AWS keys, private keys, GitHub and Slack tokens, JWTs, passwords. Secrets are masked in the output.
- **Insecure Python code** (found by walking the syntax tree with `ast`): `eval`/`exec`, `shell=True`, `os.system`, `pickle` and unsafe `yaml.load`, SQL built with string formatting, `verify=False`, MD5/SHA1, `debug=True`. Each finding has a CWE ID.
- **Vulnerable dependencies:** pinned `requirements*.txt` entries are checked against the [OSV.dev](https://osv.dev) database.

## Screenshots
HTML report, with major findings highlighted at the top:

![HTML report](docs/report.png)

Console output:

![Console output](docs/console.png)

## Usage
```
python -m vulnscan <path> [--html report.html] [--json report.json] [--fail-on HIGH] [--offline]
```
- It prints the findings to the console and can also write an HTML and/or JSON report.
- Exit code: `1` if any finding is at or above `--fail-on` (default `HIGH`), so it can block a CI pipeline; `0` if not; `2` if the OSV lookup fails.
- `--offline` skips the network lookup.

Try it on the bundled vulnerable sample:
```
python -m vulnscan tests/fixtures/vuln_app --html report.html
```

## Tests
```
python -m unittest -v
```

## Limits
- Only `==`-pinned requirements are checked.
- OSV's batch API returns vulnerability IDs only, so dependency findings default to HIGH severity.
- The code rules are Python-only. Secrets are also checked in config files and in JS/TS.
