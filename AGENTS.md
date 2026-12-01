# Repository Guidelines

## Project Structure & Module Organization

`lshell` is a Python restricted shell supporting Python 3.10–3.14. Application code lives in `lshell/`; `cli.py` provides the console entry point. `lshell/engine/` implements parsing, normalization, authorization, and execution; `lshell/config/` handles policy resolution and diagnostics. Keep runtime execution and policy diagnostics on the same canonical authorization path (see `docs/engine-migration.md`).

Tests live in `test/`, with fixtures in `test/testfiles/` and example configurations in `test/samples/`. Default configuration and shell completion files are in `etc/`; the manual is `man/lshell.1`. Container, SSH, and distribution packaging helpers live in `docker/`, `ansible/`, `scripts/`, `debian/`, and `rpm/`.

## Build, Test, and Development Commands

Create a virtual environment, activate it, then install development dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . -r requirements.txt pytest pylint flake8 build
```

- `python -m build`: build source and wheel distributions.
- `lshell --config etc/lshell.conf`: run with an explicit configuration; adapt its paths for your environment.
- `python -m pytest`: run the test suite.
- `just test-lint-flake8`: run Pylint and Flake8 over `lshell` and `test`.
- `just test-ubuntu`: run Ubuntu container tests; Debian and Fedora equivalents are available.
- `just sample-ubuntu 01_baseline_allowlist.conf`: explore a sample configuration interactively.
- `just test-all`: run lint, distro tests, parser fuzzing, and SSH end-to-end checks; requires Docker Compose and Just.

## Coding Style & Naming Conventions

Use four-space indentation, snake_case functions/modules, PascalCase classes, and UPPER_CASE constants. Follow neighboring code and add concise docstrings. Use `.pylintrc` and `.flake8`; the latter configures a 120-character line limit with exceptions. Avoid introducing parallel authorization implementations.

## Testing Guidelines

Pytest runs unittest-style cases alongside Hypothesis property tests and pexpect interaction tests. Name files `test_*.py` and test methods `test_<behavior>`; use existing `_unit.py` and `_functional.py` patterns. Run focused checks with `python -m pytest test/test_engine_parser_unit.py`. Add regression coverage for policy, parser, path, or SSH changes, including denied actions and unintended side effects. No numeric coverage threshold is configured.

## Commit & Pull Request Guidelines

Recent commits commonly use `test:`, `build:`, `security:`, or scoped prefixes such as `test(security):`. Write concise, action-oriented subjects. PRs should describe behavior changes, link relevant issues, list validation commands/results, and update configuration examples or documentation when needed. Use `pre-release` for feature integration; `main` is stable. Report vulnerabilities privately as directed in `SECURITY.md`.
