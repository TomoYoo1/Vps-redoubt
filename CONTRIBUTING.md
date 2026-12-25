# Contributing to vps-redoubt

Thanks for considering a contribution! Bug reports, corrections to checks, better remediation text and new
read-only checks are all welcome.

## Ground rules

- **Read-only, always.** Checks may read files and run read-only probe commands. They must never edit system
  files, change service state or restart anything. The only write allowed in the whole tool is the report
  file the user requests with `-o`.
- **No runtime dependencies.** The tool must keep running on the Python standard library alone (Python 3.9+).
  No `pip install` is needed to use it.
- **Skip instead of guessing.** If a file or probe is unavailable, return `Status.SKIP` with a clear reason.
  A missing command, a permission error or an unparsable file is never evidence that a control is absent.
- **Be kind and specific in findings.** A finding should state what was observed and give a concrete fix. Do
  not include secrets (password hashes, private keys, tokens) in details.
- **Small, focused pull requests.** One check or one fix per PR is easiest to review.

## Development setup

You only need Python 3.9 or newer and Git. There are no test dependencies.

```bash
git clone https://github.com/TomoYoo1/vps-redoubt.git
cd vps-redoubt

# Run the suite without installing anything
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v

# Optional: install in editable mode to get the `vps-redoubt` command
python3 -m pip install -e .
```

CI runs the same suite on Ubuntu (Python 3.9–3.13), Windows and macOS (Python 3.12). Please make sure it
passes locally before opening a pull request.

## Adding a check

1. **Pick a module** under `src/vps_redoubt/checks/` (one file per category). Add the check function, where
   `ctx` is a `vps_redoubt.context.Context`:

   ```python
   def check_example(ctx: Context) -> CheckResult:
       text = ctx.read_text("/etc/example.conf")
       if text is None:
           return CheckResult(Status.SKIP, "/etc/example.conf not found.")
       if "insecure" in text:
           return CheckResult(Status.FAIL, "Found 'insecure' in /etc/example.conf.")
       return CheckResult(Status.PASS, "/etc/example.conf looks fine.")
   ```

2. **Register it** by appending a `Check(...)` to the module's `CHECKS` list with a stable, never-reused ID,
   a title phrased as the desired state, a category, a severity, a description, an actionable remediation
   and (optionally) references.

3. **Write tests** under `tests/`. Build a temporary fake root with `tests.helpers.write(root, "/path", "content")`
   and mock probes with `tests.helpers.make_runner({...})`, `tests.helpers.result(...)` and
   `tests.helpers.TreeContext` for injectable permission bits. Cover at least the pass, fail and skipped
   cases, plus any parsing edge cases.

4. **Update the docs**: add the check to the table in `README.md` and `README.zh-CN.md` and add a line to
   `CHANGELOG.md` under the unreleased section.

Parsers that can be separated from the check belong in `src/vps_redoubt/parsers.py` as pure functions over
strings so they are easy to test without files.

### Adding a probe

Probes must go through `ctx.run([...])`, never `subprocess` directly in a check. That keeps them read-only,
gives them a timeout, lets tests inject results, and makes them a no-op when auditing a fake root. If a probe
is missing or fails to run, return `SKIP`.

## Style

- Formatting follows the existing code: 4-space indentation, double-quoted strings in code, type hints on
  public functions, `from __future__ import annotations` at the top of modules.
- Comments explain *why*, not *what*. Keep functions small.
- Text output is intentionally ASCII-friendly so it renders in any Windows or Linux terminal; avoid emoji in
  CLI output.

## Commit and pull request messages

- Use short imperative subjects, for example `Add DOCKER-002 for Docker socket permissions`.
- Describe in the PR what changed, how you tested it, and whether it affects existing check IDs or report
  formats. Report format changes should be called out explicitly.

## AI-assisted contributions

AI-assisted code is welcome. If a contribution is largely AI-generated, please say so in the pull request
description, and make sure you have run the tests and can explain what the code does. Maintainers may ask
for additional tests or a smaller diff; the test suite and CI are the contract.

## Reporting bugs and requesting checks

- Use the issue templates: bug report, or new check / feature request.
- For security vulnerabilities in the tool itself, follow [SECURITY.md](SECURITY.md) and do not open a
  public issue.
- For a wrong audit result, include the check ID, the relevant lines of the inspected file (with secrets
  removed) and the output of `vps-redoubt audit --format json` for that check if convenient.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
