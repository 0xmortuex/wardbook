# Contributing to wardbook

## Running the tests

From the repository root, with Python 3.11 or newer:

    python -B -m unittest discover -s tests

CI runs the same command on Windows and Linux. Tests that need Windows are skipped on Linux with `skipUnless`; do not remove those markers.

## Rules

1. **Zero dependencies.** wardbook uses the Python standard library only. Do not add a package to `pyproject.toml`, and do not vendor one. Tools wardbook runs as separate programs are listed in `THIRD_PARTY.md`; none is bundled.
2. **Code that changes machine settings needs a test and a rollback.** Any change to registry values, services, policies, firewall rules, scheduled tasks or files outside wardbook's own folders must have (a) a test that exercises it without touching a real machine and (b) a rollback that restores the recorded previous state.
3. **Every claim about Windows behaviour needs a Microsoft documentation link** in the code comment, design document or pull request. If no documentation exists, say that the behaviour is observed and unverified.
4. **Collect nothing from event payloads beyond the documented fields.** If a new field is needed, document it first, with the reason.
5. **No private details.** Do not commit real computer names, account names, user-profile paths, e-mail addresses, IP addresses of real networks, or links to private sessions. Use placeholders such as `<drive>:\Users\<name>` and addresses from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
6. Keep changes small and focused, and explain the reason in the pull request.

## Public export check

`tools/make_public_export.py` and `tests/test_public_export.py` check the files meant for publication for private details. If that test fails, fix the named file and line; do not weaken the check.
