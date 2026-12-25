"""CLI invocation helpers for the functional tests.

Every functional test drives the real ``coresim_runner.py`` in a
subprocess, exactly the way an operator would run it, and asserts on
the exit code plus the human-readable summary lines the CLI prints.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
CLI_SCRIPT = os.path.join(REPO_ROOT, 'coresim_runner.py')


def run_cli(args, timeout=240):
    """Run ``coresim_runner.py`` with the given arguments.

    Returns the CompletedProcess. stdout/stderr are captured as text so
    tests can assert on the summary output. PYTHONPATH points at the
    repository parent (for ``coresimrunner.*`` imports) and at the repo
    root itself, mirroring the documented manual invocation.
    """
    env = os.environ.copy()
    parent = os.path.dirname(REPO_ROOT)
    extra = os.pathsep.join([parent, REPO_ROOT])
    env['PYTHONPATH'] = extra + (os.pathsep + env['PYTHONPATH']
                                 if env.get('PYTHONPATH') else '')
    return subprocess.run(
        [sys.executable, CLI_SCRIPT] + list(args),
        capture_output=True, text=True, timeout=timeout,
        env=env, cwd=REPO_ROOT)


class CliFailure(AssertionError):
    """The CLI exited non-zero or produced unexpected output.

    Carries the tail of the captured output so a failing test shows the
    actual CLI error instead of only an exit code.
    """

    def __init__(self, message, proc):
        tail = '\n'.join((proc.stdout or '').splitlines()[-25:])
        err = (proc.stderr or '').strip()
        super().__init__(f"{message}\n--- stdout tail ---\n{tail}"
                         + (f"\n--- stderr ---\n{err}" if err else ""))


def assert_exit_ok(proc, *must_contain, timeout_hint='', must_not_contain=()):
    """Assert a successful run and that key summary lines are present.

    Summary lines live in stdout (``print``) or stderr (loguru's default
    sink, depending on which module configured the logger), so both
    streams are searched. ``must_not_contain`` fragments (e.g. skipped
    round markers) must be absent from both streams.
    """
    if proc.returncode != 0:
        raise CliFailure(
            f"CLI exited {proc.returncode} (expected 0){timeout_hint}; "
            f"command: {' '.join(proc.args[2:])}", proc)
    out = (proc.stdout or '') + '\n' + (proc.stderr or '')
    missing = [frag for frag in must_contain if frag not in out]
    if missing:
        raise CliFailure(
            f"expected output fragment(s) missing: {missing}", proc)
    present = [frag for frag in must_not_contain if frag in out]
    if present:
        raise CliFailure(
            f"unexpected output fragment(s) present: {present}", proc)
