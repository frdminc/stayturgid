"""Regression tests for conftest's locale snapshot/restore guard.

AnsibleModule._check_locale() calls locale.setlocale(locale.LC_ALL, "") (or falls
back to "C" when run_command is mocked), which on non-UTF-8-mode interpreters
resets process LC_CTYPE to ASCII and breaks subsequent Path.read_text() calls
across the pytest session.
"""

from __future__ import annotations

import locale
import os
import sys

_CAPTURED: dict[str, str | None] = {}


def test_mutating_locale_and_lc_all_to_c_does_not_leak_step_1():
    _CAPTURED["lc_all_env"] = os.environ.get("LC_ALL")
    _CAPTURED["lc_ctype"] = locale.setlocale(locale.LC_CTYPE, None)
    _CAPTURED["encoding"] = locale.getpreferredencoding(False)

    os.environ["LC_ALL"] = "C"
    locale.setlocale(locale.LC_ALL, "C")

    assert os.environ["LC_ALL"] == "C"
    assert locale.setlocale(locale.LC_CTYPE, None) == "C"
    if not sys.flags.utf8_mode:
        assert locale.getpreferredencoding(False).upper() in {"ANSI_X3.4-1968", "ASCII", "US-ASCII"}


def test_mutating_locale_and_lc_all_to_c_does_not_leak_step_2():
    assert _CAPTURED, "step 1 must run before step 2"
    assert os.environ.get("LC_ALL") == _CAPTURED["lc_all_env"]
    assert locale.setlocale(locale.LC_CTYPE, None) == _CAPTURED["lc_ctype"]
    assert locale.getpreferredencoding(False) == _CAPTURED["encoding"]
    orig_enc = _CAPTURED["encoding"]
    if (
        not sys.flags.utf8_mode
        and orig_enc is not None
        and orig_enc.upper() not in {"ANSI_X3.4-1968", "ASCII", "US-ASCII"}
    ):
        assert locale.getpreferredencoding(False).upper() not in {"ANSI_X3.4-1968", "ASCII", "US-ASCII"}
