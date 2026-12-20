"""Unit tests for control/lib/ui_clearance.py."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "control", "lib")
)
import ui_clearance as uc

PINNED_STACK = """
RootTask id=42 bounds=[800,1600][1080,1900] displayId=0 userId=0
 configuration={... mWindowingMode=pinned ...}
  taskId=99: com.google.android.youtube/com.google.android.youtube.WatchActivity bounds=[800,1600][1080,1900] userId=0 visible=true
"""

ACTIVITY_PIP = """
  * Task{bf9d17d #1343 type=standard A=10291:com.google.android.youtube U=0 visible=true visibleRequested=true mode=pinned translucent=false sz=1}
    packageName=com.google.android.youtube
      mLastReportedMultiWindowMode=true mLastReportedPictureInPictureMode=true
  rootPinnedTask=Task=1343
"""

SAMSUNG_STACK = """
RootTask id=1343 bounds=[248,146][1038,590] displayId=0 userId=0
 configuration={... mWindowingMode=pinned ...}
  taskId=1343: com.google.android.youtube/com.google.android.youtube.app.honeycomb.Shell$HomeActivity bounds=[248,146][1038,590] userId=0 visible=true
"""


def test_samsung_youtube_pip_packages():
    pkgs = uc.pip_packages(ACTIVITY_PIP, SAMSUNG_STACK, "pip_input_consumer PipMenuView")
    assert pkgs == {"com.google.android.youtube"}


def test_pinned_stack_targets_fallback():
    targets = uc.pinned_stack_targets(ACTIVITY_PIP, "")
    assert targets == [(1343, "com.google.android.youtube")]


def test_parse_pinned_stacks():
    stacks = uc.parse_pinned_stacks(PINNED_STACK)
    assert stacks == [(42, "com.google.android.youtube")]


def test_pip_obstruction_detected_from_stack():
    assert uc.pip_obstruction_detected("", PINNED_STACK, "")


def test_pip_obstruction_detected_from_activity():
    assert uc.pip_obstruction_detected(ACTIVITY_PIP, "", "pip_input_consumer")


def test_pip_packages_excludes_protected():
    pkgs = uc.pip_packages(ACTIVITY_PIP, SAMSUNG_STACK, "")
    assert "com.google.android.youtube" in pkgs
    assert "org.lichess.mobileV2" not in pkgs
    assert "keyb" not in pkgs


def test_parse_services_skips_null_tokens():
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "control" / "lib"))
    import a11y_services as a11y

    assert a11y.parse_services("null:com.example.app/.ExampleService") == ["com.example.app/.ExampleService"]


def test_pip_obstruction_negative():
    stack = """
RootTask id=1 bounds=[0,0][1080,2340] displayId=0
 configuration={... mWindowingMode=fullscreen ...}
  taskId=2: com.example.browser/.MainActivity bounds=[0,0][1080,2340]
"""
    assert not uc.pip_obstruction_detected("", stack, "")


def test_validate_serial_accepts_valid_targets():
    for serial in (
        "R5CX12345AB",
        "localhost:5555",
        "100.64.0.10:5555",
        "emulator-5554",
        "adb-R5CX12345AB-xyz._adb-tls-connect._tcp",
        "a" * 256,
    ):
        assert uc._validate_serial(serial) == serial


def test_invalid_serial_rejected_before_shell_calls():
    calls = []

    def shell(serial, *args):
        calls.append((serial, args))
        return 0, ""

    bad_serials = [
        "",
        "a" * 257,
        "-e",
        "-s",
        "abc\x00def",
        "abc def",
        "abc\ndef",
        "abc\tdef",
        "abc\u00a0def",
        "abc;id",
        "abc|sh",
        "abc$(id)",
        "abc`id`",
        "abc&id",
        "abc>out",
        "abc<in",
        "abc'q",
        'abc"q',
        "abc\u200bdef",
        "abc\u202edef",
        "abc\x07def",
        "abc\ud800def",
        "abc\u2028def",
        "abc\u2029def",
        "abc/def",
        None,
        123,
    ]
    for bad in bad_serials:
        with pytest.raises(ValueError, match="invalid adb serial"):
            uc.clear_ui_obstructions(bad, shell)
        with pytest.raises(ValueError, match="invalid adb serial"):
            uc._try_ui_close_pip(bad, shell)
    assert calls == []


def test_package_allowlist_and_dump_injection_rejected():
    for good in ("com.google.android.youtube", "org.lichess.mobileV2", "a.b_1"):
        assert uc._is_valid_package(good)
    overlong = "com." + "a" * 125
    for bad in (
        "",
        overlong,
        "-com.example.app",
        "com",
        "com.",
        "com..app",
        "com.example.app;id",
        "com.example.app\x00",
        "com.example.app name",
        "com.example.$(id)",
        "1com.example.app",
        None,
        123,
    ):
        assert not uc._is_valid_package(bad)

    bad_stack = """
RootTask id=42
 mWindowingMode=pinned
  taskId=99: com.evil;id/WatchActivity
"""
    assert uc.parse_pinned_stacks(bad_stack) == []

    bad_activity = """
  * Task{abc #7 type=standard A=10291:com.evil;id mode=pinned}
    packageName=com.evil$(whoami)
    packageName=com.%s
""" % ("x" * 130)
    assert uc._packages_from_pinned_activity_tasks(bad_activity) == set()

    bad_window = "PipMenuView package=com.evil;id package=com.example.valid\n"
    assert uc._packages_from_pip_windows(bad_window) == {"com.example.valid"}


def test_stack_id_bounds_block_huge_int_and_bool():
    huge = "9" * 4500
    stack_zero = "RootTask id=0\n mWindowingMode=pinned\n  taskId=1: com.example.app/Act\n"
    stack_eleven = "RootTask id=12345678901\n mWindowingMode=pinned\n  taskId=1: com.example.app/Act\n"
    stack_huge = f"RootTask id={huge}\n mWindowingMode=pinned\n  taskId=1: com.example.app/Act\n"
    assert uc.parse_pinned_stacks(stack_zero) == []
    assert uc.parse_pinned_stacks(stack_eleven) == []
    assert uc.parse_pinned_stacks(stack_huge) == []
    assert uc.pinned_stack_targets(f"rootPinnedTask=Task={huge}", "") == []
    assert uc.pinned_stack_targets("rootPinnedTask=Task=0", "") == []
    assert uc.pinned_stack_targets("rootPinnedTask=Task=12345678901", "") == []

    assert uc._validate_stack_id(1) == 1
    assert uc._validate_stack_id(9_999_999_999) == 9_999_999_999
    for bad in (True, False, 0, -1, 10**10, "42", 42.0, None):
        assert uc._validate_stack_id(bad) is None


def test_bounded_dump_parsing_and_non_str_inputs():
    for bad in (None, 123, b"mode=pinned", ["mode=pinned"]):
        assert uc.parse_pinned_stacks(bad) == []
        assert uc.pinned_stack_targets(bad, bad) == []
        assert uc.pip_packages(bad, bad, bad) == set()
        assert uc.pip_obstruction_detected(bad, bad, bad) is False
        assert uc._has_small_floating_window(bad, (1080, 2400)) is False
        assert uc._parse_screen_size(bad) == (1080, 2400)

    padding = " " * (uc._MAX_DUMP_CHARS + 64)
    assert uc.pip_obstruction_detected(padding + "mode=pinned", "", "") is False
    assert uc.parse_pinned_stacks(padding + PINNED_STACK) == []

    dup_stack = (PINNED_STACK + "\n") * 5
    assert uc.parse_pinned_stacks(dup_stack) == [(42, "com.google.android.youtube")]


def test_wm_size_and_window_bounds_safe_integer_conversion():
    huge = "9" * 4500
    assert uc._parse_screen_size("Physical size: 1200x1920\r\nOverride size: 800x1280\r\n") == (1200, 1920)
    for bad in (
        f"Physical size: {huge}x2400",
        "Physical size: 0x2400",
        "Physical size: 1080x0",
        "Physical size: 1080x1000000",
        "Physical size: -1080x2400",
        "Physical size: 1080x2400abc",
    ):
        assert uc._parse_screen_size(bad) == (1080, 2400)

    bad_frame_dump = (
        f"mViewVisibility=0x0 isReadyForDisplay()=true package=com.example.app "
        f"frame=[0,0][{huge},500]\n"
        "mViewVisibility=0x0 isReadyForDisplay()=true package=com.example.app "
        "frame=[500,500][200,200]\n"
        "mViewVisibility=0x0 isReadyForDisplay()=true package=com.example.app "
        "frame=[0,0][1000000,500]\n"
    )
    assert uc._has_small_floating_window(bad_frame_dump, (1080, 2400)) is False

    for bad_size in ((True, 2400), (1080, False), (0, 2400), (-1, 2400), (10**6, 2400), [1080, 2400], (1080,)):
        assert uc._validate_screen_size(bad_size) is None
        assert uc.pip_obstruction_detected("", "", bad_frame_dump, screen_size=bad_size) is False

    good_frame_dump = "mViewVisibility=0x0 isReadyForDisplay()=true package=com.example.app frame=[100,100][500,500]\n"
    assert uc._has_small_floating_window(good_frame_dump, (1080, 2400)) is True
    bad_pkg_frame_dump = "mViewVisibility=0x0 isReadyForDisplay()=true package=com.evil;id frame=[100,100][500,500]\n"
    assert uc._has_small_floating_window(bad_pkg_frame_dump, (1080, 2400)) is False


def test_try_ui_close_pip_validates_xml_coords_and_cleans_up(monkeypatch):
    monkeypatch.setattr(uc.time, "sleep", lambda _s: None)
    valid_xml = '<hierarchy><node text="Close" bounds="[100,200][300,400]" /></hierarchy>'

    def make_shell(cat_result, *, dump_rc=0, tap_rc=0):
        calls = []

        def shell(serial, *args):
            calls.append(args)
            if args[:2] == ("uiautomator", "dump"):
                return dump_rc, ""
            if args[:1] == ("cat",):
                return cat_result
            if args[:2] == ("input", "tap"):
                return tap_rc, ""
            return 0, ""

        return shell, calls

    # Valid flow: unique path, tap executed, rm -f executed on the exact same path.
    shell, calls = make_shell((0, valid_xml))
    assert uc._try_ui_close_pip("localhost:5555", shell, screen_size=(1080, 2400)) is True
    dump_path = calls[0][2]
    assert dump_path.startswith("/sdcard/stayturgid_ui_clearance_")
    assert dump_path != "/sdcard/stayturgid_ui_clearance.xml"
    assert calls[1] == ("cat", dump_path)
    assert calls[2] == ("input", "tap", "200", "300")
    assert calls[-1] == ("rm", "-f", dump_path)

    # Tap non-zero rc returns False and still cleans up.
    shell, calls = make_shell((0, valid_xml), tap_rc=1)
    assert uc._try_ui_close_pip("localhost:5555", shell, screen_size=(1080, 2400)) is False
    assert calls[-1][0] == "rm"

    # Malformed XML, DTD/ENTITY, non-str, oversized XML, and dump/cat failures all fail safely with cleanup.
    for bad_cat in (
        (1, valid_xml),
        (0, None),
        (0, b"<hierarchy/>"),
        (0, "<hierarchy><unclosed>"),
        (0, '<!DOCTYPE foo [<!ENTITY x "y">]><hierarchy/>'),
        (0, "x" * (uc._MAX_DUMP_CHARS + 1)),
        (0, f'<hierarchy><node text="Close" bounds="[0,0][{"9" * 4500},100]" /></hierarchy>'),
        "bad-shape",
        (True, valid_xml),
    ):
        shell, calls = make_shell(bad_cat)
        assert uc._try_ui_close_pip("localhost:5555", shell, screen_size=(1080, 2400)) is False
        assert not any(c[:2] == ("input", "tap") for c in calls)
        assert calls[-1][0] == "rm"

    # Invalid coordinates returned from XML parser are never tapped.
    for bad_point in ((-1, 10), (1081, 10), (10, -1), (10, 2401), (True, 10), (10, False), (10.0, 20), (10,)):
        monkeypatch.setattr(uc, "parse_text_center", lambda _x, _l, p=bad_point: p)
        monkeypatch.setattr(uc, "parse_content_desc_center", lambda _x, _l: None)
        shell, calls = make_shell((0, valid_xml))
        assert uc._try_ui_close_pip("localhost:5555", shell, screen_size=(1080, 2400)) is False
        assert not any(c[:2] == ("input", "tap") for c in calls)
        assert calls[-1][0] == "rm"

    # Exact screen boundaries (0, 0) and (w, h) are permitted.
    for boundary in ((0, 0), (1080, 2400)):
        monkeypatch.setattr(uc, "parse_text_center", lambda _x, _l, p=boundary: p)
        shell, calls = make_shell((0, valid_xml))
        assert uc._try_ui_close_pip("localhost:5555", shell, screen_size=(1080, 2400)) is True
        assert ("input", "tap", str(boundary[0]), str(boundary[1])) in calls

    # Invalid screen_size aborts without dumping or tapping.
    shell, calls = make_shell((0, valid_xml))
    assert uc._try_ui_close_pip("localhost:5555", shell, screen_size=(True, 2400)) is False
    assert calls == []


def test_clear_ui_obstructions_guards_actions_and_rc(monkeypatch):
    monkeypatch.setattr(uc.time, "sleep", lambda _s: None)
    monkeypatch.setattr(
        uc,
        "pinned_stack_targets",
        lambda _a, _s: [
            (True, "com.example.app"),
            (0, "com.example.app"),
            (-5, "com.example.app"),
            (10**10, "com.example.app"),
            ("1;id", "com.example.app"),
            (42, "com.evil;id"),
        ],
    )
    monkeypatch.setattr(
        uc,
        "_packages_from_pinned_activity_tasks",
        lambda _a: {"-f", "com.evil;id", "com.termux", "com.example.bad\x00", "com.example.ok"},
    )
    monkeypatch.setattr(uc, "_try_ui_close_pip", lambda *_a, **_k: False)

    calls = []
    seen_dumps = {"n": 0}

    def shell(_serial, *args):
        calls.append(args)
        if args == ("wm", "size"):
            return 0, "Physical size: 1080x2400"
        if args == ("dumpsys", "activity", "activities"):
            seen_dumps["n"] += 1
            return 0, ACTIVITY_PIP
        if args == ("cmd", "activity", "stack", "list"):
            return 0, ""
        if args == ("dumpsys", "window", "windows"):
            return 0, ""
        return 0, ""

    actions = uc.clear_ui_obstructions("localhost:5555", shell)
    remove_calls = [c for c in calls if c[:4] == ("cmd", "activity", "stack", "remove")]
    kill_calls = [c for c in calls if c[:2] == ("am", "kill")]
    assert remove_calls == [("cmd", "activity", "stack", "remove", "42")] * 3
    assert kill_calls == [("am", "kill", "com.example.ok")] * 3
    assert (
        actions
        == [
            "pinned-stack-remove:unknown#42",
            "am-kill-pip:com.example.ok",
        ]
        * 3
    )
    assert all(len(label) <= 192 for label in actions)

    # Non-zero rc dumps with PiP markers must not trigger actions.
    err_calls = []

    def err_shell(_serial, *args):
        err_calls.append(args)
        if args == ("wm", "size"):
            return 1, "Physical size: 9999999x1"
        if args == ("dumpsys", "activity", "activities"):
            return 1, ACTIVITY_PIP
        if args == ("cmd", "activity", "stack", "list"):
            return 0, ""
        if args == ("dumpsys", "window", "windows"):
            return 1, "PipMenuView"
        return 0, ""

    assert uc.clear_ui_obstructions("localhost:5555", err_shell) == []
    assert not any(c[:2] == ("am", "kill") for c in err_calls)

    # Malformed shell return shapes fail closed.
    assert uc.clear_ui_obstructions("localhost:5555", lambda *_a: None) == []
    assert uc.clear_ui_obstructions("localhost:5555", lambda *_a: (True, ACTIVITY_PIP)) == []


def test_action_bounds(monkeypatch):
    monkeypatch.setattr(uc.time, "sleep", lambda _s: None)
    monkeypatch.setattr(
        uc,
        "pinned_stack_targets",
        lambda _a, _s: [(i, f"com.example.p{i}") for i in range(1, 40)],
    )
    monkeypatch.setattr(
        uc,
        "_packages_from_pinned_activity_tasks",
        lambda _a: {f"com.example.k{i:02d}" for i in range(30)},
    )
    monkeypatch.setattr(uc, "_try_ui_close_pip", lambda *_a, **_k: False)

    calls = []

    def shell(_serial, *args):
        calls.append(args)
        if args == ("wm", "size"):
            return 0, "Physical size: 1080x2400"
        if args == ("dumpsys", "activity", "activities"):
            return 0, ACTIVITY_PIP
        return 0, ""

    actions = uc.clear_ui_obstructions("localhost:5555", shell)
    assert len(actions) == uc._MAX_ACTIONS
    assert sum(1 for c in calls if c[:4] == ("cmd", "activity", "stack", "remove")) == uc._MAX_TARGETS_PER_ATTEMPT * 3
    assert sum(1 for c in calls if c[:2] == ("am", "kill")) == uc._MAX_TARGETS_PER_ATTEMPT * 3


def test_try_ui_close_pip_content_desc_fallback(monkeypatch):
    monkeypatch.setattr(uc.time, "sleep", lambda _s: None)
    desc_xml = '<hierarchy><node content-desc="Dismiss" bounds="[20,40][60,80]" /></hierarchy>'
    tap_calls = []

    def desc_shell(_serial, *args):
        tap_calls.append(args)
        if args[:1] == ("cat",):
            return 0, desc_xml
        return 0, ""

    assert uc._try_ui_close_pip("localhost:5555", desc_shell, screen_size=(1080, 2400)) is True
    assert ("input", "tap", "40", "60") in tap_calls
    assert tap_calls[-1][0] == "rm"


def test_validate_serial_ipv6_and_delimiter_guards():
    for serial in (
        "[::1]:5555",
        "[2001:db8::1]:5555",
        "[::1]:1",
        "[::1]:65535",
        "[::ffff:192.0.2.1]:5555",
    ):
        assert uc._validate_serial(serial) == serial

    calls = []

    def shell(serial, *args):
        calls.append((serial, args))
        return 0, ""

    bad_targets = (
        "[::1]",
        "[::1]:",
        "[::1]:0",
        "[::1]:05555",
        "[::1]:65536",
        "[::1]:99999",
        "[::1]:abc",
        "[fe80::1%eth0]:5555",
        "[fe80::1%25eth0]:5555",
        "[not-ipv6]:5555",
        "[192.0.2.1]:5555",
        "[]:5555",
        "[[::1]]:5555",
        "[::1]:5555;id",
        "[::1]:5555extra",
        "abc[0]",
        "a..b",
        "abc:",
        ":",
    )
    for bad in bad_targets:
        with pytest.raises(ValueError, match="invalid adb serial"):
            uc._validate_serial(bad)
        with pytest.raises(ValueError, match="invalid adb serial"):
            uc.clear_ui_obstructions(bad, shell)
        with pytest.raises(ValueError, match="invalid adb serial"):
            uc._try_ui_close_pip(bad, shell)
    assert calls == []


def test_try_ui_close_pip_suppresses_cleanup_errors(monkeypatch):
    monkeypatch.setattr(uc.time, "sleep", lambda _s: None)
    valid_xml = '<hierarchy><node text="Close" bounds="[100,200][300,400]" /></hierarchy>'

    # Cleanup exception after a successful tap does not fail the tap result.
    def shell_tap_ok(_serial, *args):
        if args[:1] == ("cat",):
            return 0, valid_xml
        if args[:1] == ("rm",):
            raise RuntimeError("cleanup boom")
        return 0, ""

    assert uc._try_ui_close_pip("[::1]:5555", shell_tap_ok, screen_size=(1080, 2400)) is True

    # Cleanup exception on a False path also stays suppressed.
    def shell_dump_fail(_serial, *args):
        if args[:2] == ("uiautomator", "dump"):
            return 1, ""
        if args[:1] == ("rm",):
            raise OSError("rm failed")
        return 0, ""

    assert uc._try_ui_close_pip("[::1]:5555", shell_dump_fail, screen_size=(1080, 2400)) is False

    # Cleanup exception never masks a primary exception raised in the try body.
    def shell_primary_boom(_serial, *args):
        if args[:1] == ("cat",):
            raise ValueError("primary boom")
        if args[:1] == ("rm",):
            raise RuntimeError("cleanup boom")
        return 0, ""

    with pytest.raises(ValueError, match="primary boom"):
        uc._try_ui_close_pip("[::1]:5555", shell_primary_boom, screen_size=(1080, 2400))


def test_xml_decl_scanner_ignores_comments_and_attrs_but_rejects_dtd():
    for safe_xml in (
        '<hierarchy><!-- <!DOCTYPE x> --><!-- <!ENTITY x "y"> --><node text="Close" /></hierarchy>',
        '<hierarchy><node text="&lt;!ENTITY x y&gt;" /></hierarchy>',
        '<hierarchy><![CDATA[<!DOCTYPE x><!ENTITY y "z">]]></hierarchy>',
        "<hierarchy><?pi <!DOCTYPE x>?></hierarchy>",
    ):
        assert uc._has_forbidden_xml_decl(safe_xml) is False
        assert uc._is_safe_xml(safe_xml) is True

    # Unescaped '<' inside quoted attributes is ignored by the declaration scanner itself
    # (ElementTree still rejects it as malformed XML 1.0).
    for attr_xml in (
        '<hierarchy><node text="<!ENTITY x y>" /></hierarchy>',
        "<hierarchy><node text='<!DOCTYPE x>' /></hierarchy>",
    ):
        assert uc._has_forbidden_xml_decl(attr_xml) is False
        assert uc._is_safe_xml(attr_xml) is False

    for bad_xml in (
        '<!DOCTYPE foo [<!ENTITY x "y">]><hierarchy/>',
        '<!DOCTYPE foo SYSTEM "http://example.com/evil.dtd"><hierarchy/>',
        "<!doctype foo><hierarchy/>",
        '<!ENTITY x "y"><hierarchy/>',
        '<!-- " --> <!DOCTYPE foo><hierarchy/>',
        "<!\tDOCTYPE foo>",
        "<!foo \"<!ENTITY x 'y'>\">",
        "<!-- unterminated",
        "<hierarchy><![CDATA[unterminated",
        "<hierarchy><?pi unterminated",
        '<hierarchy><node text="unterminated',
    ):
        assert uc._has_forbidden_xml_decl(bad_xml) is True
        assert uc._is_safe_xml(bad_xml) is False


def test_exact_int_and_str_types_reject_subclasses():
    class SneakyInt(int):
        def __str__(self) -> str:
            return "1;id"

    class SneakyStr(str):
        def __str__(self) -> str:
            return "evil"

    with pytest.raises(ValueError, match="invalid adb serial"):
        uc._validate_serial(SneakyStr("localhost:5555"))
    assert uc._is_valid_package(SneakyStr("com.example.app")) is False
    assert uc._normalize_dump(SneakyStr("mode=pinned")) == ""
    assert uc._parse_non_negative_int_token(SneakyStr("42"), 10) is None
    assert uc._validate_stack_id(SneakyInt(42)) is None
    assert uc._validate_screen_size((SneakyInt(1080), 2400)) is None
    assert uc._validate_screen_size((1080, SneakyInt(2400))) is None
    assert uc._is_valid_tap_point((SneakyInt(10), 20), (1080, 2400)) is None
    assert uc._is_valid_tap_point((10, SneakyInt(20)), (1080, 2400)) is None
    assert uc._safe_shell(lambda *_a: (SneakyInt(0), "ok"), "localhost:5555", "wm", "size") == (1, "")
    assert uc._safe_shell(lambda *_a: (0, SneakyStr("ok")), "localhost:5555", "wm", "size") == (0, "")
