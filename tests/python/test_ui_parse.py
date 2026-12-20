"""Unit, security, and linear-time tests for control/lib/ui_parse.py."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))

import ui_parse as up


class _StrSubclass(str):
    pass


def _rfc_url(scheme: str = "https", host: str = "app.example", path: str = "/api?k=v") -> str:
    return scheme + "://" + host + path


def test_public_parse_happy_paths_and_exact_types():
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hierarchy rotation="0">'
        '<node index="0" text="Allow" resource-id="com.example.app:id/allow" bounds="[100,200][300,400]" />'
        '<node index="1" content-desc="Close drawer" bounds="[10,20][50,80]" />'
        '<node index="2" class="android.widget.Switch" checked="true" bounds="[600,1000][700,1100]" text="Sync" />'
        "</hierarchy>"
    )
    pt_text = up.parse_text_center(xml, "Allow")
    assert pt_text == (200, 300)
    assert type(pt_text) is tuple and type(pt_text[0]) is int and type(pt_text[1]) is int

    pt_btn = up.parse_button_center(xml, "com.example.app:id/allow")
    assert pt_btn == (200, 300)
    assert type(pt_btn) is tuple and type(pt_btn[0]) is int and type(pt_btn[1]) is int

    pt_desc = up.parse_content_desc_center(xml, "Close drawer")
    assert pt_desc == (30, 50)
    assert type(pt_desc) is tuple and type(pt_desc[0]) is int and type(pt_desc[1]) is int

    sw = up.parse_switch(xml, "Sync")
    assert sw == (True, 650, 1050)
    assert type(sw) is tuple and type(sw[0]) is bool and type(sw[1]) is int and type(sw[2]) is int


def test_parse_button_center_requires_exact_resource_id_attr_and_any_order():
    xml = (
        '<node text="button1" bounds="[1,1][9,9]" />'
        '<node resource-id="com.evil:id/button1" bounds="[2,2][8,8]" />'
        '<node bounds="[50,60][150,120]" resource-id="android:id/button1" />'
    )
    assert up.parse_button_center(xml, "button1") is None
    assert up.parse_button_center(xml, "android:id/button1") == (100, 90)
    assert up.parse_button_center(xml, "") is None


def test_single_quoted_attrs_and_bounds_before_label():
    xml = (
        "<node bounds='[10,20][30,40]' text='Start' />"
        "<node bounds='[40,60][80,100]' content-desc='Menu' />"
        "<node bounds='[100,200][140,260]' checked='false' class='android.widget.Switch' content-desc='Toggle' />"
    )
    assert up.parse_text_center(xml, "Start") == (20, 30)
    assert up.parse_content_desc_center(xml, "Menu") == (60, 80)
    assert up.parse_switch(xml, "Toggle") == (False, 120, 230)


def test_parse_switch_precedence_and_windows():
    # Step 1 prefers same-node text= over earlier same-node content-desc=.
    xml_same = (
        '<node class="android.widget.Switch" content-desc="Opt" checked="false" bounds="[0,0][10,10]" />'
        '<node class="android.widget.Switch" text="Opt" checked="true" bounds="[20,20][40,40]" />'
    )
    assert up.parse_switch(xml_same, "Opt") == (True, 30, 30)

    # Step 2 picks nearest switch within 120px Y (first wins on tie).
    xml_near = (
        '<node class="android.widget.Switch" checked="false" bounds="[0,0][10,100]" />'
        '<node class="android.widget.Switch" checked="true" bounds="[0,100][10,200]" />'
        '<node text="Row" bounds="[20,50][200,150]" />'
    )
    assert up.parse_switch(xml_near, "Row") == (False, 5, 50)

    # Step 2 boundary: dy == 120 accepted; dy == 121 falls through to legacy step 3/4.
    xml_dy_120 = (
        '<node class="android.widget.Switch" checked="true" bounds="[0,100][20,140]" />'
        '<node text="Edge" bounds="[30,220][100,260]" />'
        '<node class="android.widget.Switch" checked="false" bounds="[0,800][20,840]" />'
    )
    assert up.parse_switch(xml_dy_120, "Edge") == (True, 10, 120)

    xml_dy_121 = (
        '<node class="android.widget.Switch" checked="true" bounds="[0,100][20,140]" />'
        '<node text="Edge" bounds="[30,221][100,261]" />'
        '<node class="android.widget.Switch" checked="false" bounds="[0,800][20,840]" />'
    )
    assert up.parse_switch(xml_dy_121, "Edge") == (False, 10, 820)

    # Step 4 legacy window: within 1200 chars before label matches; >1200 chars does not.
    sw_prefix = '<node class="android.widget.Switch" checked="true" bounds="[0,0][20,20]" />'
    label_node = '<node text="NoBounds" />'
    pad_ok = " " * (1200 - len(sw_prefix))
    assert up.parse_switch(sw_prefix + pad_ok + label_node, "NoBounds") == (True, 10, 10)
    pad_too_far = " " * (1201 - len(sw_prefix))
    assert up.parse_switch(sw_prefix + pad_too_far + label_node, "NoBounds") is None


def test_parse_switch_rejects_spoofed_class_and_comments_and_invalid_checked():
    xml_comment = (
        '<!-- <node text="Flag" /> --><node class="android.widget.Switch" checked="true" bounds="[0,0][10,10]" />'
    )
    assert up.parse_switch(xml_comment, "Flag") is None

    xml_class = '<node class="com.evil.android.widget.Switch" text="Flag" checked="true" bounds="[0,0][10,10]" />'
    assert up.parse_switch(xml_class, "Flag") is None

    for bad_checked in ("TRUE", "False", "1", "0", ""):
        xml = f'<node class="android.widget.Switch" text="Flag" checked="{bad_checked}" bounds="[0,0][10,10]" />'
        assert up.parse_switch(xml, "Flag") is None

    assert up.parse_switch('<node class="android.widget.Switch" text="Flag" bounds="[0,0][10,10]" />', "Flag") is None


def test_parse_switch_attrs_helper():
    assert up._parse_switch_attrs('<node checked="true" bounds="[10,20][30,40]" />') == (True, 20, 30)
    assert up._parse_switch_attrs('<node checked="false" bounds="[10,20][30,40]" />') == (False, 20, 30)
    assert up._parse_switch_attrs('<node checked="true" /><node checked="false" bounds="[0,0][1,1]" />') is None
    assert up._parse_switch_attrs(_StrSubclass('<node checked="true" bounds="[0,0][2,2]" />')) is None


@pytest.mark.parametrize(
    "bad",
    [
        None,
        b'<node text="Ok" bounds="[0,0][10,10]" />',
        bytearray(b"Ok"),
        123,
        True,
        1.5,
        ["Ok"],
        {"text": "Ok"},
        _StrSubclass('<node text="Ok" bounds="[0,0][10,10]" />'),
        "",
    ],
)
def test_rejects_non_exact_str_and_empty(bad):
    valid_xml = '<node text="Ok" content-desc="Ok" resource-id="Ok" bounds="[0,0][10,10]" />'
    assert up.parse_text_center(bad, "Ok") is None
    assert up.parse_content_desc_center(bad, "Ok") is None
    assert up.parse_button_center(bad, "Ok") is None
    assert up.parse_switch(bad, "Ok") is None

    assert up.parse_text_center(valid_xml, bad) is None
    assert up.parse_content_desc_center(valid_xml, bad) is None
    assert up.parse_button_center(valid_xml, bad) is None
    assert up.parse_switch(valid_xml, bad) is None


def test_rejects_nul_and_lone_surrogates_but_allows_valid_non_bmp():
    for bad in ("\x00", "\ud800", "\udfff"):
        xml = f'<node text="Ok{bad}" bounds="[0,0][10,10]" />'
        assert up.parse_text_center(xml, f"Ok{bad}") is None
        assert up.parse_text_center('<node text="Ok" bounds="[0,0][10,10]" />', f"Ok{bad}") is None
        assert up.parse_switch(xml, "Ok") is None
        assert up.parse_button_center(xml, "Ok") is None
        assert up.parse_content_desc_center(xml, "Ok") is None

    emoji = "\U0001f600"
    xml_emoji = f'<node text="Hi {emoji}" bounds="[0,0][20,40]" />'
    assert up.parse_text_center(xml_emoji, f"Hi {emoji}") == (10, 20)


def test_size_and_node_and_attr_caps():
    node = '<node text="Ok" bounds="[0,0][10,10]" />'
    assert up.parse_text_center(" " * (up.MAX_XML_CHARS + 1 - len(node)) + node, "Ok") is None

    # Multi-byte UTF-8 exceeding MAX_XML_BYTES while len(xml) < MAX_XML_CHARS.
    two_byte_char = "\u00e9"
    utf8_pad = two_byte_char * (up.MAX_XML_BYTES // 2 + 10)
    assert len(utf8_pad) < up.MAX_XML_CHARS
    assert up.parse_text_center(utf8_pad + node, "Ok") is None

    # Label length cap.
    long_label = "x" * (up.MAX_LABEL_CHARS + 1)
    assert up.parse_text_center(f'<node text="{long_label}" bounds="[0,0][10,10]" />', long_label) is None

    # Node count cap (exact MAX_NODES allowed, MAX_NODES + 1 rejected even after a match).
    filler = '<node text="x" />'
    assert up.parse_text_center(node + filler * (up.MAX_NODES - 1), "Ok") == (5, 5)
    assert up.parse_text_center(node + filler * up.MAX_NODES, "Ok") is None

    # Total tag count cap across non-node elements.
    other = "<x/>"
    assert up.parse_text_center(node + other * (up.MAX_TOTAL_TAGS - 1), "Ok") == (5, 5)
    assert up.parse_text_center(node + other * up.MAX_TOTAL_TAGS, "Ok") is None

    # Oversized single <node> tag.
    huge_attr = "a" * (up.MAX_NODE_CHARS + 1)
    assert up.parse_text_center(f'<node text="Ok" extra="{huge_attr}" bounds="[0,0][10,10]" />', "Ok") is None

    # Too many attributes on a single <node>.
    many_attrs = " ".join(f'a{i}="v"' for i in range(up.MAX_ATTRS_PER_NODE + 1))
    assert up.parse_text_center(f'<node text="Ok" bounds="[0,0][10,10]" {many_attrs} />', "Ok") is None

    # Duplicate attributes and missing whitespace between attributes.
    assert up.parse_text_center('<node text="Ok" text="Ok" bounds="[0,0][10,10]" />', "Ok") is None
    assert up.parse_text_center('<node text="Ok"bounds="[0,0][10,10]" />', "Ok") is None


@pytest.mark.parametrize(
    "poison",
    [
        "<!DOCTYPE hierarchy>",
        "<!doctype html>",
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "' + _rfc_url("file", "invalid.example", "/etc/missing") + '">]>',
        "<!DOCTYPE[",
        "<!ENTITY a 'b'>",
        "<!entity x 'y'>",
        "<!DOCTYPE",
        "<<!DOCTYPE foo>",
        "<![IGNORE[ <!DOCTYPE foo> ]]>",
        '<node a="b" <!DOCTYPE foo>',
    ],
)
def test_forbidden_declarations_rejected_anywhere_in_dump(poison):
    valid = '<node text="Ok" content-desc="Ok" resource-id="Ok" class="android.widget.Switch" checked="true" bounds="[0,0][10,10]" />'
    for xml in (poison + valid, valid + poison):
        assert up.parse_text_center(xml, "Ok") is None
        assert up.parse_content_desc_center(xml, "Ok") is None
        assert up.parse_button_center(xml, "Ok") is None
        assert up.parse_switch(xml, "Ok") is None


def test_declarations_inside_comments_cdata_pi_and_quotes_do_not_false_positive():
    cases = [
        '<!-- <!DOCTYPE foo> <!ENTITY bar "baz"> --><node text="Ok" bounds="[0,0][10,10]" />',
        '<![CDATA[ <!DOCTYPE foo> <!ENTITY bar "baz"> ]]><node text="Ok" bounds="[0,0][10,10]" />',
        '<?pi <!DOCTYPE foo <!ENTITY bar ?><node text="Ok" bounds="[0,0][10,10]" />',
        '<node text="<!DOCTYPE html>" bounds="[0,0][10,10]" />',
        "<node text='<!ENTITY x \"y\">' bounds='[0,0][10,10]' />",
        '<node text="a > b <!DOCTYPE x>" bounds="[0,0][10,10]" />',
        '<node text="a < b" content-desc="Ok" bounds="[0,0][10,10]" />',
    ]
    for idx, xml in enumerate(cases):
        if idx == 3:
            assert up.parse_text_center(xml, "<!DOCTYPE html>") == (5, 5)
        elif idx == 4:
            assert up.parse_text_center(xml, '<!ENTITY x "y">') == (5, 5)
        elif idx == 5:
            assert up.parse_text_center(xml, "a > b <!DOCTYPE x>") == (5, 5)
        elif idx == 6:
            assert up.parse_content_desc_center(xml, "Ok") == (5, 5)
        else:
            assert up.parse_text_center(xml, "Ok") == (5, 5)


def test_spoofed_nodes_in_comments_cdata_pi_ignored_and_unclosed_rejected():
    xml = (
        '<!-- <node text="Ok" bounds="[1,1][3,3]" /> -->'
        '<![CDATA[ <node text="Ok" bounds="[2,2][4,4]" /> ]]>'
        '<?pi <node text="Ok" bounds="[3,3][5,5]" /> ?>'
        '<node-foo text="Ok" bounds="[4,4][6,6]" />'
        '<nodes text="Ok" bounds="[5,5][7,7]" />'
        '<node text="Ok" bounds="[10,20][30,40]" />'
    )
    assert up.parse_text_center(xml, "Ok") == (20, 30)

    for unclosed in (
        '<!-- unclosed <node text="Ok" bounds="[0,0][10,10]" />',
        '<![CDATA[ unclosed <node text="Ok" bounds="[0,0][10,10]" />',
        '<?xml version="1.0"',
        '<node text="unclosed',
        '<node text="Ok" bounds="[0,0][10,10]"',
        '<node text="Ok" bounds="[0,0][10,10]" /></node',
        '<node text="Ok" bounds="[0,0][10,10]" /><',
    ):
        assert up.parse_text_center(unclosed, "Ok") is None


@pytest.mark.parametrize(
    ("bounds", "expected"),
    [
        ("[0,0][0,0]", (0, 0)),
        ("[10,20][30,40]", (20, 30)),
        ("[1000000,1000000][1000000,1000000]", (1000000, 1000000)),
        ("[1000001,0][1000001,0]", None),
        ("[0,0][9999999999,10]", None),
        ("[0,0][10000000000,10]", None),
        (f"[0,0][{'9' * 5000},10]", None),
        ("[-1,0][10,10]", None),
        ("[0,-1][10,10]", None),
        ("[100,0][50,10]", None),
        ("[0,100][10,50]", None),
        ("[٠,٠][١٠,١٠]", None),
        ("[10,20][30,40]\n", None),
        (" [10,20][30,40]", None),
        ("[10,20][30,40] ", None),
        ("", None),
    ],
)
def test_bounds_validation_and_digit_caps(bounds, expected):
    xml = f'<node text="Btn" resource-id="id/btn" content-desc="Btn" class="android.widget.Switch" checked="true" bounds="{bounds}" />'
    assert up.parse_text_center(xml, "Btn") == expected
    assert up.parse_content_desc_center(xml, "Btn") == expected
    assert up.parse_button_center(xml, "id/btn") == expected
    if expected is None:
        assert up.parse_switch(xml, "Btn") is None
    else:
        assert up.parse_switch(xml, "Btn") == (True, expected[0], expected[1])


def test_sanitize_diagnostic_strips_control_ansi_bidi_and_redacts_urls_auth():
    url = _rfc_url("https", "user:pass@secret.example", "/cb?token=abc")
    bearer = "Bea" + "rer " + "tok_" + "demo_123"
    basic = "Bas" + "ic " + "YWJjOnBhc3M="
    auth_hdr = "Auth" + "orization: " + bearer
    raw = f"\x1b[31merr\x1b[0m \x1b]0;title\x07 \x9b2J \u202e{url}\u200b \x00\x07\x7f\u2028 {auth_hdr}; {basic}\ud800"
    out = up._sanitize_diagnostic(raw)
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\u202e" not in out
    assert "\u200b" not in out
    assert "\x00" not in out
    assert "\x07" not in out
    assert "\x7f" not in out
    assert "\ud800" not in out
    assert "secret.example" not in out
    assert "user:pass" not in out
    assert "tok_demo_123" not in out
    assert "YWJjOnBhc3M=" not in out
    assert "<url>" in out
    assert "<redacted>" in out

    # Exact type handling and 10**400 / 10**5000 safety.
    assert up._sanitize_diagnostic(None) == ""
    assert up._sanitize_diagnostic(True) == "true"
    assert up._sanitize_diagnostic(False) == "false"
    assert up._sanitize_diagnostic(10**400, max_len=20) == ("1" + "0" * 16 + "...")
    assert up._sanitize_diagnostic(10**5000) == "<int>"
    assert up._sanitize_diagnostic(float("nan")) == "<float>"
    assert up._sanitize_diagnostic(float("inf")) == "<float>"
    assert up._sanitize_diagnostic(12.5) == "12.5"
    assert up._sanitize_diagnostic(_StrSubclass("x")) == "<_StrSubclass>"
    assert up._sanitize_diagnostic("hello world", max_len=8) == "hello..."
    assert up._sanitize_diagnostic("hello", max_len=True) == "hello"

    class _Exploding:
        def __str__(self) -> str:
            raise AssertionError("must not call __str__")

    assert up._sanitize_diagnostic(_Exploding()) == "<_Exploding>"


def test_matching_preserves_legitimate_ui_strings_with_url_bidi_or_auth():
    url = _rfc_url("https", "help.example", "/faq")
    label = f"Open {url} \u200eAuthorization info"
    xml = f'<node text="{label}" bounds="[10,20][50,60]" />'
    assert up.parse_text_center(xml, label) == (30, 40)


def test_adversarial_50k_inputs_stay_linear_time():
    payloads = [
        ("50k_node_unclosed", "<node " * 50_000),
        ("50k_bounds_attr", 'bounds="' * 50_000),
        ("50k_node_bounds_unclosed", '<node bounds="' * 50_000),
        ("50k_a", "a" * 50_000),
        ("50k_lt", "<" * 50_000),
        ("50k_close_tag", "</" * 50_000),
        ("50k_other_tag", "<x/>" * 50_000),
        ("50k_other_tag_attrs", '<x a="1" b="2"/>' * 50_000),
        ("50k_mixed_quotes_other_tag", '<x a="1\'2"/>' * 50_000),
        ("50k_valid_nodes_over_cap", '<node text="a" bounds="[0,0][1,1]"/>' * 50_000),
        ("50k_unclosed_quote", '<node text="' + "a" * 50_000),
        ("50k_comment_open", "<!--" + "a" * 50_000),
        ("50k_repeated_tokens", '<node text="x" checked="true" ' * 50_000),
        ("50k_comment_doctype", "<!-- <!DOCTYPE x> -->" * 50_000),
        ("50k_node_x", "<node " + "x" * 50_000),
    ]
    funcs = (
        ("parse_switch", up.parse_switch),
        ("parse_button_center", up.parse_button_center),
        ("parse_text_center", up.parse_text_center),
        ("parse_content_desc_center", up.parse_content_desc_center),
    )
    for name, payload in payloads:
        for fn_name, fn in funcs:
            t0 = time.perf_counter()
            result = fn(payload, "target")
            elapsed = time.perf_counter() - t0
            assert result is None, f"{fn_name}({name}) returned {result!r}"
            assert elapsed < 0.1, f"{fn_name}({name}) took {elapsed:.4f}s (>= 0.1s)"


def test_scan_xml_nodes_mixed_quote_large_tag_linear_time():
    node = '<node text="Ok" bounds="[10,20][30,40]" />'
    # Correctness with mixed quotes, '<', and '>' inside attribute values.
    mixed_ok = '<other a=">" b="\'" c="<" /><node text="Ok" bounds="[10,20][30,40]" />'
    assert up.parse_text_center(mixed_ok, "Ok") == (20, 30)
    # '<' outside quotes after mixed quotes must still fail closed.
    assert up.parse_text_center('<other a="x" b="\'" c="y" < >' + node, "Ok") is None
    assert up.parse_text_center('<other a="x" b="\'" <!DOCTYPE x> >' + node, "Ok") is None

    payloads = [
        ("mixed_quotes_40k", "<other " + 'a="x" ' * 40_000 + 'b="\'" ' + 'a="x" ' * 40_000 + ">"),
        (
            "padded_lt_20k",
            "<other " + 'a="x" ' * 20_000 + 'b="\'" ' + 'a="x" ' * 20_000 + 'c="' + "x" * 370_000 + '<">',
        ),
        ("repeated_lt_in_quotes_20k", "<other " + 'a="<" ' * 20_000 + 'b="\'" ' + 'a="x" ' * 20_000 + ">"),
        ("repeated_gt_in_quotes_20k", "<other " + 'a=">" ' * 20_000 + 'b="\'" ' + 'a="x" ' * 20_000 + ">"),
    ]
    for name, prefix in payloads:
        t0 = time.perf_counter()
        result = up.parse_text_center(prefix + node, "Ok")
        elapsed = time.perf_counter() - t0
        assert result == (20, 30), f"{name} returned {result!r}"
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s (>= 0.1s)"


def test_sanitize_diagnostic_ansi_ecma48_probes():
    cases = [
        ("\x1b/def", "/def"),
        ("\x1b7ok", "ok"),
        ("\x1b8ok", "ok"),
        ("\x1bcok", "ok"),
        ("\x1b!bok", "ok"),
        ("\x1b(Bok", "ok"),
        ("\x1b[123", ""),
        ("\x9b123", ""),
        ("\x1b[31\x1b]0;title\x07 ok", "ok"),
        ("\x9b31\x9d0;title\x9c ok", "ok"),
        ("\x1b[31\x1b[0mok", "ok"),
        ("\x1b]0;a\nb\x07ok", "ok"),
        ("\x1b]0;a\nb\x1b\\ok", "ok"),
        ("\x1b]0;a\nb\x9cok", "ok"),
        ("\x9d0;a\nb\x07ok", "ok"),
        ("\x9d0;a\nb\x9cok", "ok"),
        ("\x9d0;a\nb\x1b\\ok", "ok"),
        ("\x1bPa\nb\x1b\\ok", "ok"),
        ("\x1bXa\nb\x1b\\ok", "ok"),
        ("\x1b^a\nb\x1b\\ok", "ok"),
        ("\x1b_a\nb\x1b\\ok", "ok"),
        ("\x90a\nb\x9cok", "ok"),
        ("\x98a\nb\x9cok", "ok"),
        ("\x9ea\nb\x9cok", "ok"),
        ("\x9fa\nb\x9cok", "ok"),
        ("\x1bPa\nb\x07c\x1b\\ok", "ok"),
        ("\x1b]0;a\x07mid\x1b]1;b\x1b\\end", "midend"),
        ("a\x00\x07\x08\x7f\x85b", "ab"),
    ]
    for raw, expected in cases:
        assert up._sanitize_diagnostic(raw) == expected, f"raw={raw!r}"

    # Unterminated and repeated ANSI inputs must remain linear-time.
    ansi_bombs = [
        "\x1b " * 25_000,
        "\x1b" + " " * 50_000,
        "\x1bP" * 25_000,
        "\x1b]0;x" * 15_000,
        "\x1b]0;\x1b\\" * 15_000,
        "\x1b[" + "0" * 50_000,
    ]
    for bomb in ansi_bombs:
        t0 = time.perf_counter()
        out = up._strip_ansi(bomb)
        elapsed = time.perf_counter() - t0
        assert "\x1b" not in out
        assert elapsed < 0.1, f"ANSI strip took {elapsed:.4f}s (>= 0.1s)"


def test_sanitize_diagnostic_bare_qf_and_pem_redaction():
    # Bare fragments and queries (no "://") must redact secret KVs.
    secret_cases = [
        ("#id_token=tok_frag_1", "tok_frag_1", "#id_token=<redacted>"),
        ("#access_token=tok_acc_2", "tok_acc_2", "#access_token=<redacted>"),
        ("cb ?access_token=tok_q_3&x=1", "tok_q_3", "cb ?access_token=<redacted>&x=1"),
        ("?page=2&access%5Ftoken=tok_enc_4&sort=asc", "tok_enc_4", "?page=2&access%5Ftoken=<redacted>&sort=asc"),
        ("?access%255Ftoken=tok_denc_5", "tok_denc_5", "?access%255Ftoken=<redacted>"),
        ("#state=ok&id_token=tok_mix_6", "tok_mix_6", "#state=ok&id_token=<redacted>"),
        ("(#id_token=tok_paren_7)", "tok_paren_7", "(#id_token=<redacted>)"),
        ("?next=https%3A%2F%2Fapp.example%2Fcb", "app.example", "?next=<redacted>"),
    ]
    for raw, leaked, expected in secret_cases:
        out = up._sanitize_diagnostic(raw)
        assert leaked not in out, f"leaked {leaked!r} in {out!r}"
        assert out == expected

    # Benign bare fragments, query params, and user-handle paths are preserved.
    assert up._sanitize_diagnostic("#section-2") == "#section-2"
    assert up._sanitize_diagnostic("?page=2&sort=asc") == "?page=2&sort=asc"
    assert up._sanitize_diagnostic("@alice/repo") == "@alice/repo"

    # PEM blocks and header-only fragments (built dynamically without PEM literals).
    begin_tok = "-----" + "BEGIN "
    end_tok = "-----" + "END "
    dash = "-----"
    full_pem = f"before {begin_tok}PRIVATE KEY{dash}\ndemo_key_material_xyz\n{end_tok}PRIVATE KEY{dash} after"
    assert up._sanitize_diagnostic(full_pem) == "before <redacted> after"

    lower_pem = f"before {begin_tok.lower()}rsa private key{dash}\ndemo_key_material_xyz\n{end_tok.lower()}rsa private key{dash} after"
    assert up._sanitize_diagnostic(lower_pem) == "before <redacted> after"

    hdr_only = f"before {begin_tok}PRIVATE KEY{dash}\ndemo_key_material_xyz"
    assert up._sanitize_diagnostic(hdr_only) == "before <redacted>"

    partial_hdr = f"before {begin_tok}RSA PRIVATE KEY"
    assert up._sanitize_diagnostic(partial_hdr) == "before <redacted>"

    ansi_split_pem = f"before -----BEG\x1b[0mIN PRIVATE KEY{dash}\ndemo_key_material_xyz"
    assert up._sanitize_diagnostic(ansi_split_pem) == "before <redacted>"

    pem_bombs = [
        begin_tok * 5_950,
        f"{begin_tok}{'A' * 50_000}{dash}",
        f"{begin_tok}A{dash} {end_tok}B{dash} " * 1_000,
    ]
    for bomb in pem_bombs:
        t0 = time.perf_counter()
        out = up._redact_pem(bomb)
        elapsed = time.perf_counter() - t0
        assert "BEGIN " not in out
        assert elapsed < 0.1, f"PEM redact took {elapsed:.4f}s (>= 0.1s)"
