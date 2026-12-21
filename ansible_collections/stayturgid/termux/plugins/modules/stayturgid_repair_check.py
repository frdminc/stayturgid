#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: stayturgid_repair_check
short_description: Run stayturgid-repair and parse the STATUS line
description:
  - >-
    Executes the on-device repair script over the Termux SSH connection and
    parses its C(STATUS) output into structured fields.
  - >-
    Mirrors the device-tier C(parse_heal) rule. C(healthy=true) when
    C(port=open) or C(port=skip) (Fire OS without localhost loopback).
options:
  repair_script:
    description: Path to stayturgid-repair on the device.
    type: path
    default: ~/.stayturgid/bin/stayturgid_repair.py
  termux_prefix:
    description: Termux prefix (bash executable lives here).
    type: str
    default: /data/data/com.termux/files/usr
  fail_on_unhealthy:
    description: >-
      When true, fail the task if the script reports an unhealthy STATUS
      (C(rc=1), e.g. C(port=CLOSED_NO_SHELL)). When false, return
      C(healthy=false) but exit successfully. Matches the previous shell
      task C(failed_when) behaviour.
    type: bool
    default: false
"""

EXAMPLES = r"""
- name: Verify repair layer after deploy
  stayturgid.termux.stayturgid_repair_check:
    repair_script: "{{ termux_home }}/.stayturgid/bin/stayturgid_repair.py"
    termux_prefix: "{{ termux_prefix }}"
  register: repair

- name: Show STATUS
  ansible.builtin.debug:
    var: repair.status_line
"""

RETURN = r"""
changed:
  description: Always false — repair check is read-only from Ansible's view.
  type: bool
healthy:
  description: True when port=open or port=skip.
  type: bool
status_line:
  description: Raw STATUS line from repair stdout.
  type: str
port:
  type: str
shizuku:
  type: str
sshd:
  type: str
a11y:
  type: str
shell:
  type: str
rc:
  description: Repair script exit code.
  type: int
skipped:
  description: True in check mode when the script was not run.
  type: bool
"""

import errno
import os
import re
import stat
import unicodedata
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

STATUS_RE = re.compile(
    r"^STATUS port=(?P<port>\S+) shizuku=(?P<shizuku>\S+) sshd=(?P<sshd>\S+)"
    r"(?: a11y=(?P<a11y>\S+))? shell=(?P<shell>\S+)(?: wifi=(?P<wifi>\S+))?"
)

_MAX_PATH_LEN = 4096
_MAX_STATUS_FILE_BYTES = 65536
_MAX_DIAGNOSTIC_CHARS = 2048
_READ_CHUNK_BYTES = 8192
_REDACTED = "[REDACTED]"
_SHELL_META_CHARS = frozenset(";|&$`><(){}*?\\'\"!~#[]")
_FORBIDDEN_UCATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))

# Diagnostic sanitizer compiled patterns (strictly O(N), zero catastrophic backtracking).
_ANSI_ESC_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b[ -/]+[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_ASCII_CTRL_KEEP_NL_TAB_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 /+_-]{0,64}(?:PRIVATE KEY|SECRET KEY|PGP PRIVATE KEY BLOCK|CERTIFICATE|KEY)-----"
)
_PEM_END_RE = re.compile(
    r"-----END [A-Z0-9 /+_-]{0,64}(?:PRIVATE KEY|SECRET KEY|PGP PRIVATE KEY BLOCK|CERTIFICATE|KEY)-----"
)
_PEM_BODY_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=]{16,}|(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):[^\n]*)$")

_PPK_START_RE = re.compile(r"PuTTY-User-Key-File-[23]:[ \t]*[^\n\"']*", re.IGNORECASE)
_PPK_LINE_RE = re.compile(
    r"^(?:PuTTY-User-Key-File-[23]:|Encryption:|Comment:|Public-Lines:|"
    r"Key-Derivation:|Argon2-(?:Memory|Passes|Parallelism|Salt):|"
    r"Private-Lines:|Private-MAC:|Private-Hash:|[A-Za-z0-9+/=]{16,})[^\n]*$",
    re.IGNORECASE,
)
_PPK_PRIVATE_LINES_RE = re.compile(r"Private-Lines:[ \t]*\d+(?:\n[A-Za-z0-9+/=]{8,})+", re.IGNORECASE)
_PPK_PRIVATE_MAC_RE = re.compile(r"(?:Private-MAC|Private-Hash):[ \t]*[0-9A-Fa-f]{16,}", re.IGNORECASE)

_DER_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:"
    r"MII[A-Za-z0-9+/_-]{37,}"
    r"|MC4CAQAw[A-Za-z0-9+/_-]{24,}"
    r"|MHcCAQEE[A-Za-z0-9+/_-]{24,}"
    r"|MIGHAgEA[A-Za-z0-9+/_-]{24,}"
    r"|b3BlbnNzaC1rZXktdjEA[A-Za-z0-9+/_-]{16,}"
    r")={0,2}"
    r"(?![A-Za-z0-9+/_-])"
)

_SENSITIVE_HEADER_NAMES = frozenset(
    (
        "proxy-authorization",
        "authorization",
        "set-cookie",
        "cookie",
        "x-goog-api-key",
        "x-goog-signature",
        "x-goog-auth-token",
        "x-amz-signature",
        "x-amz-security-token",
        "x-amz-credential",
        "x-api-key",
        "api-key",
        "apikey",
        "x-apikey",
        "private-token",
        "x-private-token",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-secret-key",
        "x-secret-token",
        "x-token",
        "x-bearer-token",
        "x-gitlab-token",
        "gitlab-token",
        "x-github-token",
        "x-vault-token",
        "x-consul-token",
        "x-nomad-token",
        "x-functions-key",
        "ocp-apim-subscription-key",
        "x-rapidapi-key",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-slack-signature",
        "x-webhook-secret",
        "x-webhook-signature",
    )
)
_SENSITIVE_HEADER_MULTIWORD = frozenset(
    ("api key", "access token", "auth token", "private token", "secret key", "api token")
)
_SENSITIVE_HEADER_X_SUFFIXES = ("-api-key", "-token", "-secret", "-signature")

_CLI_HEADER_FLAG_RE = re.compile(r"(?:(?<=^)|(?<=[\s;|&(]))(?:-H|--header)(?:=|[ \t]+)")
_HEADER_INNER_CAND_RE = re.compile(r"^(?P<head>[ \t]*(?P<name>[A-Za-z][A-Za-z0-9 \t-]{2,39})[ \t]*:[ \t]*)")
_HTTP_HEADER_CAND_RE = re.compile(
    r"(?:(?<=^)|(?<=[\n \t\"'(,;\[{])|(?<=\\n))"
    r"(?P<head>(?P<name>[A-Za-z][A-Za-z0-9-]{2,39})[ \t]*:)"
    r"(?P<sp>[ \t]*)"
)
_HTTP_HEADER_MULTIWORD_RE = re.compile(
    r"(?:(?<=^)|(?<=[\n \t\"'(,;\[{])|(?<=\\n))"
    r"(?P<head>(?P<name>(?:api|access|auth|private|secret)[ \t]+(?:key|token))[ \t]*:)"
    r"(?P<sp>[ \t]*)",
    re.IGNORECASE,
)

_SECRET_KEYS = frozenset(
    (
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "db_pass",
        "db-pass",
        "db_password",
        "db-password",
        "user_password",
        "user-password",
        "admin_password",
        "admin-password",
        "root_password",
        "root-password",
        "secret",
        "secrets",
        "client_secret",
        "client-secret",
        "app_secret",
        "app-secret",
        "jwt_secret",
        "jwt-secret",
        "signing_secret",
        "signing-secret",
        "webhook_secret",
        "webhook-secret",
        "shared_secret",
        "shared-secret",
        "api_secret",
        "api-secret",
        "secret_key",
        "secret-key",
        "secret_access_key",
        "secret-access-key",
        "aws_secret_access_key",
        "aws-secret-access-key",
        "private_key",
        "private-key",
        "ssh_key",
        "ssh-key",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "master_key",
        "master-key",
        "token",
        "api_token",
        "api-token",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "auth_token",
        "auth-token",
        "bearer_token",
        "bearer-token",
        "session_token",
        "session-token",
        "csrf_token",
        "csrf-token",
        "xsrf_token",
        "xsrf-token",
        "oauth_token",
        "oauth-token",
        "github_token",
        "github-token",
        "gitlab_token",
        "gitlab-token",
        "slack_token",
        "slack-token",
        "bot_token",
        "bot-token",
        "private_token",
        "private-token",
        "personal_access_token",
        "personal-access-token",
        "api_key",
        "api-key",
        "apikey",
        "access_key",
        "access-key",
        "access_key_id",
        "access-key-id",
        "aws_access_key_id",
        "aws-access-key-id",
        "aws_session_token",
        "aws-session-token",
        "subscription_key",
        "subscription-key",
        "client_key",
        "client-key",
        "service_account_key",
        "service-account-key",
        "authorization",
        "proxy_authorization",
        "proxy-authorization",
        "cookie",
        "set_cookie",
        "set-cookie",
        "session_id",
        "session-id",
        "sessionid",
        "jsessionid",
        "credential",
        "credentials",
        "auth_code",
        "auth-code",
        "otp",
        "totp",
        "hmac",
        "signature",
        "x_goog_sig",
        "x-goog-sig",
        "x_goog_signature",
        "x-goog-signature",
        "x_goog_api_key",
        "x-goog-api-key",
        "x_amz_signature",
        "x-amz-signature",
        "x_amz_security_token",
        "x-amz-security-token",
        "x_amz_credential",
        "x-amz-credential",
    )
)
_YAML_BLOCK_HEADER_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<dash>-[ \t]+)?(?P<key>[A-Za-z][A-Za-z0-9_-]{2,35})[ \t]*:[ \t]*[|>][+-]?\d*[+-]?(?:[ \t]+#[^\n]*)?$"
)
_JSON_KEY_CAND_RE = re.compile(
    r"(?P<esc>\\?)(?P<q>[\"'])(?P<key>[A-Za-z][A-Za-z0-9_-]{2,35})(?P=esc)(?P=q)[ \t]*:[ \t]*"
)
_JSON_UNQUOTED_SCALAR_RE = re.compile(r"[A-Za-z0-9_.+-]+")
_YAML_INLINE_CAND_RE = re.compile(
    r"^(?P<prefix>[ \t]*(?:-[ \t]+)?)(?P<key>[A-Za-z][A-Za-z0-9_-]{2,35})[ \t]*:[ \t]*(?P<val>[^\n]+)$"
)

_CLI_ALWAYS_SECRET_FLAGS = frozenset(
    (
        "--token",
        "--bearer",
        "--oauth2-bearer",
        "--api-key",
        "--apikey",
        "--api-token",
        "--access-token",
        "--auth-token",
        "--refresh-token",
        "--password",
        "--passwd",
        "--passphrase",
        "--secret",
        "--client-secret",
        "--private-token",
        "--proxy-user",
        "--proxy-password",
        "--http-password",
        "--ftp-password",
        "--basic-auth",
        "--auth",
    )
)
_CLI_U_CRED_CMDS = frozenset(
    (
        "curl",
        "http",
        "httpie",
        "xh",
        "wget",
        "smbclient",
        "rpcclient",
        "mysql",
        "mariadb",
        "mysqldump",
        "psql",
        "pg_dump",
        "mongosh",
        "mongo",
        "redis-cli",
        "mosquitto_pub",
        "mosquitto_sub",
        "ftp",
        "lftp",
        "ncftp",
        "aria2c",
        "cadaver",
        "svn",
        "htpasswd",
        "ldapsearch",
        "ldapmodify",
        "swaks",
        "sendemail",
    )
)
_CLI_NON_CRED_U_CMDS = frozenset(
    (
        "python",
        "python3",
        "pypy",
        "pypy3",
        "diff",
        "sort",
        "uniq",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "awk",
        "sed",
        "date",
        "uname",
        "id",
        "chmod",
        "chown",
        "cp",
        "mv",
        "tar",
        "zip",
        "unzip",
        "git",
        "pytest",
        "uv",
        "pip",
        "pip3",
        "adb",
        "kill",
        "pkill",
        "ps",
        "ls",
        "stat",
        "touch",
        "head",
        "tail",
        "wc",
        "tee",
        "tr",
        "cut",
        "xargs",
        "find",
        "env",
    )
)
_CLI_WRAPPERS = frozenset(("sudo", "env", "timeout", "nice", "nohup", "exec", "time", "command", "stdbuf"))
_CLI_NUMERIC_USER_CMDS = frozenset(
    ("adb", "pm", "am", "cmd", "dumpsys", "su", "run-as", "systemctl", "journalctl", "docker", "podman", "kubectl")
)
_CLI_SHELL_WRAP_CMDS = frozenset(("adb", "ssh", "sh", "bash", "zsh", "dash"))
_CLI_SEGMENT_RE = re.compile(r"(?:\"[^\"\\]*(?:\\.[^\"\\]*)*\"|'[^']*'|[^\"'\n;|&()`]+)+")
_CLI_HEAD_TOK_RE = re.compile(r"[^\s]+")
_CLI_QUOTED_OR_WORD = r"(?:\"[^\"\\]*(?:\\.[^\"\\]*)*\"|'[^']*'|[^\s;|&()`]+)"
_CLI_FLAG_SUB_RE = re.compile(
    r"(?:(?<=^)|(?<=[ \t]))(?:"
    r"(?P<lflag>--[A-Za-z][A-Za-z0-9-]{1,24})(?:(?P<leq>=)(?P<lval>"
    + _CLI_QUOTED_OR_WORD
    + r")|(?P<lsp>[ \t]+)(?P<lsval>"
    + _CLI_QUOTED_OR_WORD
    + r"))"
    r"|(?P<sflag>-[uU])(?:(?P<ssp>[ \t]+)(?P<ssval>"
    + _CLI_QUOTED_OR_WORD
    + r")|(?P<seq>=?)(?P<sval>"
    + _CLI_QUOTED_OR_WORD
    + r"))"
    r")"
)
_CLI_SHORT_U_UNQUOTED_RE = re.compile(r"(?:(?<=^)|(?<=[ \t]))(?P<sflag>-[uU])(?P<sep>[ \t]+|=?)[^\s;|&()`]+")
_CLI_SUBCMD_CRED_RE = re.compile(
    r"(?:^|[ \t/\"'])(?P<subcmd>curl|wget|httpie|http|xh|psql|mysql|mariadb|redis-cli|mongosh|smbclient|lftp|ftp|mosquitto_pub|mosquitto_sub|aria2c|ldapsearch|swaks)(?=[ \t\"']|$)",
    re.IGNORECASE,
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_URI_OPENER_RE = re.compile(
    r"(?:"
    r"[A-Za-z][A-Za-z0-9+.-]{1,20}(?::(?://|\\\/\\\/|\\\\\/\\\\\/|\\\\)|%3[Aa]%2[Ff]%2[Ff]|%253[Aa]%252[Ff]%252[Ff])"
    r"|=(?://|\\\/\\\/|\\\\\/\\\\\/|%2[Ff]%2[Ff]|%252[Ff]%252[Ff])"
    r")"
)
_URI_AT_MARK_RE = re.compile(r"@|%40|%2540")
_URI_STOP_RAW_RE = re.compile(r"[ \t\n\r\"'`<>(){},;?#]")
_URI_STOP_EQ_RE = re.compile(r"[ \t\n\r\"'`<>(){},;?#&]")
_URI_STOP_ENC1_RE = re.compile(r"[ \t\n\r\"'`<>(){},;?#&]|%(?:20|09|0[Aa]|0[Dd]|22|27|26|3[Ff]|23|3[Cc]|3[Ee])")
_URI_STOP_ENC2_RE = re.compile(r"[ \t\n\r\"'`<>(){},;?#&]|%(?:25)?(?:20|09|0[Aa]|0[Dd]|22|27|26|3[Ff]|23|3[Cc]|3[Ee])")
_URI_SLASH_RES = (
    re.compile(r"/|\\\\?/"),
    re.compile(r"/|\\\\?/|%2[Ff]"),
    re.compile(r"/|\\\\?/|%(?:25)?2[Ff]"),
)
_URI_ONLY_SLASHES_RES = (
    re.compile(r"(?:/|\\/|\\\\/)+"),
    re.compile(r"(?:/|\\/|\\\\/|%2[Ff])+"),
    re.compile(r"(?:/|\\/|\\\\/|%(?:25)?2[Ff])+"),
)
_URI_COLON_RES = (
    re.compile(r":"),
    re.compile(r":|%3[Aa]"),
    re.compile(r":|%(?:25)?3[Aa]"),
)
_URI_IPV6_HOST_RE = re.compile(r"^\[[0-9A-Fa-f:.%]+\](?:(?::|%3[Aa]|%253[Aa])\d{1,5})?$")
_KNOWN_URI_SCHEMES = frozenset(
    (
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "sftp",
        "scp",
        "smb",
        "svn",
        "rsync",
        "ws",
        "wss",
        "file",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "mongodb",
        "mongodb+srv",
        "amqp",
        "amqps",
        "ldap",
        "ldaps",
        "socks",
        "socks4",
        "socks5",
        "socks5h",
        "s3",
        "gs",
        "nats",
        "mqtt",
        "mqtts",
        "kafka",
        "clickhouse",
        "mssql",
        "oracle",
        "sqlite",
        "odbc",
        "jdbc",
        "docker",
        "podman",
        "oci",
        "tcp",
        "udp",
        "unix",
        "tls",
        "ssl",
        "grpc",
        "grpcs",
        "dav",
        "davs",
        "webdav",
        "imap",
        "imaps",
        "smtp",
        "smtps",
        "pop3",
        "pop3s",
        "irc",
        "ircs",
        "telnet",
        "vnc",
        "rdp",
    )
)
_BARE_TOK_STOP = frozenset(" \t\n\r\"'`<>(){},;?#=")
_BARE_AT_SLASH_RE = re.compile(r"(?:@|%40|%2540)(?:/|\\|%2[Ff]|%252[Ff])")
_BARE_CRED_EXEMPT_PREFIXES = frozenset(("mailto", "sip", "sips", "xmpp", "acct", "file"))

_SENSITIVE_PARAM_KEYS = _SECRET_KEYS | frozenset(
    (
        "key",
        "x_api_key",
        "x-api-key",
        "app_key",
        "app-key",
        "jwt",
        "bearer",
        "pass",
        "auth",
        "oauth_verifier",
        "oauth-verifier",
        "code_verifier",
        "code-verifier",
        "phpsessid",
        "session",
        "sid",
        "hotp",
        "mfa_code",
        "mfa-code",
        "pin_code",
        "pin-code",
        "sig",
        "awsaccesskeyid",
        "next",
    )
)
_PARAM_CAND_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])|(?<=%(?:3[Ff]|26|3[Bb]|23|20|2[Ff]))|(?<=%25(?:3[Ff]|26|3[Bb]|23|20|2[Ff])))"
    r"(?P<key>[A-Za-z][A-Za-z0-9_-]{2,31})(?P<eq>=|%3[Dd]|%253[Dd])"
)
_PARAM_KV_LOOKAHEAD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*=[^\s]")
_PARAM_KV_NON_PADDING_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}=[^=\s]")
_PARAM_AUTH_SCHEME_RE = re.compile(
    r"(?:Bearer|Basic|Token|OAuth|Digest|ApiKey|Negotiate|HOBA|VAPID)[ \t]+(?:\[REDACTED\]|[^\s&;#?\"'<>(),{}\[\]\\]+)+",
    re.IGNORECASE,
)
_PARAM_RAW_VAL_RE = re.compile(r"(?:\[REDACTED\]|[^\s&;#?\"'<>(),{}\[\]\\]+)+")
_PARAM_MATRIX_VAL_RE = re.compile(r"(?:\[REDACTED\]|[^\s&;#?/\"'<>(),{}\[\]\\]+)+")
_PARAM_RAW_STOP = frozenset(" \t\n\r&;#?\"'<>(),{}\\")
_PARAM_MATRIX_STOP = _PARAM_RAW_STOP | frozenset("/")
_DBL_SLASH_STOP = _PARAM_RAW_STOP
_DBL_SLASH_RED_CAND_RE = re.compile(r"//+[ \t]*\[REDACTED\](?![@/\n\r&;#?\"'>)}\]])")
_ENC_DBL_SLASH_RE = re.compile(r"(?:%2[Ff]%2[Ff]|%252[Ff]%252[Ff])+")
_ENC_REDACTED_PREFIXES = (_REDACTED, "%5BREDACTED%5D", "%255BREDACTED%255D")

_SMUGGLED_TAIL_SKIP_WORDS = frozenset(
    (
        "bearer",
        "basic",
        "oauth",
        "digest",
        "apikey",
        "api-key",
        "x-api-key",
        "x-apikey",
        "x-goog-api-key",
        "x-auth-token",
        "x-access-token",
        "private-token",
        "x-private-token",
        "negotiate",
        "hoba",
        "vapid",
        "token",
        "aws4-hmac-sha256",
    )
)
_SMUGGLED_TAIL_SYMS = frozenset("_+=~%$@!^*:")

_AUTH_SCHEME_SIMPLE_MARKERS = (
    "bearer",
    "basic",
    "oauth",
    "apikey",
    "api-key",
    "x-api-key",
    "x-apikey",
    "x-goog-api-key",
    "x-auth-token",
    "x-access-token",
    "private-token",
    "x-private-token",
    "negotiate",
    "hoba",
    "vapid",
)
_AUTH_SCHEME_SIMPLE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<scheme>Bearer|Basic|OAuth|ApiKey|Api-Key|X-API-Key|X-ApiKey|X-Goog-Api-Key|"
    r"X-Auth-Token|X-Access-Token|Private-Token|X-Private-Token|Negotiate|HOBA|VAPID)"
    r"(?P<sp>[ \t]+)"
    r"(?P<val>(?:\[REDACTED\]|[^\s\"'<>(),;\\\[\]]+)+)",
    re.IGNORECASE,
)
_AUTH_SCHEME_TOKEN_RED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>Token)(?P<sp>[ \t]+)(?P<val>\[REDACTED\][^\s\"'<>(),;\\\[\]]*)",
    re.IGNORECASE,
)
_AUTH_SCHEME_STOP = frozenset(" \t\n\r\"'<>(),;\\")
_AUTH_SCHEME_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>Digest|AWS4-HMAC-SHA256)"
    r"(?P<sp>[ \t]+)"
    r"(?P<kv>(?:[A-Za-z0-9_-]+=(?:\"[^\"\n]*\"|[^\s,\"'\n]+)(?:,[ \t]*)?)+)",
    re.IGNORECASE,
)

_SLACK_WEBHOOK_RE = re.compile(
    r"(?P<prefix>https?://hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/)"
    r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?P<prefix>https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/)"
    r"\d+/[A-Za-z0-9_-]+",
    re.IGNORECASE,
)
_TOKEN_DOT_MARKERS = ("eyJ", "SG.", "mfa.", "ya29.", "hvs.")
_TOKEN_UNDERSCORE_MARKERS = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "rk_",
    "pk_",
    "npm_",
    "hf_",
    "dop_v1_",
    "doo_v1_",
    "whsec_",
    "shpat_",
    "shpca_",
    "shppa_",
    "r8_",
    "gsk_",
    "lin_api_",
    "ntn_",
)
_TOKEN_DASH_MARKERS = (
    "pypi-",
    "glpat-",
    "gloas-",
    "glrt-",
    "gldt-",
    "xox",
    "xapp-",
    "sk-",
    "tskey-",
    "age-secret-key-1",
    "sq0",
    "xai-",
    "key-",
)
_TOKEN_PLAIN_MARKERS = ("AIza", "AKIA", "ASIA", "ABIA", "ACCA")
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}"
    r"|pypi-[A-Za-z0-9_-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}"
    r"|mfa\.[A-Za-z0-9_-]{20,128}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|gl(?:pat|oas|rt|dt)-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-\d-[A-Za-z0-9-]{12,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}"
    r"|sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|tskey-(?:auth|api|client|ephemeral)-[A-Za-z0-9_-]{12,}"
    r"|hvs\.[A-Za-z0-9_-]{20,}"
    r"|do[po]_v1_[a-f0-9]{32,}"
    r"|age-secret-key-1[a-z0-9]{40,}"
    r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}"
    r"|whsec_[A-Za-z0-9_-]{20,}"
    r"|shp(?:at|ca|pa)_[a-f0-9]{32}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|ntn_[A-Za-z0-9]{20,}"
    r"|key-[a-f0-9]{32}"
    r")(?![A-Za-z0-9_-])"
)
_DISCORD_BOT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{17,32}\.[A-Za-z0-9_-]{5,8}\.[A-Za-z0-9_-]{24,64}(?![A-Za-z0-9_-])"
)


def _is_sensitive_header_name(name: str) -> bool:
    """Return True if candidate HTTP header name (including multi-space API  Key) is sensitive."""
    low = name.lower()
    if low in _SENSITIVE_HEADER_NAMES:
        return True
    if " " in low or "\t" in low:
        collapsed = " ".join(low.split())
        return collapsed in _SENSITIVE_HEADER_MULTIWORD
    if low.startswith("x-") and len(low) <= 40:
        return low.endswith(_SENSITIVE_HEADER_X_SUFFIXES)
    return False


def _has_forbidden_control_chars(value: str) -> bool:
    """Return True if value contains NUL, ASCII/C1 controls (incl. tab/LF/CR), or Cc/Cf/Cs/Zl/Zp."""
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UCATS:
            return True
    return False


def _validate_home_dir(value: Any) -> str:
    """Validate HOME as exact str, absolute, trimmed, bounded, control-free, no '..' segments."""
    if type(value) is not str:
        raise ValueError("HOME must be a string")
    if not value or value != value.strip():
        raise ValueError("HOME must be a non-empty trimmed path")
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("HOME exceeds maximum path length")
    if _has_forbidden_control_chars(value):
        raise ValueError("HOME contains forbidden control characters")
    if value.startswith("-") or not value.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in value.split("/"):
        raise ValueError("HOME must not contain parent-directory traversal segments")
    return value


def _resolve_home_dir() -> str:
    """Resolve and strictly validate HOME directory without silent fallback on poisoned HOME."""
    if "HOME" in os.environ:
        raw_home: Any = os.environ["HOME"]
    else:
        raw_home = os.path.expanduser("~")
    return _validate_home_dir(raw_home)


def _validate_exec_path(value: Any, field_name: str) -> str:
    """Validate an executable/prefix path against control chars, traversal, option injection, and shell metachars."""
    if type(value) is not str:
        raise ValueError("%s must be a string" % field_name)
    if not value or value != value.strip():
        raise ValueError("%s must be a non-empty trimmed path" % field_name)
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("%s exceeds maximum path length" % field_name)
    if _has_forbidden_control_chars(value):
        raise ValueError("%s contains forbidden control characters" % field_name)
    if value.startswith("-") or not value.startswith("/"):
        raise ValueError("%s must be an absolute path" % field_name)
    if ".." in value.split("/"):
        raise ValueError("%s must not contain parent-directory traversal segments" % field_name)
    if any(ch in _SHELL_META_CHARS for ch in value):
        raise ValueError("%s contains forbidden shell metacharacters" % field_name)
    return value


def _validate_bool(value: Any, field_name: str) -> bool:
    """Require an exact bool value (reject int/str/None)."""
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % field_name)
    return value


def _validate_script_file(script: str) -> None:
    """Verify repair script exists and is an unlinked regular file (not symlink, special file, or hardlink)."""
    st = os.lstat(script)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("repair script must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("repair script must be a regular file")
    if st.st_nlink != 1:
        raise ValueError("repair script must not have multiple hard links")


def _is_regular_executable_target(path: str) -> bool:
    """Return True if path resolves to a regular file (allows interpreter symlinks like python3 -> python3.12)."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _read_status_file(home: str, max_bytes: int = _MAX_STATUS_FILE_BYTES) -> str:
    """Safely read ~/.stayturgid/run/repair.status using O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC and bounded UTF-8."""
    validated_home = _validate_home_dir(home)
    if type(max_bytes) is not int or max_bytes < 1 or max_bytes > _MAX_STATUS_FILE_BYTES:
        raise ValueError("max_bytes must be a positive integer within limit")

    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    open_fds: list[int] = []
    try:
        try:
            home_fd = os.open(validated_home, os.O_RDONLY | o_directory | o_cloexec)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return ""
            raise ValueError("unable to open HOME directory: %s" % exc.strerror) from exc
        open_fds.append(home_fd)

        parent_fd = home_fd
        for component in (".stayturgid", "run"):
            try:
                next_fd = os.open(
                    component,
                    os.O_RDONLY | o_directory | o_nofollow | o_cloexec,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return ""
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(
                        "repair status path component %s must be a real directory (not a symlink)" % component
                    ) from exc
                raise ValueError("unable to open repair status directory %s: %s" % (component, exc.strerror)) from exc
            open_fds.append(next_fd)
            parent_fd = next_fd

        try:
            file_fd = os.open(
                "repair.status",
                os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return ""
            if exc.errno == errno.ELOOP:
                raise ValueError("repair.status must not be a symlink") from exc
            raise ValueError("unable to open repair.status: %s" % exc.strerror) from exc
        open_fds.append(file_fd)

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("repair.status must be a regular file")
        if st.st_nlink != 1:
            raise ValueError("repair.status must not have multiple hard links")
        if st.st_size > max_bytes:
            raise ValueError("repair.status exceeds maximum size of %d bytes" % max_bytes)

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (max_bytes - total) + 1
            chunk = os.read(file_fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("repair.status exceeds maximum size of %d bytes" % max_bytes)
            chunks.append(chunk)

        raw = b"".join(chunks)
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("repair.status is not valid UTF-8") from exc
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI/C1 escapes and control characters while preserving LF and HTAB for folding."""
    if "\x1b" in text or (not text.isascii() and any(0x80 <= ord(ch) <= 0x9F for ch in text)):
        text = _ANSI_ESC_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii():
        return _ASCII_CTRL_KEEP_NL_TAB_RE.sub("", text)
    out: list[str] = []
    for ch in text:
        if ch in ("\n", "\t"):
            out.append(ch)
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UCATS:
            continue
        out.append(ch)
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse symmetric nested brackets wrapping [REDACTED] (e.g. [[REDACTED]]) in O(N)."""
    if "[" + _REDACTED + "]" not in text:
        return text
    out: list[str] = []
    n = len(text)
    marker_len = len(_REDACTED)
    pos = 0
    while True:
        idx = text.find(_REDACTED, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        left = idx
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = idx + marker_len
        while right < n and text[right] == "]":
            right += 1
        extra = min(idx - left, right - (idx + marker_len))
        out.append(text[pos : idx - extra])
        out.append(_REDACTED)
        pos = idx + marker_len + extra
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    """Redact complete or truncated PEM blocks in O(N), supporting 0-to-64-char label prefixes."""
    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    no_more_end = False
    while pos < n:
        m = _PEM_BEGIN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.start()])
        end_m = None if no_more_end else _PEM_END_RE.search(text, m.end())
        if end_m is None:
            no_more_end = True
        next_begin = text.find("-----BEGIN ", m.end()) if end_m is not None else -1
        if end_m is not None and (next_begin == -1 or end_m.start() < next_begin):
            out.append(_REDACTED)
            pos = end_m.end()
            continue
        cur = m.end()
        if cur < n and text[cur] == "\n":
            cur += 1
        while cur < n:
            nl = text.find("\n", cur)
            line_end = n if nl == -1 else nl
            line = text[cur:line_end].strip()
            if not line or _PEM_BODY_LINE_RE.match(line):
                cur = n if nl == -1 else nl + 1
                continue
            break
        out.append(_REDACTED)
        pos = cur
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    """Redact PuTTY PPK v2/v3 key blocks (multiline or JSON-escaped) and Private-MAC/Lines in O(N)."""
    low = text.lower()
    if (
        "putty-user-key-file-" not in low
        and "private-mac:" not in low
        and "private-hash:" not in low
        and "private-lines:" not in low
    ):
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _PPK_START_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.start()])
        cur = m.end()
        if cur < n and (text[cur : cur + 2] == "\\n" or text[cur : cur + 4] == "\\r\\n"):
            while cur < n:
                if text[cur] == '"' or text[cur] == "\n":
                    break
                if text[cur] == "\\" and cur + 1 < n:
                    cur += 2
                    continue
                cur += 1
            out.append(_REDACTED)
            pos = cur
            continue
        if cur < n and text[cur] == "\n":
            cur += 1
        while cur < n:
            nl = text.find("\n", cur)
            line_end = n if nl == -1 else nl
            line = text[cur:line_end]
            stripped = line.strip()
            if stripped and _PPK_LINE_RE.match(stripped):
                cur = line_end
                if stripped.lower().startswith(("private-mac:", "private-hash:")):
                    break
                if nl != -1:
                    cur = nl + 1
                continue
            break
        out.append(_REDACTED)
        pos = cur
    text = "".join(out)
    text = _PPK_PRIVATE_LINES_RE.sub("Private-Lines: " + _REDACTED, text)
    text = _PPK_PRIVATE_MAC_RE.sub("Private-MAC: " + _REDACTED, text)
    return text


def _redact_der_b64(text: str) -> str:
    """Redact DER-encoded private key base64 blobs (PKCS#8, PKCS#1, EC, OpenSSH) including after '='."""
    if not any(tok in text for tok in ("MII", "MC4CAQAw", "MHcCAQEE", "MIGHAgEA", "b3BlbnNzaC1rZXktdjEA")):
        return text
    return _DER_B64_RE.sub(_REDACTED, text)


def _scan_quoted_end(text: str, quote_pos: int) -> int:
    """Return index right after the closing unescaped quote starting at quote_pos, or len(text)."""
    n = len(text)
    q = text[quote_pos]
    if q == "'":
        close_idx = text.find("'", quote_pos + 1)
        return n if close_idx == -1 else close_idx + 1
    i = quote_pos + 1
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    return n


def _redact_cli_header_flags(text: str) -> str:
    """Redact sensitive HTTP headers passed via -H/--header CLI flags in O(N)."""
    if "-H" not in text and "--header" not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _CLI_HEADER_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.end()])
        val_start = m.end()
        if val_start >= n:
            pos = val_start
            break
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            val_end = _scan_quoted_end(text, val_start)
            has_close = val_end > val_start + 1 and text[val_end - 1] == q
            inner = text[val_start + 1 : val_end - 1] if has_close else text[val_start + 1 : val_end]
            hm = _HEADER_INNER_CAND_RE.match(inner)
            if hm is not None and _is_sensitive_header_name(hm.group("name")):
                out.append(q + hm.group("head") + _REDACTED + (q if has_close else ""))
            else:
                out.append(text[val_start:val_end])
            pos = val_end
        else:
            i = val_start
            while i < n and text[i] not in " \t\n;|&()":
                i += 1
            raw = text[val_start:i]
            hm = _HEADER_INNER_CAND_RE.match(raw)
            if hm is not None and _is_sensitive_header_name(hm.group("name")):
                out.append(hm.group("head") + _REDACTED)
            else:
                out.append(raw)
            pos = i
    return "".join(out)


def _redact_yaml_block_scalars(text: str) -> str:
    """Redact YAML block scalars (|, >, |-, >-, etc.) for sensitive keys in O(N)."""
    if ("|" not in text and ">" not in text) or ":" not in text:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    num_lines = len(lines)
    i = 0
    changed = False
    while i < num_lines:
        line = lines[i]
        m = _YAML_BLOCK_HEADER_RE.match(line.rstrip("\n"))
        if m is None or m.group("key").lower() not in _SECRET_KEYS:
            out.append(line)
            i += 1
            continue
        changed = True
        base_indent = len(m.group("indent"))
        block_end = i + 1
        j = i + 1
        while j < num_lines:
            cand = lines[j]
            if cand.strip() == "":
                j += 1
                continue
            cand_indent = len(cand) - len(cand.lstrip(" \t"))
            if cand_indent > base_indent:
                block_end = j + 1
                j += 1
                continue
            break
        suffix = "\n" if line.endswith("\n") else ""
        dash = m.group("dash") or ""
        out.append("%s%s%s: %s%s" % (m.group("indent"), dash, m.group("key"), _REDACTED, suffix))
        i = block_end
    return "".join(out) if changed else text


def _redact_http_headers_with_re(text: str, cand_re: re.Pattern[str]) -> str:
    """Redact sensitive HTTP headers matched by cand_re (multiline, obs-fold, quoted, JSON-escaped) in O(N)."""
    out: list[str] = []
    n = len(text)
    pos = 0
    changed = False
    while pos < n:
        m = cand_re.search(text, pos)
        if m is None:
            if changed:
                out.append(text[pos:])
            break
        if not _is_sensitive_header_name(m.group("name")):
            if changed:
                out.append(text[pos : m.end()])
            pos = m.end()
            continue

        start = m.start()
        val_start = m.end()
        if not changed:
            out.append(text[:start])
            changed = True
        else:
            out.append(text[pos:start])

        prev_char = text[start - 1] if start > 0 else ""
        prev_two = text[start - 2 : start] if start >= 2 else ""

        if prev_two == "\\n" or prev_char == '"':
            i = val_start
            while i < n:
                ch = text[i]
                if ch == '"' or ch == "\n":
                    break
                if ch == "\\" and i + 1 < n:
                    if text[i : i + 4] == "\\r\\n" or text[i : i + 2] == "\\n":
                        nl_len = 4 if text[i : i + 4] == "\\r\\n" else 2
                        nxt = i + nl_len
                        if nxt < n and (text[nxt] in (" ", "\t") or text[nxt : nxt + 2] == "\\t"):
                            i = nxt + (2 if text[nxt : nxt + 2] == "\\t" else 1)
                            continue
                        break
                    i += 2
                    continue
                i += 1
            if i == val_start:
                out.append(text[start:val_start])
            else:
                sep = " " if m.group("sp") else ""
                out.append(m.group("head") + sep + _REDACTED)
            pos = i
            continue

        if prev_char == "'":
            i = val_start
            while i < n and text[i] not in ("'", "\n"):
                i += 1
            if i == val_start:
                out.append(text[start:val_start])
            else:
                sep = " " if m.group("sp") else ""
                out.append(m.group("head") + sep + _REDACTED)
            pos = i
            continue

        nl = text.find("\n", val_start)
        line_end = n if nl == -1 else nl
        if line_end == val_start:
            out.append(text[start:val_start])
            pos = val_start
            continue
        end = line_end
        while end < n and text[end] == "\n" and end + 1 < n and text[end + 1] in (" ", "\t"):
            next_nl = text.find("\n", end + 1)
            end = n if next_nl == -1 else next_nl
        sep = " " if m.group("sp") else ""
        out.append(m.group("head") + sep + _REDACTED)
        pos = end
    return "".join(out) if changed else text


def _redact_http_headers(text: str) -> str:
    """Redact sensitive HTTP headers (single-token and multi-space names like API  Key:) in O(N)."""
    if ":" not in text:
        return text
    text = _redact_http_headers_with_re(text, _HTTP_HEADER_CAND_RE)
    low = text.lower()
    if "key" in low or "token" in low:
        text = _redact_http_headers_with_re(text, _HTTP_HEADER_MULTIWORD_RE)
    return text


def _redact_json_and_yaml_inline(text: str) -> str:
    """Redact JSON (normal and backslash-escaped) and inline YAML secret key-value pairs in O(N)."""
    if ":" not in text:
        return text

    if '"' in text or "'" in text:
        out: list[str] = []
        n = len(text)
        pos = 0
        changed = False
        while pos < n:
            m = _JSON_KEY_CAND_RE.search(text, pos)
            if m is None:
                if changed:
                    out.append(text[pos:])
                break
            if m.group("key").lower() not in _SECRET_KEYS:
                if changed:
                    out.append(text[pos : m.end()])
                pos = m.end()
                continue
            if not changed:
                out.append(text[: m.end()])
                changed = True
            else:
                out.append(text[pos : m.end()])
            val_start = m.end()
            if val_start >= n:
                pos = val_start
                break
            esc = m.group("esc")
            if esc == "\\":
                if text[val_start : val_start + 2] == '\\"':
                    i = val_start + 2
                    closed = False
                    while i < n:
                        if text[i] == "\n":
                            break
                        if text[i] == "\\":
                            bs = 1
                            while i + bs < n and text[i + bs] == "\\":
                                bs += 1
                            if i + bs < n and text[i + bs] == '"':
                                if bs == 1:
                                    i += 2
                                    closed = True
                                    break
                                i += bs + 1
                                continue
                            i += bs
                            continue
                        i += 1
                    out.append('\\"' + _REDACTED + ('\\"' if closed else ""))
                    pos = i
                    continue
            elif text[val_start] in ('"', "'"):
                q = text[val_start]
                val_end = _scan_quoted_end(text, val_start)
                has_close = val_end > val_start + 1 and text[val_end - 1] == q
                out.append(q + _REDACTED + (q if has_close else ""))
                pos = val_end
                continue

            if text[val_start] in ("{", "["):
                pos = val_start
                continue
            sm = _JSON_UNQUOTED_SCALAR_RE.match(text, val_start)
            if sm is not None and sm.group(0).lower() not in ("null", "true", "false"):
                out.append('"' + _REDACTED + '"')
                pos = sm.end()
            else:
                pos = val_start
        if changed:
            text = "".join(out)

    lines = text.splitlines(keepends=True)
    y_out: list[str] = []
    y_changed = False
    for line in lines:
        raw_line = line.rstrip("\n")
        ym = _YAML_INLINE_CAND_RE.match(raw_line)
        if ym is None or ym.group("key").lower() not in _SECRET_KEYS:
            y_out.append(line)
            continue
        val = ym.group("val").strip()
        if (
            not val
            or val.lower() in ("null", "~", "true", "false")
            or val in ('""', "''")
            or val.startswith("{")
            or (val.startswith("[") and not val.startswith(_REDACTED))
        ):
            y_out.append(line)
            continue
        y_changed = True
        suffix = "\n" if line.endswith("\n") else ""
        y_out.append("%s%s: %s%s" % (ym.group("prefix"), ym.group("key"), _REDACTED, suffix))
    return "".join(y_out) if y_changed else text


def _is_non_cred_u_cmd(cmd: str) -> bool:
    return cmd in _CLI_NON_CRED_U_CMDS or cmd.startswith("python")


def _redact_cli_value_token(tok: str) -> str:
    if len(tok) >= 2 and tok[0] in ('"', "'") and tok[-1] == tok[0]:
        return tok[0] + _REDACTED + tok[0]
    return _REDACTED


def _extract_segment_cmd(seg: str) -> str:
    """Return normalized command-head name for a shell segment in O(1) tokens."""
    cmd = ""
    for m in _CLI_HEAD_TOK_RE.finditer(seg):
        tok = m.group(0)
        if "=" in tok and _ENV_ASSIGN_RE.match(tok):
            continue
        base = tok.strip("\"'").rsplit("/", 1)[-1].lower()
        if base in _CLI_WRAPPERS:
            continue
        if tok.startswith("-"):
            return ""
        cmd = base
        break
    if cmd in _CLI_SHELL_WRAP_CMDS:
        sm = _CLI_SUBCMD_CRED_RE.search(seg)
        if sm is not None:
            return sm.group("subcmd").lower()
    return cmd


def _redact_cli_segment(seg: str) -> str:
    """Redact sensitive CLI flags in one shell command segment in C-speed O(N)."""
    has_long = "--" in seg
    has_u = "-u" in seg
    has_U = "-U" in seg
    if not (has_long or has_u or has_U):
        return seg

    cmd = _extract_segment_cmd(seg)
    is_cred_u = cmd in _CLI_U_CRED_CMDS
    is_non_cred_u = _is_non_cred_u_cmd(cmd)
    is_numeric_user = cmd in _CLI_NUMERIC_USER_CMDS

    if not has_long and is_non_cred_u:
        return seg
    if not has_long and not is_cred_u and not has_U and ":" not in seg:
        return seg
    if not has_long and is_cred_u and '"' not in seg and "'" not in seg:
        return _CLI_SHORT_U_UNQUOTED_RE.sub(r"\g<sflag>\g<sep>" + _REDACTED, seg)

    def _repl(m: re.Match[str]) -> str:
        lflag = m.group("lflag")
        if lflag is not None:
            flag_low = lflag.lower()
            val = m.group("lval") if m.group("leq") is not None else m.group("lsval")
            sep = "=" if m.group("leq") is not None else (m.group("lsp") or " ")
            if flag_low in _CLI_ALWAYS_SECRET_FLAGS:
                return lflag + sep + _redact_cli_value_token(val)
            if flag_low == "--user":
                unq = val.strip("\"'")
                if is_numeric_user and (unq.isdigit() or unq in ("all", "current")):
                    return m.group(0)
                return lflag + sep + _redact_cli_value_token(val)
            return m.group(0)

        sflag = m.group("sflag")
        if m.group("ssp") is not None:
            sep = m.group("ssp")
            val = m.group("ssval")
        else:
            sep = m.group("seq") or ""
            val = m.group("sval")
        if is_cred_u:
            return sflag + sep + _redact_cli_value_token(val)
        if is_non_cred_u:
            return m.group(0)
        if sflag == "-U" or ":" in val:
            return sflag + sep + _redact_cli_value_token(val)
        return m.group(0)

    return _CLI_FLAG_SUB_RE.sub(_repl, seg)


def _redact_cli_flags(text: str) -> str:
    """Redact sensitive CLI flags with strict O(N) monotonic command-head tracking across shell segments."""
    if "--" not in text and "-u" not in text and "-U" not in text:
        return text
    return _CLI_SEGMENT_RE.sub(lambda m: _redact_cli_segment(m.group(0)), text)


def _find_next_at_marker(text: str, pos: int) -> int:
    """Return index of the next '@', '%40', or '%2540' at or after pos, or len(text)."""
    m = _URI_AT_MARK_RE.search(text, pos)
    return len(text) if m is None else m.start()


def _rfind_last_at_marker(text: str, start: int, end: int) -> tuple[int, int]:
    """Return (index, length) of the last '@', '%40', or '%2540' in text[start:end] in C-speed, or (-1, 0)."""
    best = -1
    best_len = 0
    for marker in ("@", "%40", "%2540"):
        idx = text.rfind(marker, start, end)
        if idx > best:
            best = idx
            best_len = len(marker)
    return best, best_len


def _is_ipv6_host(host: str) -> bool:
    """Return True if host is a bracketed IPv6 literal (with optional numeric port), never [REDACTED]."""
    if not host.startswith("[") or ":" not in host:
        return False
    close = host.find("]")
    if close == -1 or ":" not in host[1:close]:
        return False
    return _URI_IPV6_HOST_RE.match(host) is not None


def _is_redacted_host_prefix(host: str) -> bool:
    """Return True if host starts with [REDACTED] (raw or 1x/2x percent-encoded)."""
    if not host:
        return False
    if host.startswith(_REDACTED):
        return True
    if host[0] == "%":
        return host.upper().startswith(_ENC_REDACTED_PREFIXES)
    return False


def _is_smuggled_secret_tail(tok: str) -> bool:
    """Return True if a whitespace-separated token after [REDACTED] looks like a smuggled secret."""
    if not tok:
        return False
    if "://" in tok:
        return False
    low = tok.lower()
    if low.startswith(("mailto:", "http:", "https:", "http/", "ftp:", "file:", "ssh:", "git:", "git@")):
        return False
    if tok.startswith(("-", "/", "./", "../", "~/")):
        return False
    if tok.endswith(":"):
        return False
    if low in _SMUGGLED_TAIL_SKIP_WORDS or _is_sensitive_header_name(tok):
        return False
    if "=" in tok and _PARAM_KV_NON_PADDING_RE.match(tok):
        return False

    core = tok.rstrip(".,;)")
    if not core:
        return False
    if core.lower() in _SMUGGLED_TAIL_SKIP_WORDS:
        return False

    has_digit = False
    has_lower = False
    has_upper = False
    has_inner_upper = False
    has_sym = False
    for idx, ch in enumerate(core):
        if ch.isdigit():
            has_digit = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            has_upper = True
            if idx > 0:
                has_inner_upper = True
        elif ch in _SMUGGLED_TAIL_SYMS:
            has_sym = True

    if has_digit and (has_lower or has_upper):
        return True
    if has_lower and has_inner_upper:
        return True
    if has_sym:
        return True
    if len(core) >= 16 and core.isalnum():
        return True
    return False


def _consume_smuggled_tail(text: str, pos: int, stop_chars: frozenset[str]) -> int:
    """Consume space-separated repeated [REDACTED] or smuggled secret tokens in strict O(N)."""
    n = len(text)
    cur = pos
    while cur < n:
        ws = cur
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws == cur or ws >= n:
            break
        if text.startswith(_REDACTED, ws):
            end = ws + len(_REDACTED)
            while end < n and text[end] not in stop_chars:
                if text[end] == "[" and text.startswith(_REDACTED, end):
                    end += len(_REDACTED)
                    continue
                if text[end] in "[]":
                    break
                end += 1
            cur = end
            continue
        end = ws
        while end < n and text[end] not in stop_chars and text[end] not in "[]":
            end += 1
        if end == ws:
            break
        tok = text[ws:end]
        if _is_smuggled_secret_tail(tok):
            cur = end
            continue
        break
    return cur


def _is_host_like_authority(host: str) -> bool:
    """Return True if host looks like a real hostname/IP (dotted FQDN, localhost[:port], or IPv6)."""
    if not host or _is_redacted_host_prefix(host):
        return False
    if _is_ipv6_host(host):
        return True
    base = host.split(":", 1)[0].split("%", 1)[0].lower()
    return "." in base or base == "localhost"


def _redact_uris_and_bare_creds(text: str) -> str:
    """Redact URI userinfo (raw, backslashed, =//, 1x/2x pct-encoded) and bare creds in strict O(N)."""
    n = len(text)
    has_pct_at = "%40" in text or "%2540" in text
    if has_pct_at:
        next_at = _find_next_at_marker(text, 0)
    else:
        raw_at = text.find("@")
        next_at = n if raw_at == -1 else raw_at
    if next_at == n:
        return text

    out: list[str] = []
    pos = 0
    changed = False
    cached_tok_end = -1
    cached_stop_mode = -1
    cached_last_at = -1
    cached_last_at_len = 0
    cached_last_at_valid = False
    cached_at_host_like = False

    while pos < n:
        m = _URI_OPENER_RE.search(text, pos)
        if m is None:
            if changed:
                out.append(text[pos:])
            break
        if next_at < m.end():
            if has_pct_at:
                next_at = _find_next_at_marker(text, m.end())
            else:
                raw_at = text.find("@", m.end())
                next_at = n if raw_at == -1 else raw_at
            if next_at == n:
                if changed:
                    out.append(text[pos:])
                break

        opener = m.group(0)
        opener_up = opener.upper()
        is_eq = opener.startswith("=")
        if "%252F" in opener_up:
            enc_level = 2
            stop_mode = 3
            stop_re = _URI_STOP_ENC2_RE
        elif "%2F" in opener_up:
            enc_level = 1
            stop_mode = 2
            stop_re = _URI_STOP_ENC1_RE
        elif is_eq:
            enc_level = 0
            stop_mode = 1
            stop_re = _URI_STOP_EQ_RE
        else:
            enc_level = 0
            stop_mode = 0
            stop_re = _URI_STOP_RAW_RE

        auth_start = m.end()

        if auth_start >= cached_tok_end or cached_stop_mode != stop_mode:
            sm = stop_re.search(text, auth_start)
            cached_tok_end = n if sm is None else sm.start()
            cached_stop_mode = stop_mode
            cached_last_at_valid = False
            cached_at_host_like = False
        tok_end = cached_tok_end

        if next_at >= tok_end:
            if changed:
                out.append(text[pos:tok_end])
            pos = tok_end
            continue

        slash_m = _URI_SLASH_RES[enc_level].search(text, auth_start, tok_end)
        auth_limit = tok_end if slash_m is None else slash_m.start()

        if has_pct_at:
            last_at_idx, last_at_len = _rfind_last_at_marker(text, auth_start, auth_limit)
        else:
            last_at_idx = text.rfind("@", auth_start, auth_limit)
            last_at_len = 1 if last_at_idx != -1 else 0
        if last_at_idx != -1:
            at_end = last_at_idx + last_at_len
            if slash_m is not None:
                mid_host = text[at_end:auth_limit]
                if not _is_host_like_authority(mid_host):
                    if not cached_last_at_valid:
                        if has_pct_at:
                            cached_last_at, cached_last_at_len = _rfind_last_at_marker(text, auth_start, tok_end)
                        else:
                            cached_last_at = text.rfind("@", auth_start, tok_end)
                            cached_last_at_len = 1 if cached_last_at != -1 else 0
                        cached_last_at_valid = True
                        if cached_last_at != -1:
                            after_at_pos = cached_last_at + cached_last_at_len
                            next_sl = _URI_SLASH_RES[enc_level].search(text, after_at_pos, tok_end)
                            at_host = text[after_at_pos : (tok_end if next_sl is None else next_sl.start())]
                            cached_at_host_like = _is_host_like_authority(at_host)
                        else:
                            cached_at_host_like = False
                    if cached_last_at >= slash_m.end():
                        sl_end = slash_m.end()
                        extend = (
                            mid_host == ""
                            or cached_at_host_like
                            or sl_end == cached_last_at
                            or _URI_ONLY_SLASHES_RES[enc_level].fullmatch(text, sl_end, cached_last_at) is not None
                        )
                        if extend:
                            last_at_idx, last_at_len = cached_last_at, cached_last_at_len
                            at_end = last_at_idx + last_at_len
            if not changed:
                out.append(text[:auth_start])
                changed = True
            else:
                out.append(text[pos:auth_start])
            out.append(_REDACTED)
            out.append(text[last_at_idx:at_end])
            pos = at_end
            continue

        if slash_m is not None:
            first_slash = slash_m.start()
            first_slash_end = slash_m.end()
            host_part = text[auth_start:first_slash]
            is_slash_only_pw = False
            redact_from_opener = False
            if _is_redacted_host_prefix(host_part):
                is_slash_only_pw = True
            elif host_part == "" and not opener_up.startswith("FILE"):
                is_slash_only_pw = True
                if not is_eq:
                    scheme_low = opener.split(":", 1)[0].split("%", 1)[0].lower()
                    if scheme_low not in _KNOWN_URI_SCHEMES:
                        redact_from_opener = True
            elif not _is_ipv6_host(host_part):
                colon_m = _URI_COLON_RES[enc_level].search(text, auth_start, first_slash)
                if colon_m is not None:
                    port_part = text[colon_m.end() : first_slash]
                    if not (1 <= len(port_part) <= 5 and port_part.isdigit()):
                        is_slash_only_pw = True

            if not is_slash_only_pw and not opener_up.startswith("FILE"):
                host_looks_bare = not _is_host_like_authority(host_part)
                has_extra_slash_next = first_slash_end < tok_end and text[first_slash_end] in ("/", "\\", "%")
                if host_looks_bare or has_extra_slash_next:
                    if not cached_last_at_valid:
                        if has_pct_at:
                            cached_last_at, cached_last_at_len = _rfind_last_at_marker(text, auth_start, tok_end)
                        else:
                            cached_last_at = text.rfind("@", auth_start, tok_end)
                            cached_last_at_len = 1 if cached_last_at != -1 else 0
                        cached_last_at_valid = True
                        if cached_last_at != -1:
                            after_at_pos = cached_last_at + cached_last_at_len
                            next_sl = _URI_SLASH_RES[enc_level].search(text, after_at_pos, tok_end)
                            at_host = text[after_at_pos : (tok_end if next_sl is None else next_sl.start())]
                            cached_at_host_like = _is_host_like_authority(at_host)
                        else:
                            cached_at_host_like = False
                    if cached_last_at >= first_slash_end:
                        if first_slash_end == cached_last_at:
                            if host_looks_bare:
                                is_slash_only_pw = True
                        elif (
                            _URI_ONLY_SLASHES_RES[enc_level].fullmatch(text, first_slash_end, cached_last_at)
                            is not None
                        ):
                            is_slash_only_pw = True
                        elif host_looks_bare and cached_at_host_like:
                            is_slash_only_pw = True

            if is_slash_only_pw:
                if not cached_last_at_valid:
                    if has_pct_at:
                        cached_last_at, cached_last_at_len = _rfind_last_at_marker(text, auth_start, tok_end)
                    else:
                        cached_last_at = text.rfind("@", auth_start, tok_end)
                        cached_last_at_len = 1 if cached_last_at != -1 else 0
                    cached_last_at_valid = True
                    cached_at_host_like = False
                if cached_last_at >= first_slash_end:
                    at_end = cached_last_at + cached_last_at_len
                    cut_start = m.start() if redact_from_opener else auth_start
                    if not changed:
                        out.append(text[:cut_start])
                        changed = True
                    else:
                        out.append(text[pos:cut_start])
                    out.append(_REDACTED)
                    out.append(text[cached_last_at:at_end])
                    pos = at_end
                    continue

            if changed:
                out.append(text[pos:first_slash_end])
            pos = first_slash_end
            continue

        if changed:
            out.append(text[pos:tok_end])
        pos = tok_end

    if changed:
        text = "".join(out)

    has_raw_at = "@" in text
    has_pct_at = "%40" in text or "%2540" in text
    if not has_raw_at and not has_pct_at:
        return text
    if ":" not in text and "@/" not in text and "@\\" not in text and "/@" not in text and not has_pct_at:
        if "@%2f" not in text.lower():
            return text

    b_out: list[str] = []
    bn = len(text)
    bpos = 0
    b_changed = False
    while bpos < bn:
        if has_pct_at:
            at_m = _URI_AT_MARK_RE.search(text, bpos)
            if at_m is None:
                if b_changed:
                    b_out.append(text[bpos:])
                break
            at_idx = at_m.start()
            at_len = at_m.end() - at_idx
        else:
            at_idx = text.find("@", bpos)
            if at_idx == -1:
                if b_changed:
                    b_out.append(text[bpos:])
                break
            at_len = 1
            if (
                at_idx >= 12
                and text[at_idx - 12 : at_idx] == "//[REDACTED]"
                and (at_idx + 1 >= bn or text[at_idx + 1] not in ("/", "\\", "%"))
            ):
                if b_changed:
                    b_out.append(text[bpos : at_idx + 1])
                bpos = at_idx + 1
                continue

        t_start = at_idx
        while t_start > bpos and text[t_start - 1] not in _BARE_TOK_STOP:
            t_start -= 1
        t_end = at_idx + at_len
        while t_end < bn and text[t_end] not in _BARE_TOK_STOP:
            t_end += 1

        tok = text[t_start:t_end]
        if "://" in tok or ":\\/" in tok:
            if b_changed:
                b_out.append(text[bpos:t_end])
            bpos = t_end
            continue
        if "%" in tok:
            tok_low = tok.lower()
            if "%3a%2f%2f" in tok_low or "%253a%252f%252f" in tok_low:
                if b_changed:
                    b_out.append(text[bpos:t_end])
                bpos = t_end
                continue

        if has_pct_at:
            last_at, last_at_len = _rfind_last_at_marker(text, t_start, t_end)
        else:
            last_at = text.rfind("@", t_start, t_end)
            last_at_len = 1 if last_at != -1 else 0
        after_at = last_at + last_at_len
        if last_at <= t_start or after_at >= t_end or not (text[after_at].isalnum() or text[after_at] in "_[-"):
            if b_changed:
                b_out.append(text[bpos:t_end])
            bpos = t_end
            continue

        cred = text[t_start:last_at]
        redact_start = -1
        if _BARE_AT_SLASH_RE.search(cred) is not None:
            redact_start = t_start
        elif ":" in cred:
            colon_idx = cred.find(":")
            slash_idx = cred.find("/")
            if slash_idx != -1 and slash_idx < colon_idx:
                rel_start = cred.rfind("/", 0, colon_idx) + 1
                sub_cred = cred[rel_start:]
            else:
                rel_start = 0
                sub_cred = cred
            user_part, pass_part = sub_cred.split(":", 1)
            if user_part and pass_part and user_part.lower() not in _BARE_CRED_EXEMPT_PREFIXES:
                is_host_port = False
                if "/" in pass_part:
                    before_sl = pass_part.split("/", 1)[0]
                    if 1 <= len(before_sl) <= 5 and before_sl.isdigit() and not _is_redacted_host_prefix(user_part):
                        is_host_port = True
                if not is_host_port:
                    redact_start = t_start + rel_start
        elif cred.endswith("/"):
            pre = cred.rstrip("/")
            if "/" not in pre and (not pre or not _is_host_like_authority(pre)):
                after_sl = text.find("/", after_at, t_end)
                after_host = text[after_at : (t_end if after_sl == -1 else after_sl)]
                if _is_host_like_authority(after_host):
                    redact_start = t_start

        if redact_start != -1:
            if not b_changed:
                b_out.append(text[:redact_start])
                b_changed = True
            else:
                b_out.append(text[bpos:redact_start])
            b_out.append(_REDACTED)
            b_out.append(text[last_at:t_end])
            bpos = t_end
            continue

        if b_changed:
            b_out.append(text[bpos:t_end])
        bpos = t_end
    return "".join(b_out) if b_changed else text


def _redact_dbl_slash_redacted_tail(text: str) -> str:
    """Redact smuggled secret tails following // [REDACTED] or //[REDACTED] (raw or encoded) in O(N)."""
    has_raw_red = _REDACTED in text
    has_enc_red = "%5b" in text or "%5B" in text or "%255b" in text or "%255B" in text
    if not has_raw_red and not has_enc_red:
        return text

    if "//" in text and has_raw_red:
        out: list[str] = []
        n = len(text)
        pos = 0
        changed = False
        while pos < n:
            dm = _DBL_SLASH_RED_CAND_RE.search(text, pos)
            if dm is None:
                if changed:
                    out.append(text[pos:])
                break
            idx = dm.start()
            red_end = dm.end()
            ws = red_end - len(_REDACTED)
            slash_end = ws
            while slash_end > idx and text[slash_end - 1] in (" ", "\t"):
                slash_end -= 1
            if red_end >= n:
                if changed:
                    out.append(text[pos:red_end])
                pos = red_end
                continue

            att_end = red_end
            while att_end < n and text[att_end] not in _DBL_SLASH_STOP and text[att_end] not in "[]@/":
                att_end += 1

            ws2 = att_end
            while ws2 < n and text[ws2] in (" ", "\t"):
                ws2 += 1
            if ws2 > att_end and ws2 < n and idx > 0 and text[idx - 1] in (":", "="):
                tok_end = ws2
                while tok_end < n and text[tok_end] not in _DBL_SLASH_STOP and text[tok_end] not in "[]":
                    tok_end += 1
                cand = text[ws2:tok_end]
                if cand and "://" not in cand and not cand.lower().startswith("mailto:"):
                    at_idx, _ = _rfind_last_at_marker(text, ws2, tok_end)
                    if at_idx > ws2:
                        if not changed:
                            out.append(text[:slash_end])
                            changed = True
                        else:
                            out.append(text[pos:slash_end])
                        out.append(_REDACTED)
                        pos = at_idx
                        continue

            tail_end = _consume_smuggled_tail(text, att_end, _DBL_SLASH_STOP)
            if att_end > red_end or tail_end > att_end:
                if not changed:
                    out.append(text[:ws])
                    changed = True
                else:
                    out.append(text[pos:ws])
                out.append(_REDACTED)
                pos = tail_end
                continue

            if changed:
                out.append(text[pos:red_end])
            pos = red_end
        if changed:
            text = "".join(out)

    if "%" in text:
        low = text.lower()
        if "%2f%2f" in low or "%252f%252f" in low:
            e_out: list[str] = []
            en = len(text)
            epos = 0
            e_changed = False
            while epos < en:
                em = _ENC_DBL_SLASH_RE.search(text, epos)
                if em is None:
                    if e_changed:
                        e_out.append(text[epos:])
                    break
                enc_level = 2 if "%252f" in em.group(0).lower() else 1
                ws = em.end()
                while ws < en:
                    if text[ws] in (" ", "\t"):
                        ws += 1
                    elif text[ws : ws + 3].upper() == "%20":
                        ws += 3
                    elif enc_level >= 2 and text[ws : ws + 5].upper() == "%2520":
                        ws += 5
                    else:
                        break
                red_len = 0
                for pfx in _ENC_REDACTED_PREFIXES:
                    if text[ws : ws + len(pfx)].upper() == pfx:
                        red_len = len(pfx)
                        break
                if red_len == 0:
                    if e_changed:
                        e_out.append(text[epos : em.end()])
                    epos = em.end()
                    continue
                red_end = ws + red_len
                tail_end = _consume_encoded_smuggled_tail(text, red_end, enc_level, False)
                if tail_end > red_end:
                    if not e_changed:
                        e_out.append(text[: em.end()])
                        e_changed = True
                    else:
                        e_out.append(text[epos : em.end()])
                    e_out.append(_REDACTED)
                    epos = tail_end
                    continue
                if e_changed:
                    e_out.append(text[epos:red_end])
                epos = red_end
            if e_changed:
                text = "".join(e_out)

    return text


def _scan_encoded_param_end(text: str, start: int, enc_level: int, is_matrix: bool) -> int:
    """Scan linearly to the end of a percent-encoded query/matrix/fragment param value."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch in " \t\n\r&;#?\"'<>(),{}\\" or (is_matrix and ch == "/"):
            break
        if ch == "[":
            if text.startswith(_REDACTED, i):
                i += len(_REDACTED)
                continue
            break
        if ch == "]":
            break
        if ch == "%":
            seg3 = text[i : i + 3].upper()
            if seg3 in ("%26", "%23", "%3B", "%3F", "%20", "%09", "%0A", "%0D", "%22", "%27"):
                break
            if is_matrix and seg3 == "%2F":
                break
            if enc_level >= 2:
                seg5 = text[i : i + 5].upper()
                if seg5 in ("%2526", "%2523", "%253B", "%253F", "%2520", "%2522", "%2527"):
                    break
                if is_matrix and seg5 == "%252F":
                    break
        i += 1
    return i


def _consume_encoded_smuggled_tail(text: str, pos: int, enc_level: int, is_matrix: bool) -> int:
    """Consume encoded-space (%20/%2520/space) separated smuggled secret tokens in O(N)."""
    n = len(text)
    cur = pos
    while cur < n:
        ws = cur
        while ws < n:
            if text[ws] in (" ", "\t"):
                ws += 1
            elif text[ws : ws + 3].upper() == "%20":
                ws += 3
            elif enc_level >= 2 and text[ws : ws + 5].upper() == "%2520":
                ws += 5
            else:
                break
        if ws == cur or ws >= n:
            break
        cand_end = _scan_encoded_param_end(text, ws, enc_level, is_matrix)
        if cand_end == ws:
            break
        cand = text[ws:cand_end]
        if cand.upper() in _ENC_REDACTED_PREFIXES:
            cur = cand_end
            continue
        at_idx, _ = _rfind_last_at_marker(text, ws, cand_end)
        if at_idx > ws and "://" not in cand:
            cur = at_idx
            break
        if _is_smuggled_secret_tail(cand):
            cur = cand_end
            continue
        break
    return cur


def _redact_params(text: str) -> str:
    """Redact sensitive query, matrix, fragment, and bare key=value parameters in O(N)."""
    if "=" not in text and "%3D" not in text and "%3d" not in text and "%253D" not in text and "%253d" not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    changed = False
    while pos < n:
        m = _PARAM_CAND_RE.search(text, pos)
        if m is None:
            if changed:
                out.append(text[pos:])
            break
        key_low = m.group("key").lower()
        if key_low not in _SENSITIVE_PARAM_KEYS:
            if changed:
                out.append(text[pos : m.end()])
            pos = m.end()
            continue

        if not changed:
            out.append(text[: m.end()])
            changed = True
        else:
            out.append(text[pos : m.end()])
        val_start = m.end()
        if val_start >= n:
            pos = val_start
            break

        eq = m.group("eq")
        enc_level = 2 if eq.upper() == "%253D" else (1 if eq.upper() == "%3D" else 0)
        is_matrix = m.start() > 0 and text[m.start() - 1] == ";"

        if enc_level > 0:
            val_end = _scan_encoded_param_end(text, val_start, enc_level, is_matrix)
            if val_end > val_start:
                val_end = _consume_encoded_smuggled_tail(text, val_end, enc_level, is_matrix)
                out.append(_REDACTED)
            pos = val_end
            continue

        ws_end = val_start
        while ws_end < n and text[ws_end] in (" ", "\t"):
            ws_end += 1
        if ws_end > val_start:
            if (
                ws_end >= n
                or text[ws_end] in "\n&;#?\"'<>(),{}]"
                or (text[ws_end] == "[" and not text.startswith(_REDACTED, ws_end))
                or _PARAM_KV_LOOKAHEAD_RE.match(text, ws_end)
            ):
                out.append(text[val_start:ws_end])
                pos = ws_end
                continue
            val_start = ws_end

        if text[val_start] in ('"', "'"):
            q = text[val_start]
            val_end = _scan_quoted_end(text, val_start)
            has_close = val_end > val_start + 1 and text[val_end - 1] == q
            out.append(q + _REDACTED + (q if has_close else ""))
            pos = val_end
            continue

        stop_chars = _PARAM_MATRIX_STOP if is_matrix else _PARAM_RAW_STOP
        if key_low in ("authorization", "proxy_authorization", "proxy-authorization"):
            am = _PARAM_AUTH_SCHEME_RE.match(text, val_start)
            if am is not None:
                out.append(_REDACTED)
                pos = _consume_smuggled_tail(text, am.end(), stop_chars)
                continue

        vm = (_PARAM_MATRIX_VAL_RE if is_matrix else _PARAM_RAW_VAL_RE).match(text, val_start)
        if vm is None:
            pos = val_start
            continue
        out.append(_REDACTED)
        pos = _consume_smuggled_tail(text, vm.end(), stop_chars)
    return "".join(out) if changed else text


def _redact_auth_schemes_with_re(text: str, scheme_re: re.Pattern[str]) -> str:
    """Redact auth-scheme matches plus any smuggled secret tails in strict O(N)."""
    out: list[str] = []
    n = len(text)
    pos = 0
    changed = False
    while pos < n:
        m = scheme_re.search(text, pos)
        if m is None:
            if changed:
                out.append(text[pos:])
            break
        end_pos = _consume_smuggled_tail(text, m.end(), _AUTH_SCHEME_STOP)
        if not changed:
            out.append(text[: m.start()])
            changed = True
        else:
            out.append(text[pos : m.start()])
        out.append(m.group("scheme") + " " + _REDACTED)
        pos = end_pos
    return "".join(out) if changed else text


def _redact_auth_schemes(text: str) -> str:
    """Redact standalone auth schemes and no-colon key headers without greedy '.*' in O(N)."""
    low = text.lower()
    if "=" in text and ("digest" in low or "aws4-hmac-sha256" in low):
        text = _AUTH_SCHEME_KV_RE.sub(lambda m: m.group("scheme") + " " + _REDACTED, text)
        low = text.lower()
    if any(tok in low for tok in _AUTH_SCHEME_SIMPLE_MARKERS):
        text = _redact_auth_schemes_with_re(text, _AUTH_SCHEME_SIMPLE_RE)
        low = text.lower()
    if _REDACTED in text and "token" in low:
        text = _redact_auth_schemes_with_re(text, _AUTH_SCHEME_TOKEN_RED_RE)
    return text


def _has_token_marker(text: str) -> bool:
    """Fast grouped substring prefilter so token regex is skipped when no prefix exists."""
    if "." in text and any(m in text for m in _TOKEN_DOT_MARKERS):
        return True
    if "_" in text and any(m in text for m in _TOKEN_UNDERSCORE_MARKERS):
        return True
    if "-" in text and any(m in text for m in _TOKEN_DASH_MARKERS):
        return True
    if "A" in text and any(m in text for m in _TOKEN_PLAIN_MARKERS):
        return True
    return False


def _redact_tokens_and_webhooks(text: str) -> str:
    """Redact Slack/Discord webhooks, JWTs, PyPI/SendGrid/Discord/cloud tokens in O(N)."""
    if "slack" in text or "SLACK" in text or "Slack" in text:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group("prefix") + _REDACTED, text)
    if "discord" in text or "DISCORD" in text or "Discord" in text:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group("prefix") + _REDACTED, text)
    if _has_token_marker(text):
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if "." in text and ("M" in text or "N" in text or "O" in text):
        text = _DISCORD_BOT_TOKEN_RE.sub(_REDACTED, text)
    return text


def sanitize_diagnostic(text: Any) -> str:
    """Sanitize diagnostic strings in O(N), idempotently stripping controls and redacting secrets."""
    if type(text) is not str:
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        elif text is None:
            return ""
        else:
            text = str(text)
    if not text:
        return ""

    text = _strip_ansi_and_controls(text)
    text = _collapse_redacted_brackets(text)
    text = _redact_pem_blocks(text)
    text = _redact_putty_ppk(text)
    text = _redact_der_b64(text)
    text = _redact_cli_header_flags(text)
    text = _redact_yaml_block_scalars(text)
    text = _redact_http_headers(text)
    text = _redact_json_and_yaml_inline(text)
    text = _redact_cli_flags(text)
    text = _redact_uris_and_bare_creds(text)
    text = _redact_dbl_slash_redacted_tail(text)
    text = _redact_params(text)
    text = _redact_auth_schemes(text)
    text = _redact_tokens_and_webhooks(text)
    text = _collapse_redacted_brackets(text)
    return text


def _format_diagnostic(text: Any, max_chars: int = _MAX_DIAGNOSTIC_CHARS) -> str:
    """Sanitize BEFORE truncating so secrets straddling a cut point can never leak."""
    sanitized = sanitize_diagnostic(text).strip()
    if len(sanitized) <= max_chars:
        return sanitized
    return sanitized[:max_chars] + "...[truncated]"


def _coerce_command_output(value: Any) -> str:
    """Normalize command stdout/stderr into a str safely."""
    if type(value) is str:
        return value
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    raise ValueError("command output must be a string")


def find_status_line(stdout: Any) -> str:
    """Return the last STATUS line from repair stdout, or ""."""
    if type(stdout) is not str:
        return ""
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith("STATUS "):
            return stripped
    return ""


def parse_status_line(line: Any) -> dict[str, str | None] | None:
    """Parse a STATUS line into a dict; None when the line does not match."""
    if type(line) is not str:
        return None
    cleaned = line.strip(" \r\n")
    if not cleaned or _has_forbidden_control_chars(cleaned):
        return None
    match = STATUS_RE.match(cleaned)
    if not match:
        return None
    return match.groupdict()


def is_healthy(parsed: Any) -> bool:
    """Match device_tier.parse_heal — open port or Fire OS skip."""
    if type(parsed) is not dict:
        return False
    port = parsed.get("port")
    return type(port) is str and port in ("open", "skip")


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            repair_script=dict(type="path"),
            termux_prefix=dict(type="str", default="/data/data/com.termux/files/usr"),
            fail_on_unhealthy=dict(type="bool", default=False),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        prefix = _validate_exec_path(module.params.get("termux_prefix"), "termux_prefix")
        home = _resolve_home_dir()
        raw_script = module.params.get("repair_script")
        if raw_script is None:
            script = _validate_exec_path(
                os.path.join(home, ".stayturgid", "bin", "stayturgid_repair.py"),
                "repair_script",
            )
        else:
            script = _validate_exec_path(raw_script, "repair_script")
        fail_on_unhealthy = _validate_bool(module.params.get("fail_on_unhealthy"), "fail_on_unhealthy")
        check_mode = _validate_bool(module.check_mode, "check_mode")
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)))
        return

    if check_mode:
        module.exit_json(
            changed=False,
            healthy=False,
            skipped=True,
            status_line="",
            rc=0,
        )
        return

    try:
        _validate_script_file(script)
    except FileNotFoundError:
        module.fail_json(msg="repair script not found: %s" % _format_diagnostic(script))
        return
    except (ValueError, OSError) as exc:
        module.fail_json(msg="invalid repair script: %s" % _format_diagnostic(str(exc)))
        return

    # Prefer python3 for .py repair scripts (OPTIONS 62 dropped the bash shim).
    # Fall back to bash for legacy shell repair entrypoints.
    python3 = os.path.join(prefix, "bin", "python3")
    bash = os.path.join(prefix, "bin", "bash")
    if script.endswith(".py") and _is_regular_executable_target(python3):
        runner = [python3, "--", script]
    else:
        runner = [bash, "--", script]

    try:
        cmd_result = module.run_command(runner, use_unsafe_shell=False)
    except (OSError, ValueError, TypeError) as exc:
        detail = _format_diagnostic(str(exc)) or type(exc).__name__
        module.fail_json(msg="repair script execution failed: %s" % detail)
        return
    if type(cmd_result) is not tuple or len(cmd_result) != 3:
        module.fail_json(msg="repair script command returned unexpected result")
        return
    rc, raw_stdout, raw_stderr = cmd_result
    if type(rc) is not int:
        module.fail_json(msg="repair script returned invalid exit code")
        return
    try:
        stdout = _coerce_command_output(raw_stdout)
        stderr = _coerce_command_output(raw_stderr)
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)))
        return

    # STATUS is written to ~/.stayturgid/run/repair.status (not stdout).
    # Fall back to stdout for backward compatibility with older repair scripts.
    raw_status_line = find_status_line(stdout)
    if not raw_status_line:
        try:
            status_file = _read_status_file(home)
        except (ValueError, OSError) as exc:
            module.fail_json(
                msg="failed to read repair status file: %s" % _format_diagnostic(str(exc)),
                rc=rc,
                status_line="",
                healthy=False,
            )
            return
        raw_status_line = find_status_line(status_file) or status_file.strip()

    status_line = _format_diagnostic(raw_status_line) if raw_status_line else ""
    parsed = parse_status_line(status_line) if status_line else None
    healthy = is_healthy(parsed)

    if rc not in (0, 1):
        detail = _format_diagnostic(stderr) or _format_diagnostic(stdout)
        module.fail_json(
            msg="repair script failed (rc=%d): %s" % (rc, detail),
            rc=rc,
            status_line=status_line,
            healthy=healthy,
        )
        return

    if fail_on_unhealthy and not healthy:
        module.fail_json(
            msg="repair STATUS unhealthy: %s" % (status_line or "no STATUS line"),
            rc=rc,
            status_line=status_line,
            healthy=False,
            **(parsed or {}),
        )
        return

    result: dict[str, Any] = dict(
        changed=False,
        # Newer ansible-core infers failed=True for any non-explicit "failed"
        # key when rc != 0 (see ansible._internal._task.UnifiedTaskResult.failed).
        # rc here is the repair script's own exit code, returned as data per
        # this module's fail_on_unhealthy contract — it must not implicitly
        # fail the task.
        failed=False,
        healthy=healthy,
        skipped=False,
        status_line=status_line,
        rc=rc,
    )
    if parsed:
        result.update(parsed)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
