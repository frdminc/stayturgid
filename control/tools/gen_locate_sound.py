#!/usr/bin/env python3
"""Generate the battery "locate me" clip: device/termux/assets/battery-colors/locate.mp3,
plus the copy stayturgid-agent plays (app/src/main/res/raw/locate.mp3, 2026-10-08).

Design (2026-10-05): broadband sounds with sharp onsets are much easier to locate than
pure tones, which the ear localizes worst between 1 and 4 kHz (IRSST / University of
Ottawa reverse-alarm studies: broadband alarms gave markedly better localization and far
fewer front-back confusions). To keep it pleasant rather than a hiss, each note is a
rising major-triad marimba-like strike (rich, inharmonic partials spread across the
spectrum) with a short filtered-noise "tick" on the attack, repeated with gaps so every
onset is a fresh localization cue. 4.0 s long; the player loops it.

    python3 control/tools/gen_locate_sound.py   # needs numpy + ffmpeg (libmp3lame)
"""

from __future__ import annotations

import errno
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import wave
from pathlib import Path
from typing import Any

import numpy as np

SR = 44100
CLIP_SEC = 4.0  # keep in sync with SOUND_CLIP_SEC in stayturgid_battery_alarm.py
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "device/termux/assets/battery-colors/locate.mp3"
AGENT_COPY = ROOT / "device/native-agent/app/src/main/res/raw/locate.mp3"
NOTES = [659.25, 830.61, 987.77, 1318.5]  # E5 G#5 B5 E6
PARTIALS = [(1.0, 1.0, 0.9), (2.0, 0.5, 0.5), (3.0, 0.35, 0.35), (4.07, 0.3, 0.22), (6.8, 0.2, 0.12)]

RNG = np.random.default_rng(7)  # fixed seed: regenerating gives the same file

MAX_FREQ_HZ = 20000.0
MAX_DUR_SEC = 30.0
MAX_SAMPLE_RATE = 384000
MAX_CLIP_SEC = 60.0
FFMPEG_TIMEOUT_SEC = 60
MAX_MP3_BYTES = 16 * 1024 * 1024
MAX_DIAGNOSTIC_CHARS = 2000
REDACTED = "[REDACTED]"

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# --- Linear O(N) diagnostic sanitizer ---

_ANSI_RE = re.compile(
    r"(?:"
    r"(?:\x1b[P\]X^_k]|[\x90\x98\x9d\x9e\x9f])(?:[^\x07\x1b\x9c\n]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[0-~]"
    r"|\x1b"
    r")"
)
_LINE_SEP_RE = re.compile(r"[\u2028\u2029]+")
_CONTROL_INVIS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u034f\u061c\u070f\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u3164\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)

_DASH5 = "-" * 5
_PRIV_BLOCK_BEGIN_RE = re.compile(
    rf"{_DASH5}BEGIN (?:[A-Z0-9-]+ ){{0,6}}(?:PRIVATE|SECRET) (?:KEY|KEY BLOCK){_DASH5}"
    rf"|{_DASH5}BEGIN PGP (?:PRIVATE KEY BLOCK|MESSAGE){_DASH5}"
    rf"|{_DASH5}BEGIN SSH2 ENCRYPTED PRIVATE KEY{_DASH5}",
    re.IGNORECASE,
)
_PRIV_BLOCK_END_RE = re.compile(
    rf"{_DASH5}END (?:[A-Z0-9-]+ ){{0,6}}(?:PRIVATE|SECRET) (?:KEY|KEY BLOCK){_DASH5}"
    rf"|{_DASH5}END PGP (?:PRIVATE KEY BLOCK|MESSAGE){_DASH5}"
    rf"|{_DASH5}END SSH2 ENCRYPTED PRIVATE KEY{_DASH5}",
    re.IGNORECASE,
)
_PPK_HEADER_RE = re.compile(r"PuTTY-User-Key-File-\d+:")
_PPK_END_RE = re.compile(r"Private-(?:MAC|Hash)\s*:\s*[0-9A-Fa-f]+", re.IGNORECASE)
_PPK_FIELD_RE = re.compile(
    r"(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC|Private-Hash"
    r"|Key-Derivation|Argon2-(?:Memory|Passes|Parallelism|Salt))\s*:",
    re.IGNORECASE,
)
_PPK_PRIV_LINES_RE = re.compile(r"(Private-Lines\s*:\s*)(\d+)((?:\\r\\n|\\n|\\r|\n)+)", re.IGNORECASE)
_PPK_KV_RE = re.compile(r"((?:Private-(?:MAC|Hash)|Argon2-Salt)\s*:\s*)([0-9A-Fa-f]{8,})", re.IGNORECASE)
_NEWLINE_TOK_RE = re.compile(r"\\r\\n|\\n|\\r|\n")
_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=_-]+")

_AGE_SECRET_RE = re.compile(r"(?<![A-Za-z0-9])AGE-SECRET-KEY-1[A-Za-z0-9]{20,}", re.IGNORECASE)
_DER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    r"M(?:II|IJ|IG|IH)[A-Za-z0-9+/=_-]{60,}(?:(?:\\r\\n|\\n|\n)[A-Za-z0-9+/=_-]{4,})+"
    r"|M(?:II|IJ|IG|IH)[A-Za-z0-9+/=_-]{77,}"
    r"|(?:MC4CAQAw|MHcCAQEE)[A-Za-z0-9+/=_-]{50,}"
    r")"
)

_WEBHOOK_RE = re.compile(
    r"(?i)"
    r"(https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/)[0-9]{1,22}/[A-Za-z0-9._-]+"
    r"|(https?://hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/)[A-Za-z0-9_-]+(?:/[A-Za-z0-9._-]+)+"
    r"|(https?://(?:[A-Za-z0-9-]+\.)*webhook\.office(?:365)?\.com/webhookb2/)[A-Za-z0-9._~:/@!$&'*+,;=%-]+"
    r"|(https?://outlook\.office(?:365)?\.com/webhook/)[A-Za-z0-9._~:/@!$&'*+,;=%-]+"
    r"|(https?://(?:[A-Za-z0-9-]+\.)+logic\.azure\.com(?::\d+)?/workflows/)[A-Za-z0-9._~:/@!$&'*+,;=%-]+"
    r"|(https?://(?:[A-Za-z0-9-]+\.)+api\.powerplatform\.com(?::\d+)?/powerautomate/automations/direct/workflows/)[A-Za-z0-9._~:/@!$&'*+,;=%-]+"
    r"|(https?://api\.telegram\.org/bot)[0-9]+:[A-Za-z0-9_-]+"
)

_PREFIXED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-(?:(?:proj|svcacct|admin|ant(?:-[a-z0-9]{1,12})?)-)?[A-Za-z0-9_-]{12,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|gl(?:pat|dt|rt|oas|ft|soat|agent|imt|ptt|cbt)-[A-Za-z0-9._-]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|xox(?:[baprs]|app)-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|do[por]_v1_[0-9a-f]{32,}"
    r"|dapi[0-9a-f]{32}(?![0-9a-f])"
    r"|ya29\.[A-Za-z0-9._-]{16,}"
    r"|SK[0-9a-f]{32}(?![0-9a-f])"
    r")"
)

_SECRET_KEY_ALT = (
    r"aws[_-]?secret[_-]?access[_-]?key|aws[_-]?session[_-]?token"
    r"|x[_-]?amz[_-]?signature|x[_-]?amz[_-]?security[_-]?token|x[_-]?amz[_-]?credential"
    r"|x[_-]?goog[_-]?signature|x[_-]?goog[_-]?credential|x[_-]?goog[_-]?security[_-]?token"
    r"|x[_-]?hub[_-]?signature(?:[_-]?256)?|x[_-]?slack[_-]?signature|x[_-]?stripe[_-]?signature"
    r"|x[_-]?ovh[_-]?consumer|x[_-]?ovh[_-]?application|x[_-]?ovh[_-]?signature"
    r"|x[_-]?api[_-]?key|x[_-]?auth[_-]?token|x[_-]?access[_-]?token|x[_-]?gitlab[_-]?token"
    r"|x[_-]?vault[_-]?token|x[_-]?session[_-]?token|x[_-]?csrf[_-]?token|x[_-]?xsrf[_-]?token"
    r"|x[_-]?webhook[_-]?secret|x[_-]?signature"
    r"|ovh[_-]?application[_-]?secret|ovh[_-]?app[_-]?secret|ovhapplicationsecret|ovhappsecret"
    r"|ovh[_-]?application[_-]?key|ovh[_-]?app[_-]?key|ovhapplicationkey|ovhappkey"
    r"|ovh[_-]?consumer[_-]?key|ovh[_-]?cons[_-]?key|ovh[_-]?ck|ovhconsumerkey"
    r"|ovh[_-]?signature|ovhsignature"
    r"|application[_-]?secret|applicationsecret|app[_-]?secret|appsecret"
    r"|application[_-]?key|applicationkey|app[_-]?key|appkey"
    r"|consumer[_-]?secret|consumersecret|consumer[_-]?key|consumerkey"
    r"|huggingface[_-]?token|hf[_-]?token|github[_-]?token|gitlab[_-]?token"
    r"|openai[_-]?api[_-]?key|anthropic[_-]?api[_-]?key|slack[_-]?token|discord[_-]?token|bot[_-]?token"
    r"|api[_-]?secret|apisecret|api[_-]?token|apitoken|api[_-]?key|apikey"
    r"|access[_-]?token|accesstoken|access[_-]?key|accesskey"
    r"|auth[_-]?token|authtoken|refresh[_-]?token|refreshtoken|id[_-]?token"
    r"|session[_-]?token|session[_-]?id|sessionid|csrf[_-]?token|xsrf[_-]?token|bearer[_-]?token"
    r"|private[_-]?token|private[_-]?key|privatekey|client[_-]?secret|clientsecret"
    r"|secret[_-]?key|secretkey|signing[_-]?key|signing[_-]?secret|webhook[_-]?secret"
    r"|encryption[_-]?key|master[_-]?key"
    r"|proxy[_-]?password|http[_-]?password|db[_-]?password|admin[_-]?password"
    r"|ftp[_-]?password|smtp[_-]?password|password|passwd|passphrase|pwd|pass"
    r"|phpsessid|jsessionid|connect\.sid|sid"
    r"|set[_-]?cookie|cookie|signature|sig|hmac|bearer|token|secret"
)

_HEADER_NAMES_SET = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-gitlab-token",
        "private-token",
        "x-vault-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-webhook-secret",
        "x-ovh-consumer",
        "x-ovh-application",
        "x-ovh-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-slack-signature",
        "x-stripe-signature",
        "x-signature",
        "x-amz-security-token",
        "x-amz-signature",
        "x-goog-signature",
    }
)
_HEADER_NAME_RE = re.compile(r'([A-Za-z][A-Za-z0-9-]{4,32})(?=(?:\\?["\'])?\s*:)')

_SECRET_KEYS_SET = frozenset(
    {
        "awssecretaccesskey",
        "awssessiontoken",
        "xamzsignature",
        "xamzsecuritytoken",
        "xamzcredential",
        "xgoogsignature",
        "xgoogcredential",
        "xgoogsecuritytoken",
        "xhubsignature",
        "xhubsignature256",
        "xslacksignature",
        "xstripesignature",
        "xovhconsumer",
        "xovhapplication",
        "xovhsignature",
        "xapikey",
        "xauthtoken",
        "xaccesstoken",
        "xgitlabtoken",
        "xvaulttoken",
        "xsessiontoken",
        "xcsrftoken",
        "xxsrftoken",
        "xwebhooksecret",
        "xsignature",
        "ovhapplicationsecret",
        "ovhappsecret",
        "ovhapplicationkey",
        "ovhappkey",
        "ovhconsumerkey",
        "ovhconskey",
        "ovhck",
        "ovhsignature",
        "applicationsecret",
        "appsecret",
        "applicationkey",
        "appkey",
        "consumersecret",
        "consumerkey",
        "huggingfacetoken",
        "hftoken",
        "githubtoken",
        "gitlabtoken",
        "openaiapikey",
        "anthropicapikey",
        "slacktoken",
        "discordtoken",
        "bottoken",
        "apisecret",
        "apitoken",
        "apikey",
        "accesstoken",
        "accesskey",
        "authtoken",
        "refreshtoken",
        "idtoken",
        "sessiontoken",
        "sessionid",
        "csrftoken",
        "xsrftoken",
        "bearertoken",
        "privatetoken",
        "privatekey",
        "clientsecret",
        "secretkey",
        "signingkey",
        "signingsecret",
        "webhooksecret",
        "encryptionkey",
        "masterkey",
        "proxypassword",
        "httppassword",
        "dbpassword",
        "adminpassword",
        "ftppassword",
        "smtppassword",
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "pass",
        "phpsessid",
        "jsessionid",
        "connect.sid",
        "sid",
        "setcookie",
        "cookie",
        "signature",
        "sig",
        "hmac",
        "bearer",
        "token",
        "secret",
    }
)
_HDR_HINT_SUBSTRS = ("auth", "cook", "x-", "private-token")
_KV_HINT_SUBSTRS = (
    "key",
    "token",
    "secret",
    "pass",
    "pwd",
    "sig",
    "hmac",
    "bear",
    "cook",
    "sid",
    "ovh",
    "cred",
    "session",
)
_KV_BOUNDARY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_ENCODED_DELIMS_3 = ("%3f", "%26", "%0a", "%0d")
_ENCODED_DELIMS_5 = ("%253f", "%2526", "%250a", "%250d")

_JSON_ESC_KEY_RE = re.compile(rf'(?i)\\"({_SECRET_KEY_ALT})\\"\s*:\s*\\"')
_KV_KEY_RE = re.compile(
    r"(?:%253[fF]|%2526|%3[fF]|%26|%250[aAdD]|%0[aAdD])?"
    r"([A-Za-z][A-Za-z0-9_.-]{2,40})"
    r'((?:\\?["\'])?\s*(?:[:=]|%3[dD]|%253[dD]|%3[aA]|%253[aA])(?:\s|%20|%2520|\+)*)'
)
_ENC_HEADER_RE = re.compile(r"(?i)([A-Za-z][A-Za-z0-9-]{4,32})(%3[aA]|%253[aA])((?:[ \t]|%20|%2520|\+)*)")
_ENC_AUTH_SCHEME_RE = re.compile(
    r"(?i)(Digest|AWS4-HMAC-SHA256|Bearer|Basic|Token|OAuth|Bot|ApiKey)((?:[ \t]+|%20|%2520|\+)+)"
)
_ENC_HDR_STOP_RE = re.compile(r'(?i)[\r\n"\'<>&)#\]}]|%0[ad]|%250[ad]|%26|%2526|%23|%2523')
_ENC_AUTH_STOP_RE = re.compile(r'(?i)[\s"\'<>&)#\]};,]|%0[ad]|%250[ad]|%26|%2526|%23|%2523|%20|%2520|\+')
_ENC_SEP_RE = re.compile(r"(?i)(?:[ \t]+|%20|%2520|\+)+")
_QUERY_GENERIC_KEY_RE = re.compile(r"(?i)(\?|&|&amp;|%3[fF]|%26|%253[fF]|%2526)(key(?:=|%3[dD]|%253[dD]))")
_AUTH_SCHEME_PREFIX_RE = re.compile(r"(?i)^(Digest|AWS4-HMAC-SHA256|Bearer|Basic|Token|OAuth|Bot|ApiKey)\s+")
_RAW_AUTH_END_RE = re.compile(r"[/?#]")
_QUOTE_DQ_STOP_RE = re.compile(r'["\\\n]')
_QUOTE_SQ_STOP_RE = re.compile(r"['\\\n]")
_JSON_ESC_STOP_RE = re.compile(r'[\\"\n]')
_KV_BARE_STOP_RE = re.compile(r'[\s"\'<>),;\]}#&\[%]')
_DOMAIN_LIKE_RE = re.compile(
    r"^(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,12}|(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?$"
)
_KV_NEXT_PAIR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=")
_RED_SEG_STOP_RE = re.compile(r'[\s"\'<>),;\]}#&/?]')
_BENIGN_RED_PATH_SEGS = frozenset(
    {"api", "v1", "v2", "v3", "v4", "health", "status", "login", "logout", "oauth", "auth", "callback", "metrics"}
)

_URI_TOKEN_RE = re.compile(r'\\"|[^\s"\'<>`(){}]+')
_URI_DELIM_RE = re.compile(r'[\s"\'<>`(){}]')
_URI_DELIM_CHARS = frozenset(" \t\n\r\f\v\"'<>`(){}")
_URI_DELIM_STR = " \t\n\r\f\v\"'<>`(){}"
_NON_SLASH_RE = re.compile(r"[^/]")
_URI_SPECIAL_RE = re.compile(
    r"\\/"
    r"|%252[fF]|%2[fF]|/+"
    r"|%253[aA]|%3[aA]|:"
    r"|%2540|%40|@"
    r"|%253[fF]|%3[fF]|\?"
    r"|%2523|%23|#"
    r"|%253[dD]|%3[dD]|="
    r"|%2526|%26|&"
)
_SPECIAL_CLASSIFY: dict[str, tuple[str, str]] = {
    "\\/": ("/", "raw"),
    "/": ("/", "raw"),
    ":": (":", "raw"),
    "@": ("@", "raw"),
    "?": ("?", "raw"),
    "#": ("#", "raw"),
    "=": ("=", "raw"),
    "&": ("&", "raw"),
    "%252f": ("/", "enc2"),
    "%2f": ("/", "enc1"),
    "%253a": (":", "enc2"),
    "%3a": (":", "enc1"),
    "%2540": ("@", "enc2"),
    "%40": ("@", "enc1"),
    "%253f": ("?", "enc2"),
    "%3f": ("?", "enc1"),
    "%2523": ("#", "enc2"),
    "%23": ("#", "enc1"),
    "%253d": ("=", "enc2"),
    "%3d": ("=", "enc1"),
    "%2526": ("&", "enc2"),
    "%26": ("&", "enc1"),
}
_SSH_REMOTE_RE = re.compile(r"^[A-Za-z0-9.-]+:[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+$")
_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9-]+:\d{1,5}$")
_RED_AT_BARE_RE = re.compile(r"(\[REDACTED\]@)([A-Za-z0-9._~%+=-]+)")
_SCHEME_CHARS_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*$")
_SCHEME_CHARS_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")

_CLI_LONG_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    r"--(?:password|passwd|pass|passphrase|pw"
    r"|token|access-token|auth-token|api-token|bearer|bearer-token|oauth2-bearer"
    r"|refresh-token|id-token|csrf-token|xsrf-token"
    r"|api-key|apikey|secret|secret-key|client-secret|private-key-pass|key-pass"
    r"|signing-key|signing-secret|webhook-secret"
    r"|consumer-key|consumer-secret|ovh-consumer-key|ovh-app-key"
    r"|ovh-application-key|ovh-application-secret|app-key|app-secret"
    r"|http-password|proxy-password|db-password|admin-password|ftp-password|smtp-password"
    r"|proxy-user|user|storepass|keypass|cookie|auth)"
    r")(=|\s+)"
)
_CLI_SHORT_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])(-[uUpPaP])(\s+|(?=\S))")
_CLI_OPENSSL_PASS_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(-pass(?:in|out)?\s+pass:)([^\s\"';&|)]+)")
_CMD_SPLIT_RE = re.compile(r"\n|;|&&|\|\||\|")
_USER_FLAG_CMDS = frozenset({"curl", "wget", "http", "https", "aria2c"})
_AUTH_FLAG_SAFE = frozenset(
    {
        "none",
        "basic",
        "bearer",
        "oauth",
        "oauth2",
        "digest",
        "jwt",
        "kerberos",
        "ntlm",
        "auto",
        "required",
        "optional",
        "anonymous",
        "anon",
        "false",
        "true",
        "off",
        "on",
    }
)

_SAFE_KV_WORDS = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "nil",
        "empty",
        "missing",
        "required",
        "invalid",
        "expired",
        "revoked",
        "refreshed",
        "rotated",
        "unset",
        "absent",
        "omitted",
        "masked",
        "redacted",
        "hidden",
        "bearer",
        "basic",
        "oauth",
        "oauth2",
        "jwt",
        "pat",
        "token",
        "ttl",
        "ok",
        "unknown",
        "unavailable",
    }
)
_SAFE_PROSE_WORDS = _SAFE_KV_WORDS | frozenset(
    {
        "valid",
        "sec",
        "secs",
        "seconds",
        "not",
        "denied",
        "rejected",
        "accepted",
        "provided",
        "configured",
        "set",
        "present",
        "found",
        "used",
        "needed",
        "expected",
        "received",
        "given",
        "default",
        "incorrect",
        "wrong",
        "too",
        "changed",
        "updated",
        "reset",
        "protected",
        "encrypted",
        "hashed",
        "stored",
        "disabled",
        "enabled",
        "mismatch",
        "optional",
        "file",
        "prompt",
        "stdin",
        "env",
        "store",
        "manager",
        "policy",
        "hash",
        "salt",
        "field",
        "header",
        "auth",
        "authentication",
        "authorization",
        "login",
        "failed",
        "for",
        "from",
        "to",
        "in",
        "on",
        "or",
        "and",
        "is",
        "was",
        "if",
    }
)

_STANDALONE_AUTH_PREFIX_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(Bearer|Basic)((?:[ \t]+|%20|%2520|\+)+)")
_DIGEST_PARAM_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9_-])((?:response|nonce|cnonce|opaque)\s*=\s*)("[^"\n]*"|\'[^\'\n]*\'|[^\s,;"\'\n]+)'
)
_PROSE_PW_IS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:password|passwd|passphrase)\s+(?:is|was)\s+|"
    r"(?:with|using)\s+(?:password|passwd|passphrase)\s+)"
)
_PROSE_PW_DIRECT_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(password|passwd|passphrase)\s+")


def _is_domain_like(val: str) -> bool:
    if not val or "%" in val:
        return False
    return _DOMAIN_LIKE_RE.fullmatch(val) is not None


def _looks_like_secret_token(tok: str) -> bool:
    if not tok or tok == REDACTED:
        return False
    if REDACTED in tok:
        return True
    if any(ch.isdigit() or ch in "._~+/=-:" for ch in tok):
        return True
    if len(tok) >= 20:
        return True
    if tok.isupper() and len(tok) >= 12:
        return True
    has_upper = any(ch.isupper() for ch in tok[1:])
    has_lower = any(ch.islower() for ch in tok)
    return has_upper and has_lower


def _strip_trailing_punct(val: str) -> tuple[str, str]:
    core = val.rstrip(".,;:!?")
    return core, val[len(core) :]


def _scan_quoted_end(text: str, start: int, quote: str) -> int:
    """Return index of closing unescaped *quote* starting after opening quote."""
    stop_re = _QUOTE_DQ_STOP_RE if quote == '"' else _QUOTE_SQ_STOP_RE
    i = start
    n = len(text)
    while i < n:
        m = stop_re.search(text, i)
        if m is None:
            return n
        pos = m.start()
        ch = text[pos]
        if ch == "\\":
            i = pos + 2
            continue
        return pos
    return n


def _scan_json_escaped_end(text: str, start: int) -> tuple[int, int]:
    """Scan inside a ``\\"...\\"`` string; return ``(content_end, delim_end)``."""
    i = start
    n = len(text)
    while i < n:
        m = _JSON_ESC_STOP_RE.search(text, i)
        if m is None:
            return n, n
        pos = m.start()
        ch = text[pos]
        if ch == "\\":
            bs = 1
            while pos + bs < n and text[pos + bs] == "\\":
                bs += 1
            if pos + bs < n and text[pos + bs] == '"':
                if bs == 1:
                    return pos, pos + 2
                if bs % 2 == 0:
                    return pos + bs, pos + bs
                i = pos + bs + 1
                continue
            i = pos + bs
            continue
        return pos, pos
    return n, n


def _redact_pem_pgp(text: str) -> str:
    if f"{_DASH5}BEGIN " not in text and f"{_DASH5}begin " not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        bm = _PRIV_BLOCK_BEGIN_RE.search(text, pos)
        if bm is None:
            out.append(text[pos:])
            break
        out.append(text[pos : bm.start()])
        em = _PRIV_BLOCK_END_RE.search(text, bm.end())
        out.append(REDACTED)
        if em is None:
            break
        pos = em.end()
    return "".join(out)


def _redact_ppk(text: str) -> str:
    low = text.lower()
    if (
        "putty-user-key-file-" not in low
        and "private-lines" not in low
        and "private-mac" not in low
        and "private-hash" not in low
        and "argon2-salt" not in low
    ):
        return text

    # 1. Full PuTTY-User-Key-File-N blocks.
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        hm = _PPK_HEADER_RE.search(text, pos)
        if hm is None:
            out.append(text[pos:])
            break
        out.append(text[pos : hm.start()])
        em = _PPK_END_RE.search(text, hm.end())
        if em is not None:
            out.append(REDACTED)
            pos = em.end()
            continue
        # Truncated PPK: consume contiguous header/base64 lines.
        cur = hm.end()
        while cur < n:
            nl = _NEWLINE_TOK_RE.search(text, cur)
            line_end = n if nl is None else nl.start()
            line = text[cur:line_end].strip()
            if not line:
                break
            if cur == hm.end() or _PPK_FIELD_RE.match(line) or _B64_LINE_RE.fullmatch(line):
                cur = n if nl is None else nl.end()
                if nl is None:
                    break
                continue
            break
        out.append(REDACTED)
        pos = cur
    text = "".join(out)

    # 2. Headerless / escaped Private-Lines: N followed by base64 lines.
    if "private-lines" in text.lower():
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            pm = _PPK_PRIV_LINES_RE.search(text, pos)
            if pm is None:
                out.append(text[pos:])
                break
            out.append(text[pos : pm.end()])
            declared = min(int(pm.group(2)), 10000)
            cur = pm.end()
            consumed = 0
            last_content_end = cur
            while cur < n and consumed < declared:
                nl = _NEWLINE_TOK_RE.search(text, cur)
                line_end = n if nl is None else nl.start()
                seg = text[cur:line_end]
                bm = _B64_LINE_RE.match(seg)
                if bm is None:
                    break
                tail = seg[bm.end() :]
                if tail and tail[0] not in ('"', "'", "\\", " ", "\t"):
                    break
                if tail and tail[0] == "\\" and not tail.startswith('\\"'):
                    break
                consumed += 1
                last_content_end = cur + bm.end()
                if tail or nl is None:
                    cur = last_content_end
                    break
                cur = nl.end()
            if consumed > 0:
                out.append(REDACTED)
                pos = last_content_end
            else:
                pos = pm.end()
        text = "".join(out)

    # 3. Standalone Private-MAC / Private-Hash / Argon2-Salt values.
    return _PPK_KV_RE.sub(rf"\1{REDACTED}", text)


def _redact_webhooks(text: str) -> str:
    if "http" not in text.lower():
        return text

    def _repl(m: re.Match[str]) -> str:
        prefix = m.group(1) or m.group(2) or m.group(3) or m.group(4) or m.group(5) or m.group(6) or m.group(7) or ""
        return f"{prefix}{REDACTED}"

    return _WEBHOOK_RE.sub(_repl, text)


def _find_enc_stop(text: str, start: int, stop_re: re.Pattern[str]) -> int:
    n = len(text)
    red_len = len(REDACTED)
    i = start
    while i < n:
        m = stop_re.search(text, i)
        if m is None:
            return n
        pos = m.start()
        if text[pos] == "]" and pos >= red_len - 1 and text[pos - red_len + 1 : pos + 1] == REDACTED:
            i = pos + 1
            continue
        return pos
    return n


def _scan_enc_cookie_end(text: str, start: int) -> int:
    n = len(text)
    i = start
    while i < n:
        stop = _find_enc_stop(text, i, _ENC_HDR_STOP_RE)
        sp = text.find(" ", i, stop)
        tab = text.find("\t", i, stop)
        ws = -1
        if sp != -1 and tab != -1:
            ws = min(sp, tab)
        elif sp != -1:
            ws = sp
        elif tab != -1:
            ws = tab
        if ws == -1:
            return stop
        # Keep consuming cookie pairs after ';' or when the next token contains '=' / '%3d' / '%253d'.
        prev_semi = ws > start and text[ws - 1] == ";"
        nxt = ws
        while nxt < stop and text[nxt] in (" ", "\t"):
            nxt += 1
        if nxt >= stop:
            return ws
        if prev_semi:
            i = nxt
            continue
        tok_end = nxt
        while tok_end < stop and text[tok_end] not in (" ", "\t"):
            tok_end += 1
        seg_low = text[nxt:tok_end].lower()
        if "=" in seg_low or "%3d" in seg_low or "%253d" in seg_low:
            i = tok_end
            continue
        return ws
    return n


def _consume_enc_auth_tail(text: str, start: int) -> int:
    n = len(text)
    end = _find_enc_stop(text, start, _ENC_AUTH_STOP_RE)
    tok = text[start:end]
    if tok != REDACTED and REDACTED not in tok:
        return end
    cur = end
    while cur < n:
        sm = _ENC_SEP_RE.match(text, cur)
        if sm is None:
            break
        nxt = sm.end()
        nend = _find_enc_stop(text, nxt, _ENC_AUTH_STOP_RE)
        if nend <= nxt:
            break
        ntok = text[nxt:nend]
        if ntok == REDACTED:
            cur = nend
            continue
        ncore, _ = _strip_trailing_punct(ntok)
        if (
            not ncore
            or ncore.startswith("-")
            or ncore.lower() in _SAFE_PROSE_WORDS
            or (ncore.endswith(":") and len(ncore) <= 33)
            or not _looks_like_secret_token(ncore)
        ):
            break
        cur = nend
        break
    return cur


def _redact_encoded_headers(text: str, low: str) -> str:
    if ("%3a" not in low and "%253a" not in low) or not any(h in low for h in _HDR_HINT_SUBSTRS):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _ENC_HEADER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        name_start = m.start(1)
        name_low = m.group(1).lower()
        if name_low not in _HEADER_NAMES_SET or not _has_kv_boundary(text, name_start):
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue
        val_start = m.end()
        if val_start >= n:
            out.append(text[pos:])
            break
        if name_low in ("authorization", "proxy-authorization"):
            sm = _ENC_AUTH_SCHEME_RE.match(text, val_start)
            if sm is not None:
                scheme = sm.group(1).lower()
                tok_start = sm.end()
                if scheme in ("digest", "aws4-hmac-sha256"):
                    tok_end = _find_enc_stop(text, tok_start, _ENC_HDR_STOP_RE)
                else:
                    tok_end = _consume_enc_auth_tail(text, tok_start)
                raw_val = text[tok_start:tok_end]
                out.append(text[pos:tok_start])
                out.append(raw_val if not raw_val or raw_val == REDACTED else REDACTED)
                pos = tok_end
                continue
        if name_low in ("cookie", "set-cookie"):
            val_end = _scan_enc_cookie_end(text, val_start)
        else:
            val_end = _consume_enc_auth_tail(text, val_start)
        raw_val = text[val_start:val_end]
        out.append(text[pos:val_start])
        out.append(raw_val if not raw_val or raw_val == REDACTED else REDACTED)
        pos = val_end
    return "".join(out)


def _redact_headers(text: str) -> str:
    low = text.lower()
    if ":" in text and any(h in low for h in _HDR_HINT_SUBSTRS):
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            hm = _HEADER_NAME_RE.search(text, pos)
            if hm is None:
                out.append(text[pos:])
                break
            name_start = hm.start()
            name = hm.group(1)
            name_low = name.lower()
            if name_low not in _HEADER_NAMES_SET or (name_start > 0 and text[name_start - 1] in _KV_BOUNDARY_CHARS):
                out.append(text[pos : hm.end()])
                pos = hm.end()
                continue
            # Identify outer delimiter style (raw, "...", '...', or \"...\").
            quote_kind = ""
            if name_start >= 2 and text[name_start - 2 : name_start] == '\\"':
                quote_kind = '\\"'
            elif name_start >= 1 and text[name_start - 1] in ('"', "'"):
                quote_kind = text[name_start - 1]

            j = hm.end()
            if quote_kind and text[j : j + len(quote_kind)] == quote_kind:
                j += len(quote_kind)
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j >= n or text[j] != ":":
                out.append(text[pos : hm.end()])
                pos = hm.end()
                continue
            j += 1
            while j < n and text[j] in (" ", "\t"):
                j += 1

            val_quote = ""
            if quote_kind == '\\"' and text[j : j + 2] == '\\"':
                val_quote = '\\"'
                j += 2
            elif quote_kind in ('"', "'") and j < n and text[j] == quote_kind:
                val_quote = quote_kind
                j += 1

            val_start = j
            if val_quote == '\\"':
                val_end, close_end = _scan_json_escaped_end(text, val_start)
            elif val_quote in ('"', "'"):
                val_end = _scan_quoted_end(text, val_start, val_quote)
                close_end = val_end
            elif quote_kind == '\\"':
                val_end, _ = _scan_json_escaped_end(text, val_start)
                close_end = val_end
            elif quote_kind in ('"', "'"):
                val_end = _scan_quoted_end(text, val_start, quote_kind)
                close_end = val_end
            else:
                nl = text.find("\n", val_start)
                val_end = n if nl == -1 else nl
                close_end = val_end

            raw_val = text[val_start:val_end]
            out.append(text[pos:val_start])

            name_low = name.lower()
            if name_low in ("authorization", "proxy-authorization"):
                sm = _AUTH_SCHEME_PREFIX_RE.match(raw_val)
                if sm is not None:
                    scheme = sm.group(1)
                    rest = raw_val[sm.end() :]
                    rest_stripped = rest.strip()
                    if not rest_stripped or rest_stripped == REDACTED:
                        out.append(raw_val)
                    elif scheme.lower() in ("digest", "aws4-hmac-sha256"):
                        out.append(f"{scheme} {REDACTED}")
                    else:
                        # Preserve trailing prose/whitespace only if single-token scheme had exact trailing space.
                        rws_idx = len(rest) - len(rest.lstrip())
                        tok_part = rest[rws_idx:]
                        lead_ws = rest[:rws_idx]
                        out.append(f"{scheme} {lead_ws}{REDACTED}" if tok_part else raw_val)
                else:
                    out.append(raw_val if not raw_val.strip() or raw_val.strip() == REDACTED else REDACTED)
            else:
                stripped = raw_val.strip()
                out.append(raw_val if not stripped or stripped == REDACTED else REDACTED)

            pos = val_end
            if val_quote == '\\"' and close_end > val_end:
                out.append(text[val_end:close_end])
                pos = close_end
        text = "".join(out)
        low = text.lower()
    return _redact_encoded_headers(text, low)


def _redact_json_escaped_kv(text: str) -> str:
    if '\\"' not in text:
        return text
    low = text.lower()
    if not any(h in low for h in _KV_HINT_SUBSTRS):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _JSON_ESC_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        val_end, delim_end = _scan_json_escaped_end(text, val_start)
        raw_val = text[val_start:val_end]
        out.append(text[pos:val_start])
        key_low = m.group(1).lower()
        if not raw_val or raw_val == REDACTED or (key_low == "token" and raw_val.lower() in _SAFE_KV_WORDS):
            out.append(raw_val)
        else:
            out.append(REDACTED)
        out.append(text[val_end:delim_end])
        pos = delim_end
    return "".join(out)


def _classify_special(raw: str) -> tuple[str, str]:
    """Return ``(canonical_char, enc_level)`` where enc_level is 'raw', 'enc1', or 'enc2'."""
    if raw[0] == "/":
        return "/", "raw"
    return _SPECIAL_CLASSIFY.get(raw) or _SPECIAL_CLASSIFY.get(raw.lower(), (raw, "raw"))


def _is_auth_delim(kind: str, enc_level: str, scheme_level: str) -> bool:
    if kind not in ("/", "?", "#"):
        return False
    if scheme_level == "raw":
        return enc_level == "raw"
    if scheme_level == "enc1":
        return enc_level in ("raw", "enc1")
    return enc_level in ("raw", "enc2")


def _is_valid_scheme(tok: str, start: int, end: int) -> bool:
    if end <= start:
        return False
    floor = max(start, end - 32)
    i = end - 1
    if tok[i] not in _SCHEME_CHARS_SET:
        return False
    while i > floor and tok[i - 1] in _SCHEME_CHARS_SET:
        i -= 1
    ch = tok[i]
    return ch.isascii() and ch.isalpha()


def _apply_edits(tok: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return tok
    if len(edits) > 1:
        edits.sort()
    out: list[str] = []
    cur = 0
    for start, end, rep in edits:
        if start < cur:
            continue
        out.append(tok[cur:start])
        out.append(rep)
        cur = end
    out.append(tok[cur:])
    return "".join(out)


def _find_raw_auth_end(tok: str, start: int) -> int:
    m = _RAW_AUTH_END_RE.search(tok, start)
    return len(tok) if m is None else m.start()


def _is_all_redacted_userinfo(userinfo: str) -> bool:
    if not userinfo:
        return True
    if userinfo[0] != "[" and userinfo[0] != ":":
        return False
    if userinfo == REDACTED:
        return True
    if ":" not in userinfo:
        return False
    return all(not p or p == REDACTED for p in userinfo.split(":"))


def _sanitize_raw_bare_segment(tok: str, seg_start: int, seg_limit: int, edits: list[tuple[int, int, str]]) -> None:
    first_at = tok.find("@", seg_start, seg_limit)
    if first_at == -1:
        return
    eq = tok.rfind("=", seg_start, first_at)
    if eq != -1:
        seg_start = eq + 1
    while seg_start < first_at and tok[seg_start] == "/":
        seg_start += 1
    qh_end = seg_limit
    for sep in ("?", "#"):
        idx = tok.find(sep, seg_start, qh_end)
        if idx != -1:
            qh_end = idx
    if first_at >= qh_end:
        return
    slash_after = tok.find("/", first_at + 1, qh_end)
    last_at_limit = slash_after if slash_after != -1 else qh_end
    last_at = tok.rfind("@", first_at, last_at_limit)
    if last_at == -1:
        last_at = first_at
    userinfo = tok[seg_start:last_at]
    host_tail = tok[last_at + 1 : qh_end]
    mid_end = slash_after if slash_after != -1 else qh_end
    mid = tok[last_at + 1 : mid_end]
    has_slash_after = slash_after != -1
    has_slash_before = tok.find("/", seg_start, last_at) != -1
    has_colon_before = tok.find(":", seg_start, first_at) != -1
    at_count_ge_2 = first_at != last_at
    is_mailto = (
        userinfo.lower().startswith("mailto:")
        and userinfo.count(":") == 1
        and not has_slash_after
        and not has_slash_before
    )
    is_git_ssh = (
        userinfo == "git"
        and not at_count_ge_2
        and not has_slash_before
        and _SSH_REMOTE_RE.fullmatch(host_tail) is not None
    )
    is_slash_handle = has_slash_before and last_at > 0 and tok[last_at - 1] == "/" and not _is_domain_like(mid)
    if (
        not _is_all_redacted_userinfo(userinfo)
        and not is_mailto
        and not is_git_ssh
        and not is_slash_handle
        and (has_colon_before or has_slash_before or at_count_ge_2 or has_slash_after)
    ):
        edits.append((seg_start, last_at, REDACTED))
    if (
        has_slash_after
        and not is_mailto
        and not is_git_ssh
        and mid
        and mid != REDACTED
        and _looks_like_secret_token(mid)
        and not _is_domain_like(mid)
    ):
        edits.append((last_at + 1, mid_end, REDACTED))


def _sanitize_raw_uri_token(tok: str) -> str:
    n = len(tok)
    first_at = tok.find("@")
    if first_at == -1:
        return tok
    edits: list[tuple[int, int, str]] = []
    first_dbl = tok.find("//")
    if first_dbl == -1:
        _sanitize_raw_bare_segment(tok, 0, n, edits)
        return _apply_edits(tok, edits)

    scan_floor = 0
    red_len = len(REDACTED)
    while scan_floor < n:
        at = tok.find("@", scan_floor)
        if at == -1:
            break
        nxt = at + 1
        if nxt < n and tok[nxt] in "/?#":
            auth_end = nxt
            last_at = at
        else:
            auth_end = _find_raw_auth_end(tok, nxt)
            last_at = tok.rfind("@", at, auth_end)
            if last_at == -1:
                last_at = at
        if at > scan_floor and tok[at - 1] == "/":
            d = at - 1
        else:
            d = tok.rfind("/", scan_floor, at)
            dq = tok.rfind("?", d + 1 if d >= 0 else scan_floor, at)
            if dq > d:
                d = dq
            dh = tok.rfind("#", d + 1 if d >= 0 else scan_floor, at)
            if dh > d:
                d = dh

        if d >= 0 and tok[d] == "/":
            slash_end = d + 1
            slash_start = d
            while slash_start > scan_floor and tok[slash_start - 1] == "/":
                slash_start -= 1
            if slash_end - slash_start >= 2:
                prev_ch = tok[slash_start - 1] if slash_start > 0 else ""
                is_rel = slash_start == 0 or prev_ch in "=&?"
                is_scheme = (not is_rel) and prev_ch == ":" and _is_valid_scheme(tok, 0, slash_start - 1)
                if is_scheme or is_rel:
                    if slash_end < last_at:
                        userinfo = tok[slash_end:last_at]
                        if not _is_all_redacted_userinfo(userinfo):
                            edits.append((slash_end, last_at, REDACTED))
                    scan_floor = auth_end
                    continue
            elif slash_start >= red_len and tok[slash_start - red_len : slash_start] == REDACTED:
                if slash_end < last_at:
                    userinfo = tok[slash_end:last_at]
                    if not _is_all_redacted_userinfo(userinfo):
                        edits.append((slash_end, last_at, REDACTED))
                scan_floor = auth_end
                continue
            elif at < first_dbl:
                _sanitize_raw_bare_segment(tok, scan_floor, first_dbl, edits)
                scan_floor = max(auth_end, first_dbl)
                continue
        elif d == -1 or (tok[d] in "?#" and at < first_dbl):
            if at < first_dbl:
                _sanitize_raw_bare_segment(tok, scan_floor, first_dbl, edits)
                scan_floor = max(auth_end, first_dbl)
                continue
        scan_floor = auth_end
    return _apply_edits(tok, edits)


def _sanitize_uri_token(tok: str) -> str:
    if "%" not in tok and "\\" not in tok:
        if "@" not in tok:
            return tok
        return _sanitize_raw_uri_token(tok)
    low_tok = tok.lower()
    if "@" not in low_tok and "%40" not in low_tok and "%2540" not in low_tok:
        return tok
    specs: list[tuple[int, int, str, str]] = []
    for m in _URI_SPECIAL_RE.finditer(tok):
        kind, level = _classify_special(m.group(0))
        specs.append((m.start(), m.end(), kind, level))
    if not specs:
        return tok

    edits: list[tuple[int, int, str]] = []
    ns = len(specs)
    has_scheme_url = False
    red_len = len(REDACTED)
    k = 0
    while k < ns:
        s_start, s_end, s_kind, s_level = specs[k]

        # Case A: scheme:// (raw, enc1, enc2, mixed, grouped raw slashes, or JSON-escaped :\/\/)
        if s_kind == ":" and k + 1 < ns and specs[k + 1][2] == "/" and s_end == specs[k + 1][0]:
            raw_multi = specs[k + 1][3] == "raw" and (specs[k + 1][1] - specs[k + 1][0]) >= 2
            two_sep = not raw_multi and k + 2 < ns and specs[k + 2][2] == "/" and specs[k + 1][1] == specs[k + 2][0]
            if (raw_multi or two_sep) and _SCHEME_CHARS_RE.search(tok, max(0, s_start - 32), s_start) is not None:
                has_scheme_url = True
                scheme_level = s_level if s_level != "raw" else specs[k + 1][3]
                j = k + 2 if raw_multi else k + 3
                auth_start = specs[k + 1][1] if raw_multi else specs[k + 2][1]
                while (
                    j < ns and specs[j][2] == "/" and specs[j][0] == auth_start and specs[j][3] in ("raw", scheme_level)
                ):
                    auth_start = specs[j][1]
                    j += 1
                last_at: tuple[int, int] | None = None
                while j < ns:
                    j_start, j_end, j_kind, j_level = specs[j]
                    if _is_auth_delim(j_kind, j_level, scheme_level):
                        if (
                            j_kind == "/"
                            and last_at is None
                            and j_start >= red_len
                            and tok[j_start - red_len : j_start] == REDACTED
                        ):
                            auth_start = j_end
                            j += 1
                            continue
                        break
                    if j_kind == "@":
                        last_at = (j_start, j_end)
                    j += 1
                if last_at is not None:
                    userinfo = tok[auth_start : last_at[0]]
                    if not _is_all_redacted_userinfo(userinfo):
                        edits.append((auth_start, last_at[0], REDACTED))
                k = j
                continue

        # Case B: protocol-relative // (at start of token or after '=' / '&' / '?')
        if s_kind == "/" and (s_start == 0 or tok[s_start - 1] in "=&?"):
            raw_multi = s_level == "raw" and (s_end - s_start) >= 2
            two_sep = not raw_multi and k + 1 < ns and specs[k + 1][2] == "/" and s_end == specs[k + 1][0]
            if raw_multi or two_sep:
                has_scheme_url = True
                rel_level = s_level
                j = k + 1 if raw_multi else k + 2
                auth_start = s_end if raw_multi else specs[k + 1][1]
                while j < ns and specs[j][2] == "/" and specs[j][0] == auth_start and specs[j][3] in ("raw", rel_level):
                    auth_start = specs[j][1]
                    j += 1
                last_at = None
                while j < ns:
                    j_start, j_end, j_kind, j_level = specs[j]
                    if _is_auth_delim(j_kind, j_level, rel_level):
                        if (
                            j_kind == "/"
                            and last_at is None
                            and j_start >= red_len
                            and tok[j_start - red_len : j_start] == REDACTED
                        ):
                            auth_start = j_end
                            j += 1
                            continue
                        break
                    if j_kind == "@":
                        last_at = (j_start, j_end)
                    j += 1
                if last_at is not None:
                    userinfo = tok[auth_start : last_at[0]]
                    if not _is_all_redacted_userinfo(userinfo):
                        edits.append((auth_start, last_at[0], REDACTED))
                k = j
                continue

        k += 1

    # Case C: bare URI (only if no scheme/protocol-relative URL already framed this token).
    if not has_scheme_url:
        seg_start = 0
        for s_start, s_end, s_kind, _ in specs:
            if s_kind == "=":
                prefix_low = tok[seg_start:s_start].lower()
                if "@" in prefix_low or "%40" in prefix_low or "%2540" in prefix_low:
                    break
                seg_start = s_end
            elif s_kind == "@":
                break
        j = 0
        while j < ns and specs[j][0] < seg_start:
            j += 1
        while j < ns and specs[j][2] == "/" and specs[j][3] == "raw" and specs[j][0] == seg_start:
            seg_start = specs[j][1]
            j += 1

        last_at_idx = -1
        last_at_span: tuple[int, int] | None = None
        first_slash_after_at: tuple[int, int] | None = None
        at_count = 0
        has_colon_before = False
        has_slash_before = False
        has_slash_after = False
        tail_limit = len(tok)
        for idx in range(j, ns):
            m_start, m_end, m_kind, m_level = specs[idx]
            if m_kind in ("?", "#") and m_level == "raw":
                tail_limit = m_start
                break
            if m_kind == "/" and last_at_span is None:
                has_slash_before = True
                continue
            if m_kind == "/" and last_at_span is not None:
                has_slash_after = True
                if first_slash_after_at is None:
                    first_slash_after_at = (m_start, m_end)
                if m_level == "raw":
                    tail_limit = m_start
                    break
                continue
            if m_kind == "@":
                at_count += 1
                last_at_idx = idx
                last_at_span = (m_start, m_end)
            elif m_kind == ":" and last_at_span is None:
                has_colon_before = True

        if last_at_span is not None and last_at_idx >= 0:
            userinfo = tok[seg_start : last_at_span[0]]
            host_tail = tok[last_at_span[1] : tail_limit]
            mid_end = first_slash_after_at[0] if first_slash_after_at is not None else tail_limit
            mid = tok[last_at_span[1] : mid_end]
            is_mailto = (
                userinfo.lower().startswith("mailto:")
                and userinfo.count(":") == 1
                and not has_slash_after
                and not has_slash_before
            )
            is_git_ssh = (
                userinfo == "git"
                and at_count == 1
                and not has_slash_before
                and _SSH_REMOTE_RE.fullmatch(host_tail) is not None
            )
            prev_is_slash = (
                last_at_idx > 0 and specs[last_at_idx - 1][2] == "/" and specs[last_at_idx - 1][1] == last_at_span[0]
            )
            is_slash_handle = has_slash_before and prev_is_slash and not _is_domain_like(mid)
            if (
                not _is_all_redacted_userinfo(userinfo)
                and not is_mailto
                and not is_git_ssh
                and not is_slash_handle
                and (has_colon_before or has_slash_before or at_count >= 2 or has_slash_after)
            ):
                edits.append((seg_start, last_at_span[0], REDACTED))
            if (
                has_slash_after
                and not is_mailto
                and not is_git_ssh
                and mid
                and mid != REDACTED
                and _looks_like_secret_token(mid)
                and not _is_domain_like(mid)
            ):
                edits.append((last_at_span[1], mid_end, REDACTED))

    return _apply_edits(tok, edits)


def _redact_raw_uris(text: str) -> str:
    n = len(text)
    if not any(ch in text for ch in _URI_DELIM_STR):
        return _sanitize_raw_uri_token(text)
    out: list[str] = []
    pos = 0
    emit_pos = 0
    while pos < n:
        at = text.find("@", pos)
        if at == -1:
            break
        if at - pos <= 128:
            tok_start = at
            while tok_start > pos and text[tok_start - 1] not in _URI_DELIM_CHARS:
                tok_start -= 1
        else:
            floor = pos
            for ch in _URI_DELIM_STR:
                d = text.rfind(ch, floor, at)
                if d >= 0:
                    floor = d + 1
            tok_start = floor
        nxt = at + 1
        if nxt >= n or text[nxt] in _URI_DELIM_CHARS:
            tok_end = nxt
        elif nxt + 64 < n and not any(ch in text[nxt : nxt + 64] for ch in _URI_DELIM_STR):
            dm = _URI_DELIM_RE.search(text, nxt + 64)
            tok_end = n if dm is None else dm.start()
        else:
            tok_end = nxt
            while tok_end < n and text[tok_end] not in _URI_DELIM_CHARS:
                tok_end += 1
        if (
            text.find(":", tok_start, tok_end) == -1
            and text.find("/", tok_start, tok_end) == -1
            and text.find("@", nxt, tok_end) == -1
        ):
            pos = tok_end
            continue
        tok = text[tok_start:tok_end]
        new_tok = _sanitize_raw_uri_token(tok)
        if new_tok != tok:
            out.append(text[emit_pos:tok_start])
            out.append(new_tok)
            emit_pos = tok_end
        pos = tok_end
    if not out:
        return text
    if emit_pos < n:
        out.append(text[emit_pos:])
    return "".join(out)


def _redact_uris(text: str) -> str:
    if "%" not in text and "\\" not in text and text.isascii():
        if "@" not in text:
            return text
        return _redact_raw_uris(text)
    low = text.lower()
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _URI_TOKEN_RE.finditer(text):
        if m.start() > pos:
            out.append(text[pos : m.start()])
        tok = m.group(0)
        out.append(tok if tok == '\\"' else _sanitize_uri_token(tok))
        pos = m.end()
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_red_at_bare_tok(text: str) -> str:
    if f"{REDACTED}@" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        prefix, tail = m.group(1), m.group(2)
        if tail == REDACTED or "." in tail or tail.lower() == "localhost" or _HOST_PORT_RE.fullmatch(tail):
            return m.group(0)
        if tail.isalpha() and tail.islower():
            return m.group(0)
        if any(ch in "_=%" or ch.isdigit() for ch in tail) or (
            any(ch.isupper() for ch in tail[1:]) and any(ch.islower() for ch in tail)
        ):
            return f"{prefix}{REDACTED}"
        return m.group(0)

    return _RED_AT_BARE_RE.sub(_repl, text)


def _scan_cli_value(text: str, start: int) -> tuple[str, int, int]:
    """Return ``(kind, value_start, value_end)`` for a CLI argument starting at *start*."""
    n = len(text)
    if start >= n:
        return "bare", start, start
    if text[start] in ('"', "'"):
        quote = text[start]
        end = _scan_quoted_end(text, start + 1, quote)
        return "quoted", start + 1, end
    i = start
    while i < n:
        if text[i] == "[" and text.startswith(REDACTED, i):
            i += len(REDACTED)
            continue
        if text[i].isspace() or text[i] in ";|&),]}":
            break
        i += 1
    return "bare", start, i


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    low_all = text.lower()
    if "-pass" in low_all:
        text = _CLI_OPENSSL_PASS_RE.sub(
            lambda m: m.group(0) if m.group(2) == REDACTED else f"{m.group(1)}{REDACTED}",
            text,
        )

    if "--" in text:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _CLI_LONG_FLAG_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            flag = m.group(1).lower()
            sep = m.group(2)
            val_pos = m.end()
            if "\n" in sep:
                out.append(text[pos:val_pos])
                pos = val_pos
                continue
            _, vs, ve = _scan_cli_value(text, val_pos)
            raw_val = text[vs:ve]
            out.append(text[pos:vs])
            if not raw_val or raw_val == REDACTED or (flag == "--auth" and raw_val.lower() in _AUTH_FLAG_SAFE):
                out.append(raw_val)
            else:
                out.append(REDACTED)
            pos = ve
        text = "".join(out)

    # Short flags (-u/-U/-p/-P/-a) scoped linearly to avoid breaking e.g. `git push -u origin main`.
    has_short_flag = any(f in text for f in ("-u", "-U", "-p", "-P", "-a"))
    if not has_short_flag:
        return text
    low_all = text.lower()
    has_trigger = ":" in text or any(
        cmd in low_all
        for cmd in (
            "curl",
            "wget",
            "http",
            "aria2c",
            "zip",
            "unzip",
            "7z",
            "sshpass",
            "mysql",
            "mariadb",
            "mysqldump",
            "docker",
            "podman",
            "redis-cli",
        )
    )
    if not has_trigger:
        return text

    has_split = "\n" in text or ";" in text or "&" in text or "|" in text
    out = []
    pos = 0
    scan_pos = 0
    cmd_names: set[str] = set()
    n = len(text)
    while pos < n:
        m = _CLI_SHORT_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1)
        sep = m.group(2)
        val_pos = m.end()
        if "\n" in sep or val_pos >= n:
            out.append(text[pos:val_pos])
            pos = val_pos
            continue
        seg_start = scan_pos
        if has_split:
            for sm in _CMD_SPLIT_RE.finditer(text, scan_pos, m.start()):
                seg_start = sm.end()
                cmd_names.clear()
        new_slice_start = seg_start if seg_start > scan_pos else scan_pos
        for word in text[new_slice_start : m.start()].lower().split():
            cmd_names.add(os.path.basename(word.rstrip(":")))
        scan_pos = m.start()
        kind, vs, ve = _scan_cli_value(text, val_pos)
        if kind == "bare" and flag in ("-u", "-U"):
            while ve > vs and text[ve - 1] == ".":
                ve -= 1
        raw_val = text[vs:ve]
        should_redact = False
        if raw_val and raw_val != REDACTED:
            if flag in ("-u", "-U"):
                is_git_push = "git" in cmd_names and "push" in cmd_names
                if not is_git_push and (":" in raw_val or bool(cmd_names & _USER_FLAG_CMDS)):
                    should_redact = True
            elif flag in ("-p", "-P"):
                if flag == "-P" and bool(cmd_names & {"zip", "unzip", "7z"}):
                    should_redact = True
                elif bool(cmd_names & {"sshpass", "mysql", "mariadb", "mysqldump"}):
                    should_redact = True
                elif bool(cmd_names & {"docker", "podman"}) and "login" in cmd_names:
                    should_redact = True
            elif flag == "-a" and "redis-cli" in cmd_names:
                should_redact = True
        out.append(text[pos:vs])
        out.append(REDACTED if should_redact else raw_val)
        pos = ve
    return "".join(out)


def _scan_kv_bare_end(text: str, start: int) -> int:
    i = start
    n = len(text)
    while i < n:
        m = _KV_BARE_STOP_RE.search(text, i)
        if m is None:
            return n
        pos = m.start()
        ch = text[pos]
        if ch == "[":
            if text.startswith(REDACTED, pos):
                i = pos + len(REDACTED)
                continue
            i = pos + 1
            continue
        if ch == "%":
            if pos + 3 <= n and text[pos : pos + 3].lower() in ("%26", "%23"):
                return pos
            if pos + 5 <= n and text[pos : pos + 5].lower() in ("%2526", "%2523"):
                return pos
            i = pos + 1
            continue
        return pos
    return n


def _has_kv_boundary(text: str, start: int) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if prev not in _KV_BOUNDARY_CHARS:
        return True
    if start >= 3 and text[start - 3 : start].lower() in _ENCODED_DELIMS_3:
        return True
    if start >= 5 and text[start - 5 : start].lower() in _ENCODED_DELIMS_5:
        return True
    return False


def _redact_kv_and_query(text: str) -> str:
    low = text.lower()
    if (
        ":" not in text
        and "=" not in text
        and "%3d" not in low
        and "%253d" not in low
        and "%3a" not in low
        and "%253a" not in low
    ):
        return text
    if not any(h in low for h in _KV_HINT_SUBSTRS):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _KV_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        raw_key = m.group(1)
        norm_key = raw_key.lower().replace("_", "").replace("-", "")
        key_start = m.start(1)
        if norm_key not in _SECRET_KEYS_SET or (key_start == m.start() and not _has_kv_boundary(text, key_start)):
            out.append(text[pos : key_start + len(raw_key)])
            pos = key_start + len(raw_key)
            continue
        prefix = m.group(2)
        key = norm_key
        val_pos = m.end()
        # Preserve original prefix and handle quoted, escaped-quoted, or bare values.
        is_esc_json = text[val_pos : val_pos + 2] == '\\"'
        if is_esc_json:
            vs = val_pos + 2
            ve, _ = _scan_json_escaped_end(text, vs)
        elif val_pos < n and text[val_pos] in ('"', "'"):
            vs = val_pos + 1
            ve = _scan_quoted_end(text, vs, text[val_pos])
        else:
            vs = val_pos
            ve = _scan_kv_bare_end(text, vs)

        raw_val = text[vs:ve]
        core, trail = (
            (raw_val, "")
            if (is_esc_json or (val_pos < n and text[val_pos] in ('"', "'")))
            else _strip_trailing_punct(raw_val)
        )
        low_core = core.lower()
        skip = (
            not core
            or core == REDACTED
            or (key == "token" and low_core in _SAFE_KV_WORDS)
            or (key in ("pass", "password", "passwd", "passphrase", "secret", "bearer") and low_core in _SAFE_KV_WORDS)
            or (key == "pass" and ":" in prefix and core.isdigit() and len(core) <= 3)
            or (key == "bearer" and not _looks_like_secret_token(core) and "=" not in prefix)
        )
        out.append(text[pos:vs])
        out.append(f"{core}{trail}" if skip else f"{REDACTED}{trail}")
        pos = ve
    text = "".join(out)

    if "key" not in text.lower():
        return text
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _QUERY_GENERIC_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        vs = m.end()
        ve = _scan_kv_bare_end(text, vs)
        val = text[vs:ve]
        out.append(text[pos:vs])
        if not val or val == REDACTED or (len(val) < 8 and REDACTED not in val):
            out.append(val)
        else:
            out.append(REDACTED)
        pos = ve
    return "".join(out)


def _redact_standalone_auth(text: str) -> str:
    n = len(text)
    red_len = len(REDACTED)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _STANDALONE_AUTH_PREFIX_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        tok_start = m.end()
        tok_end = _find_enc_stop(text, tok_start, _ENC_AUTH_STOP_RE)
        raw_tok = text[tok_start:tok_end]
        core, trail = _strip_trailing_punct(raw_tok)
        has_red = REDACTED in core
        if has_red or (len(core) >= 8 and _looks_like_secret_token(core)):
            cur = tok_end
            if has_red:
                # Collapse monotonic runs of `//[REDACTED] [REDACTED] <S>` without nested regexes.
                while cur < n:
                    sep_m = _ENC_SEP_RE.match(text, cur)
                    if sep_m is None:
                        break
                    nxt = sep_m.end()
                    nend = _find_enc_stop(text, nxt, _ENC_AUTH_STOP_RE)
                    ntok = text[nxt:nend]
                    if not ntok:
                        break
                    if ntok == REDACTED or (
                        ntok.startswith("//") and ntok.endswith(REDACTED) and len(ntok) <= red_len + 8
                    ):
                        cur = nend
                        trail = ""
                        continue
                    if ntok.lstrip("/") == REDACTED or REDACTED in ntok:
                        cur = nend
                        trail = ""
                        continue
                    ncore, ntrail = _strip_trailing_punct(ntok)
                    if (
                        not ncore
                        or ncore.startswith("-")
                        or ncore.lower() in _SAFE_PROSE_WORDS
                        or (ncore.endswith(":") and len(ncore) <= 33)
                        or not _looks_like_secret_token(ncore)
                    ):
                        break
                    cur = nend
                    trail = ntrail
                    break
            out.append(text[pos:tok_start])
            out.append(f"{REDACTED}{trail}")
            pos = cur
            continue
        out.append(text[pos:tok_end])
        pos = tok_end
    return "".join(out)


def _redact_standalone_and_prose(text: str) -> str:
    low = text.lower()
    if "bearer" in low or "basic" in low:
        text = _redact_standalone_auth(text)

    if "digest" in low:
        text = _DIGEST_PARAM_RE.sub(
            lambda m: (
                m.group(0)
                if m.group(2).strip("\"'") == REDACTED
                else (
                    f"{m.group(1)}{m.group(2)[0]}{REDACTED}{m.group(2)[0]}"
                    if len(m.group(2)) >= 2 and m.group(2)[0] == m.group(2)[-1] and m.group(2)[0] in ('"', "'")
                    else f"{m.group(1)}{REDACTED}"
                )
            ),
            text,
        )

    if "password" in low or "passwd" in low or "passphrase" in low:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PROSE_PW_IS_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            vs_probe = m.end()
            if vs_probe >= n:
                out.append(text[pos:])
                break
            if text[vs_probe] in ('"', "'"):
                vs = vs_probe + 1
                ve = _scan_quoted_end(text, vs, text[vs_probe])
                val = text[vs:ve]
                out.append(text[pos:vs])
                out.append(val if not val or val == REDACTED else REDACTED)
                pos = ve
                continue
            ve = _scan_kv_bare_end(text, vs_probe)
            raw_val = text[vs_probe:ve]
            core, trail = _strip_trailing_punct(raw_val)
            out.append(text[pos:vs_probe])
            if not core or core == REDACTED or core.lower() in _SAFE_PROSE_WORDS:
                out.append(raw_val)
            else:
                out.append(f"{REDACTED}{trail}")
            pos = ve
        text = "".join(out)

        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PROSE_PW_DIRECT_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            vs_probe = m.end()
            if vs_probe >= n:
                out.append(text[pos:])
                break
            if text[vs_probe] in ('"', "'"):
                vs = vs_probe + 1
                ve = _scan_quoted_end(text, vs, text[vs_probe])
                val = text[vs:ve]
                out.append(text[pos:vs])
                out.append(val if not val or val == REDACTED else REDACTED)
                pos = ve
                continue
            ve = _scan_kv_bare_end(text, vs_probe)
            raw_val = text[vs_probe:ve]
            core, trail = _strip_trailing_punct(raw_val)
            out.append(text[pos:vs_probe])
            if core != REDACTED and core.lower() not in _SAFE_PROSE_WORDS and _looks_like_secret_token(core):
                out.append(f"{REDACTED}{trail}")
            else:
                out.append(raw_val)
            pos = ve
        text = "".join(out)
    return text


def _redact_smuggled_after_marker(text: str) -> str:
    if REDACTED not in text:
        return text
    n = len(text)
    red_len = len(REDACTED)
    out: list[str] = []
    pos = 0
    while pos < n:
        idx = text.find(REDACTED, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        prefix_kind = ""
        enc_colon_len = 0
        if idx >= 3 and text[idx - 3 : idx] == "//=":
            prefix_kind = "//="
        elif idx >= 2 and text[idx - 2 : idx] == "//":
            prefix_kind = "//"
        elif idx >= 1 and text[idx - 1] == "/":
            prefix_kind = "/"
        elif idx >= 1 and text[idx - 1] == "=":
            prefix_kind = "="
        elif idx >= 1 and text[idx - 1] == ":":
            prefix_kind = ":"
        elif idx >= 3 and text[idx - 3 : idx].lower() == "%3a":
            prefix_kind = ":"
            enc_colon_len = 3
        elif idx >= 5 and text[idx - 5 : idx].lower() == "%253a":
            prefix_kind = ":"
            enc_colon_len = 5
        elif idx >= 2 and text[idx - 1] in (" ", "\t"):
            j = idx - 1
            while j > pos and text[j - 1] in (" ", "\t"):
                j -= 1
            if j > pos and text[j - 1] == ":":
                prefix_kind = ":"

        # Handle u/<S>:[REDACTED] and encoded u%2F<S>%3A[REDACTED] / u%252F<S>%253A[REDACTED] (without @).
        if prefix_kind == ":" and (enc_colon_len > 0 or (idx >= 1 and text[idx - 1] == ":")):
            user_end = idx - (enc_colon_len if enc_colon_len > 0 else 1)
            user_start = user_end
            while user_start > pos and text[user_start - 1] not in " \t\n\r\"'<>(),;[]{}#&/?=":
                user_start -= 1
            slash_ok = False
            if user_start > 0 and text[user_start - 1] == "/":
                slash_ok = True
            elif enc_colon_len > 0:
                seg_low = text[user_start:user_end].lower()
                enc_sl = "%252f" if enc_colon_len == 5 else "%2f"
                sl_pos = seg_low.rfind(enc_sl)
                if sl_pos != -1:
                    user_start = user_start + sl_pos + len(enc_sl)
                    slash_ok = True
            if slash_ok and user_start < user_end:
                cand = text[user_start:user_end]
                if cand != REDACTED and _looks_like_secret_token(cand):
                    out.append(text[pos:user_start])
                    out.append(REDACTED)
                    pos = user_end
                    continue

        if not prefix_kind:
            out.append(text[pos : idx + red_len])
            pos = idx + red_len
            continue

        chain_end = idx + red_len
        multi_red = False
        slash_red_edited = False
        out.append(text[pos:chain_end])
        cur = chain_end
        while cur < n:
            if text[cur] in (":", "/", "@", "="):
                sep_end = cur + 1
                while sep_end < n and text[sep_end] in (":", "/", "@", "="):
                    sep_end += 1
                if text.startswith(REDACTED, sep_end):
                    out.append(text[cur : sep_end + red_len])
                    cur = sep_end + red_len
                    multi_red = True
                    continue
                if text[cur] == ":" and prefix_kind in ("//", "//=", "/"):
                    sm = _RED_SEG_STOP_RE.search(text, sep_end)
                    seg_end = n if sm is None else sm.start()
                    seg = text[sep_end:seg_end]
                    if (
                        seg
                        and seg != REDACTED
                        and REDACTED not in seg
                        and not (seg.isdigit() and len(seg) <= 5)
                        and seg.lower() not in _SAFE_PROSE_WORDS
                    ):
                        out.append(text[cur:sep_end])
                        out.append(REDACTED)
                        cur = seg_end
                        slash_red_edited = True
                    break
                if text[cur] in ("/", "=") and (prefix_kind in ("//", "//=", "/", "=") or multi_red):
                    sm = _RED_SEG_STOP_RE.search(text, sep_end)
                    seg_end = n if sm is None else sm.start()
                    seg = text[sep_end:seg_end]
                    seg_low = seg.lower()
                    if (
                        seg
                        and seg != REDACTED
                        and REDACTED not in seg
                        and seg_low not in _BENIGN_RED_PATH_SEGS
                        and seg_low not in _SAFE_PROSE_WORDS
                        and (prefix_kind in ("//", "//=") or text[cur] == "/" or _looks_like_secret_token(seg))
                    ):
                        if text[cur] == "/" and not _looks_like_secret_token(seg) and seg_low.isalpha():
                            break
                        out.append(text[cur:sep_end])
                        out.append(REDACTED)
                        cur = seg_end
                        slash_red_edited = True
                    break
                break
            break

        ws_start = cur
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur > ws_start and not slash_red_edited:
            last_red_end = ws_start
            while cur < n:
                if text.startswith(REDACTED, cur):
                    cand_end = cur + red_len
                    while cand_end < n and text[cand_end] in (":", "/", "@", "="):
                        se = cand_end + 1
                        while se < n and text[se] in (":", "/", "@", "="):
                            se += 1
                        if text.startswith(REDACTED, se):
                            cand_end = se + red_len
                            continue
                        break
                    last_red_end = cand_end
                    multi_red = True
                    probe = cand_end
                    while probe < n and text[probe] in (" ", "\t"):
                        probe += 1
                    if probe == cand_end:
                        cur = cand_end
                        break
                    cur = probe
                    continue
                break
            if cur < n and text[cur] not in ("\n", "\r", '"', "'", ";", ")", "]", "}", ",", "<", ">"):
                sm = _KV_BARE_STOP_RE.search(text, cur)
                tok_end = n if sm is None else sm.start()
                while tok_end < n and text[tok_end] == "%":
                    if tok_end + 3 <= n and text[tok_end : tok_end + 3].lower() in ("%26", "%23"):
                        break
                    if tok_end + 5 <= n and text[tok_end : tok_end + 5].lower() in ("%2526", "%2523"):
                        break
                    sm2 = _KV_BARE_STOP_RE.search(text, tok_end + 1)
                    tok_end = n if sm2 is None else sm2.start()
                ntok = text[cur:tok_end]
                ncore, ntrail = _strip_trailing_punct(ntok)
                is_strong_prefix = prefix_kind in ("//", "//=") or multi_red
                is_skip_tok = (
                    not ncore
                    or ncore == REDACTED
                    or REDACTED in ncore
                    or ncore.startswith("-")
                    or ncore.lower() in _SAFE_PROSE_WORDS
                    or (ncore.endswith(":") and len(ncore) <= 33)
                    or (_KV_NEXT_PAIR_RE.match(ncore) is not None and not ncore.startswith("="))
                    or "://" in ncore
                )
                if not is_skip_tok and (is_strong_prefix or _looks_like_secret_token(ncore)):
                    out.append(text[ws_start:last_red_end])
                    if ntrail:
                        out.append(ntrail)
                    pos = tok_end
                    continue
            out.append(text[ws_start:last_red_end])
            pos = last_red_end
            continue
        pos = cur
    return "".join(out)


def _truncate_safe(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    suffix = "...[truncated]"
    if max_len <= len(suffix):
        return text[:max_len]
    cut = max_len - len(suffix)
    marker_start = text.rfind("[", max(0, cut - len(REDACTED)), cut)
    if marker_start != -1 and text.startswith(REDACTED, marker_start) and marker_start + len(REDACTED) > cut:
        cut = marker_start
    return f"{text[:cut]}{suffix}"


def sanitize_diagnostic(text: object, *, max_len: int | None = None) -> str:
    """Strip terminal/invisible controls and redact credentials in linear O(N) time."""
    if isinstance(text, str):
        s = text
    elif isinstance(text, (bytes, bytearray)):
        s = bytes(text).decode("utf-8", errors="replace")
    else:
        s = str(text)

    if "\r" in s:
        s = s.replace("\r\n", "\n").replace("\r", " ")
    if "\u2028" in s or "\u2029" in s:
        s = _LINE_SEP_RE.sub(" ", s)
    if any(ch in s for ch in ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")):
        s = _ANSI_RE.sub("", s)
    s = _CONTROL_INVIS_RE.sub("", s)

    s = _redact_pem_pgp(s)
    s = _redact_ppk(s)
    if "age-secret-key-" in s.lower():
        s = _AGE_SECRET_RE.sub(REDACTED, s)
    if any(p in s for p in ("MII", "MIJ", "MIG", "MIH", "MC4CAQAw", "MHcCAQEE")):
        s = _DER_KEY_RE.sub(REDACTED, s)
    s = _redact_webhooks(s)
    s = _PREFIXED_TOKEN_RE.sub(REDACTED, s)
    s = _redact_headers(s)
    s = _redact_json_escaped_kv(s)
    s = _redact_uris(s)
    s = _redact_red_at_bare_tok(s)
    s = _redact_cli_flags(s)
    s = _redact_kv_and_query(s)
    s = _redact_standalone_and_prose(s)
    s = _redact_smuggled_after_marker(s)

    if max_len is not None:
        return _truncate_safe(s, max_len)
    return s


# --- Validation & safe atomic file installation ---


def _emit_error(message: str) -> None:
    sanitized = sanitize_diagnostic(message, max_len=MAX_DIAGNOSTIC_CHARS)
    sys.stderr.write(f"gen_locate_sound: {sanitized or 'error'}\n")


def _validate_positive_finite(value: object, name: str, *, maximum: float) -> float:
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, float, np.integer, np.floating)):
        raise ValueError(f"{name} must be a real number")
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} exceeds maximum {maximum}") from exc
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite")
    if num <= 0.0:
        raise ValueError(f"{name} must be > 0")
    if num > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return num


def _validate_sample_rate(value: object) -> int:
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, np.integer)):
        raise ValueError("SR must be a positive integer")
    sr = int(value)
    if sr <= 0 or sr > MAX_SAMPLE_RATE:
        raise ValueError(f"SR must be between 1 and {MAX_SAMPLE_RATE}")
    return sr


def _validate_target_path(target: Path) -> Path:
    raw = str(target)
    if "\x00" in raw:
        raise ValueError(f"destination path contains NUL byte: {target}")
    if target.name in ("", ".", ".."):
        raise ValueError(f"destination must be a file path: {target}")
    if ".." in target.parts:
        raise ValueError(f"destination path must not contain '..': {target}")
    return target if target.is_absolute() else Path.cwd() / target


def _open_parent_dir_no_symlink(target: Path) -> tuple[int, str]:
    path = _validate_target_path(target)
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        for part in path.parent.parts[1:]:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
    except OSError as exc:
        os.close(cur_fd)
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise OSError(errno.ELOOP, f"refusing symlinked parent directory for {target}") from exc
        raise
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd, path.name


def _assert_target_safe(parent_fd: int, name: str, target: Path) -> None:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink target: {target}")
    if stat.S_ISDIR(st.st_mode):
        raise OSError(errno.EISDIR, f"refusing directory target: {target}")
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"refusing non-regular target: {target}")


def _write_temp_in_dir(parent_fd: int, target_name: str, data: bytes) -> str:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    stem = target_name[:64]
    last_exc: FileExistsError | None = None
    for _ in range(16):
        tmp_name = f".{stem}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
        except FileExistsError as exc:
            last_exc = exc
            continue
        try:
            view = memoryview(data)
            written_total = 0
            while written_total < len(view):
                written = os.write(fd, view[written_total:])
                if written <= 0:
                    raise OSError(errno.EIO, f"short write while staging {target_name}")
                written_total += written
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            raise
        os.close(fd)
        return tmp_name
    raise OSError(errno.EEXIST, f"could not allocate unique temp file for {target_name}") from last_exc


def _read_regular_no_symlink(path: Path, *, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"generated file is not a regular file: {path}")
        if st.st_size <= 0:
            raise ValueError(f"generated MP3 is empty: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"generated MP3 exceeds {max_bytes} bytes: {path}")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        data = fh.read(max_bytes + 1)
    if not data:
        raise ValueError(f"generated MP3 is empty: {path}")
    if len(data) > max_bytes:
        raise ValueError(f"generated MP3 exceeds {max_bytes} bytes: {path}")
    return data


def _write_wav_no_symlink(wav: Path, sr: int, pcm_bytes: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(str(wav), flags, 0o600)
    try:
        fh = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        with wave.open(fh, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(sr)
            w.writeframes(pcm_bytes)


def strike(freq: float, dur: float = 0.6) -> Any:
    sr = _validate_sample_rate(SR)
    freq_hz = _validate_positive_finite(freq, "freq", maximum=MAX_FREQ_HZ)
    dur_sec = _validate_positive_finite(dur, "dur", maximum=MAX_DUR_SEC)
    sample_count = int(sr * dur_sec)
    if sample_count <= 0:
        raise ValueError("dur must produce at least one sample")
    t = np.arange(sample_count) / sr
    tone = sum(a * np.sin(2 * np.pi * freq_hz * k * t) * np.exp(-t / d) for k, a, d in PARTIALS)
    noise = RNG.standard_normal(t.size) * np.exp(-t / 0.025)
    noise = np.convolve(noise, [1, -0.6], mode="same")  # tilt toward highs for a crisp tick
    attack = np.minimum(1.0, t / 0.002)
    return attack * (0.75 * tone / 2.5 + 0.35 * noise)


def main() -> int:
    opened_dirs: list[tuple[Path, int, str]] = []
    staged_temps: list[tuple[int, str]] = []
    try:
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg is None:
            _emit_error("ffmpeg not found in PATH")
            return 1

        sr = _validate_sample_rate(SR)
        clip_sec = _validate_positive_finite(CLIP_SEC, "CLIP_SEC", maximum=MAX_CLIP_SEC)
        clip_samples = int(sr * clip_sec)
        if clip_samples <= 0:
            raise ValueError("CLIP_SEC must produce at least one sample")

        # Validate both destination paths and hold non-symlink parent dir_fds before invoking ffmpeg.
        targets = (Path(OUT), Path(AGENT_COPY))
        for target in targets:
            parent_fd, name = _open_parent_dir_no_symlink(target)
            opened_dirs.append((target, parent_fd, name))
            _assert_target_safe(parent_fd, name, target)

        clip = np.zeros(clip_samples)
        for start in (0.0, 1.9):  # two phrases per clip, with a breath between them
            for i, f in enumerate(NOTES):
                s = strike(f)
                at = int(sr * (start + 0.16 * i))
                if at < clip.size:
                    clip[at : at + s.size] += s[: clip.size - at]
        clip = np.tanh(1.6 * clip)  # gentle saturation: louder on a phone speaker, no clipping
        if clip.size == 0 or not bool(np.all(np.isfinite(clip))):
            raise ValueError("generated audio clip contains non-finite samples")
        peak = float(np.max(np.abs(clip)))
        if not math.isfinite(peak) or peak <= 0.0:
            raise ValueError("generated audio clip is silent or non-finite")
        scale = 0.95 / peak
        if not math.isfinite(scale):
            raise ValueError("generated audio clip peak is too small to normalize")
        clip *= scale
        if not bool(np.all(np.isfinite(clip))):
            raise ValueError("normalized audio clip contains non-finite samples")

        pcm_bytes = (clip * 32767).astype("<i2").tobytes()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            wav = tmp_dir / "locate.wav"
            tmp_mp3 = tmp_dir / "locate.mp3"
            _write_wav_no_symlink(wav, sr, pcm_bytes)
            proc = subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-loglevel",
                    "error",
                    "-i",
                    str(wav),
                    "-codec:a",
                    "libmp3lame",
                    "-b:a",
                    "128k",
                    str(tmp_mp3),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=FFMPEG_TIMEOUT_SEC,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()
                msg = f"ffmpeg failed with exit code {proc.returncode}"
                if detail:
                    msg = f"{msg}: {detail}"
                _emit_error(msg)
                return 1
            mp3_bytes = _read_regular_no_symlink(tmp_mp3, max_bytes=MAX_MP3_BYTES)

        staged: list[tuple[Path, int, str, str]] = []
        for target, parent_fd, name in opened_dirs:
            tmp_name = _write_temp_in_dir(parent_fd, name, mp3_bytes)
            staged_temps.append((parent_fd, tmp_name))
            staged.append((target, parent_fd, name, tmp_name))

        for target, parent_fd, name, _ in staged:
            _assert_target_safe(parent_fd, name, target)

        for _, parent_fd, name, tmp_name in staged:
            os.replace(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            staged_temps.remove((parent_fd, tmp_name))
            os.fsync(parent_fd)

        print(OUT, AGENT_COPY)
        return 0
    except KeyboardInterrupt:
        _emit_error("interrupted")
        return 130
    except subprocess.TimeoutExpired as exc:
        detail = ""
        if exc.stderr:
            detail = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, (bytes, bytearray))
                else str(exc.stderr)
            )
        msg = f"ffmpeg timed out after {FFMPEG_TIMEOUT_SEC}s"
        if detail.strip():
            msg = f"{msg}: {detail.strip()}"
        _emit_error(msg)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _emit_error(str(exc))
        return 1
    finally:
        for parent_fd, tmp_name in staged_temps:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        for _, parent_fd, _ in opened_dirs:
            try:
                os.close(parent_fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
