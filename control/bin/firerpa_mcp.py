from __future__ import annotations

import argparse
import hmac
import ipaddress
import math
import re
import subprocess
import sys
import unicodedata
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

import control.bin.firerpa_heal as heal
from control.lib import secretspec_exec
from control.lib.firerpa_auth import certificate_path
from control.lib.firerpa_consent import HealSession, check_consent
from control.lib.firerpa_fleet import get_fleet
from control.lib.secretspec_exec import APPROVED_SECRET, secretspec_token_command
from control.lib.site_logging import ERROR, log

LOG_NAME = "firerpa-mcp.log"
TOKEN_TIMEOUT_SEC = 10.0
TAILSCALE_TIMEOUT_SEC = 5.0
MAX_HOST_LEN = 128
MAX_TOKEN_LEN = 4096
MIN_PORT = 1
MAX_PORT = 65535
_MAX_ERROR_LEN = 512

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_BREAK_CHARS = frozenset({"\r", "\n", "\t", "\x85", "\u2028", "\u2029"})

_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_CSI_TRUNC_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*$")
_ANSI_ESC_RE = re.compile(r"\x1b(?:[()#%*+\-./][ -~]|[@-Z\\-_])")
_PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)")
_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization\s*:\s*[^\s,;'\"]+)\s+[^\s,;'\"]+")
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[^\s,;'\"]+")
# Redact RFC 3986 userinfo and non-RFC slash passwords (e.g. user:p/a/s@host)
# while preserving @user paths (e.g. https://example.com/@alice/post) and
# host:port prefixes (e.g. https://example.com:8443/@alice/post).
_URL_CREDS_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)(?:[^\s/?#@]+@|[^\s/?#@]*:(?!\d{1,5}/)[^\s?#@]*@)")
_HOST_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_BIND_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def _has_unsafe_chars(text: str) -> bool:
    """Return True if *text* contains control, format/bidi, surrogate, or line/paragraph separator chars."""
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in text)


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI CSI/OSC/DCS/C1/bare-ESC sequences and unsafe Unicode categories."""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_DCS_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_TRUNC_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    out: list[str] = []
    for ch in cleaned:
        if ch in _LINE_BREAK_CHARS:
            out.append(" ")
        elif unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES:
            out.append(ch)
    return "".join(out)


def _redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Replace any exact non-empty secret values with a fixed placeholder."""
    filtered = sorted({s for s in secrets if isinstance(s, str) and s}, key=len, reverse=True)
    for secret in filtered:
        text = text.replace(secret, "***")
    return text


def _sanitize_error(value: object, *, secrets: Iterable[str] = ()) -> str:
    """Return a single-line, bounded, redacted error string safe for logs and MCP responses."""
    raw = str(value)
    cleaned = _redact_secrets(raw, secrets)
    cleaned = _PEM_BLOCK_RE.sub("[redacted cert/key]", cleaned)
    cleaned = _strip_ansi_and_controls(cleaned)
    cleaned = _redact_secrets(cleaned, secrets)
    cleaned = _AUTH_HEADER_RE.sub(r"\1 ***", cleaned)
    cleaned = _BEARER_RE.sub(r"\1 ***", cleaned)
    cleaned = _URL_CREDS_RE.sub(r"\1***@", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > _MAX_ERROR_LEN:
        return cleaned[: _MAX_ERROR_LEN - 3] + "..."
    return cleaned


def _validate_timeout(timeout: object) -> float:
    """Return a positive finite timeout in seconds or raise ValueError."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a positive finite number")
    value = float(timeout)
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError("timeout must be a positive finite number")
    return value


def _is_valid_bearer_token(token: object) -> bool:
    """Return True iff *token* is a bounded printable non-space ASCII bearer token."""
    return isinstance(token, str) and 0 < len(token) <= MAX_TOKEN_LEN and all(0x21 <= ord(ch) <= 0x7E for ch in token)


def _parse_bearer_header(auth_header: object) -> str | None:
    """Strictly parse ``Authorization: Bearer <token>`` and return the token or None."""
    if not isinstance(auth_header, str):
        return None
    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        return None
    if len(auth_header) > len(prefix) + MAX_TOKEN_LEN:
        return None
    if _has_unsafe_chars(auth_header):
        return None
    token = auth_header[len(prefix) :]
    if not _is_valid_bearer_token(token):
        return None
    return token


def _validate_host_alias(host_alias: object) -> str:
    """Strictly validate a fleet host alias."""
    if not isinstance(host_alias, str) or not host_alias:
        raise ValueError("Invalid host alias: must be a non-empty string")
    if len(host_alias) > MAX_HOST_LEN:
        raise ValueError(f"Invalid host alias: exceeds {MAX_HOST_LEN} characters")
    if host_alias.startswith("-"):
        raise ValueError("Invalid host alias: must not start with '-'")
    if _has_unsafe_chars(host_alias) or any(ch.isspace() for ch in host_alias):
        raise ValueError("Invalid host alias: contains forbidden characters")
    if ".." in host_alias or not _HOST_ALIAS_RE.fullmatch(host_alias):
        raise ValueError("Invalid host alias: contains forbidden characters")
    return host_alias


def _validate_bind_host(host: object) -> str:
    """Strictly validate a bind host (IPv4/IPv6 literal or DNS hostname)."""
    if not isinstance(host, str) or not host:
        raise ValueError("Invalid host: must be a non-empty string")
    if len(host) > MAX_HOST_LEN:
        raise ValueError(f"Invalid host: exceeds {MAX_HOST_LEN} characters")
    if host.startswith("-"):
        raise ValueError("Invalid host: must not start with '-'")
    if _has_unsafe_chars(host) or any(ch.isspace() for ch in host):
        raise ValueError("Invalid host: contains forbidden characters")
    if "%" in host:
        raise ValueError("Invalid host: zone identifiers are not allowed")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if ".." in host or not _BIND_HOSTNAME_RE.fullmatch(host):
        raise ValueError("Invalid host: contains forbidden characters")
    if all(label.isdigit() for label in host.split(".")):
        raise ValueError("Invalid host: invalid numeric address")
    return host


def _validate_port(port: object) -> int:
    """Validate that *port* is a non-bool int in ``1..65535``."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Invalid port: must be an integer between {MIN_PORT} and {MAX_PORT}")
    if port < MIN_PORT or port > MAX_PORT:
        raise ValueError(f"Invalid port: must be between {MIN_PORT} and {MAX_PORT}")
    return port


def _parse_port(raw: str) -> int:
    """Argparse type converter for a strict ASCII TCP port in ``1..65535``."""
    if not isinstance(raw, str) or not raw or not raw.isascii() or not raw.isdigit():
        raise argparse.ArgumentTypeError(f"port must be an integer between {MIN_PORT} and {MAX_PORT}")
    value = int(raw)
    try:
        return _validate_port(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _log(level: int, msg: str) -> None:
    # stdout is the MCP stdio transport's JSON-RPC protocol channel when
    # this server runs with --transport stdio — never print diagnostics
    # there, the log file is the only sink.
    log(LOG_NAME, level, _strip_ansi_and_controls(msg))


Device: Any
try:
    from lamda.client import Device as _LamdaDevice

    Device = _LamdaDevice
except ImportError:
    Device = None


def get_bearer_token(*, timeout: float = TOKEN_TIMEOUT_SEC) -> str | None:
    """Fetch the bearer token; None when it does not resolve or is malformed.

    A broken SecretSpec boundary is not "the token is undeclared": building
    the command raises ``BoundaryUnavailable`` before the ``try``, so the
    caller can report the real repair instead of telling the operator to
    declare a secret that may already exist.
    """
    validated_timeout = _validate_timeout(timeout)
    cmd = secretspec_token_command(APPROVED_SECRET)
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=validated_timeout,
            check=True,
        )
        raw: object = res.stdout
        if not isinstance(raw, str):
            return None
        token = raw.rstrip("\r\n")
        return token if _is_valid_bearer_token(token) else None
    except Exception:
        return None


def get_tailscale_ip(*, timeout: float = TAILSCALE_TIMEOUT_SEC) -> str:
    """Return the local Tailscale IPv4 address, falling back to ``127.0.0.1``."""
    validated_timeout = _validate_timeout(timeout)
    try:
        res = subprocess.run(
            ["tailscale", "ip", "-4"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=validated_timeout,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return "127.0.0.1"

    if res.returncode == 0 and isinstance(res.stdout, str):
        for line in res.stdout.splitlines():
            candidate = line.strip()
            if not candidate or candidate.startswith("Warning") or _has_unsafe_chars(candidate):
                continue
            try:
                addr = ipaddress.IPv4Address(candidate)
            except ValueError:
                continue
            if addr.is_unspecified or addr.is_multicast:
                continue
            return str(addr)
    return "127.0.0.1"


class TokenAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, token: str | None) -> None:
        super().__init__(app)
        self.token = token if isinstance(token, str) and _is_valid_bearer_token(token) else ""

    async def dispatch(self, request: Any, call_next: Any) -> Any:
        if not self.token:
            return JSONResponse({"error": "Service unavailable"}, status_code=503)

        headers = request.headers
        getlist = getattr(headers, "getlist", None)
        if callable(getlist):
            auth_values = getlist("authorization")
            if len(auth_values) != 1:
                return JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            auth_header = auth_values[0]
        else:
            auth_values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "authorization"]
            if len(auth_values) != 1:
                return JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            auth_header = auth_values[0]

        token = _parse_bearer_header(auth_header)
        if token is None or not hmac.compare_digest(token.encode("ascii"), self.token.encode("ascii")):
            return JSONResponse(
                {"error": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return await call_next(request)
        except Exception as exc:
            _log(ERROR, f"Unhandled request error: {_sanitize_error(exc, secrets=(self.token,))}")
            return JSONResponse({"error": "Internal server error"}, status_code=500)


mcp = MCPServer("FIRERPA")


@mcp.tool()
def list_fleet() -> list[dict[str, str]]:
    try:
        fleet = get_fleet()
        return [
            {
                "alias": _strip_ansi_and_controls(str(f.alias)),
                "ip": _strip_ansi_and_controls(str(f.ip)),
            }
            for f in fleet
        ]
    except Exception as exc:
        return [{"error": _sanitize_error(exc)}]


def _resolve_host(host_alias: str):
    validated = _validate_host_alias(host_alias)
    fleet = get_fleet()
    for f in fleet:
        if f.alias == validated:
            return f
    return None


def _connect(host_alias: str):
    validated = _validate_host_alias(host_alias)
    if Device is None:
        raise RuntimeError("lamda-client not installed")
    f = _resolve_host(validated)
    if not f:
        raise ValueError(f"Unknown host alias: {validated}")
    target_ip = _validate_bind_host(f.ip)
    target_port = _validate_port(f.port)
    try:
        cert = certificate_path()
    except Exception as exc:
        _log(ERROR, f"FIRERPA certificate unavailable for {validated}: {_sanitize_error(exc)}")
        raise RuntimeError("FIRERPA service certificate unavailable") from None
    try:
        return Device(target_ip, port=target_port, certificate=cert)
    except Exception as exc:
        raise RuntimeError(
            f"Failed to connect to FIRERPA on {validated}: {_sanitize_error(exc, secrets=(cert,))}"
        ) from None


def _sanitize_result_value(value: Any) -> Any:
    return _sanitize_error(value) if isinstance(value, str) else value


@mcp.tool()
def device_status(host: str) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        d = _connect(validated)
        info = d.server_info()
        return {
            "firerpa": _sanitize_error(info.version),
            "sshd": "up" if heal.is_sshd_alive(d) else "down",
            "shizuku": "up" if heal.is_port_5555_alive(d) else "down",
            "bootloop": "up" if heal.is_bootloop_alive(d) else "down",
        }
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def heal_device(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"heal_device on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            results: dict[str, Any] = {}
            sshd_alive = heal.is_sshd_alive(d)
            port5555_alive = heal.is_port_5555_alive(d)
            bootloop_alive = heal.is_bootloop_alive(d)

            results["sshd"] = "up" if sshd_alive else "down"
            results["shizuku"] = "up" if port5555_alive else "down"
            results["bootloop"] = "up" if bootloop_alive else "down"

            if not sshd_alive:
                session.add_action("remove_sshd_down")
                results["sshd_down_file"] = _sanitize_result_value(heal.remove_sshd_down(d))
                if not heal.is_sshd_alive(d):
                    session.add_action("restart_sshd")
                    results["sshd_restart"] = _sanitize_result_value(heal.restart_sshd(d))

            if not port5555_alive:
                session.add_action("restart_shizuku")
                results["shizuku_restart"] = _sanitize_result_value(heal.restart_shizuku(d))

            if not bootloop_alive:
                session.add_action("restart_bootloop")
                results["bootloop_restart"] = _sanitize_result_value(heal.restart_bootloop(d))

            results["sshd_final"] = "up" if heal.is_sshd_alive(d) else "down"
            results["shizuku_final"] = "up" if heal.is_port_5555_alive(d) else "down"

            return results
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def restart_sshd(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"restart_sshd on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            session.add_action("remove_sshd_down")
            heal.remove_sshd_down(d)
            session.add_action("restart_sshd")
            res = _sanitize_result_value(heal.restart_sshd(d))
            return {"status": res, "consent": "proceeded"}
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def restart_shizuku(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"restart_shizuku on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            session.add_action("restart_shizuku")
            res = _sanitize_result_value(heal.restart_shizuku(d))
            return {"status": res}
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def restart_bootloop(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"restart_bootloop on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            session.add_action("restart_bootloop")
            res = _sanitize_result_value(heal.restart_bootloop(d))
            return {"status": res}
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


def _run_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=_parse_port, default=8000)
    args = parser.parse_args(argv)

    port = _validate_port(args.port)
    validated_host: str | None = None
    if args.host is not None:
        validated_host = _validate_bind_host(args.host)

    if args.transport == "stdio":
        mcp.run("stdio")
        return 0

    if args.transport == "streamable-http":
        # Fail closed. This used to log a warning and serve anyway, which meant
        # a missing token silently downgraded a tailnet-exposed MCP server to
        # no authentication at all -- and because the log line is a WARNING on
        # an otherwise healthy service, nothing surfaced it. It ran that way
        # from 2026-08-01 to 2026-08-15.
        try:
            token = get_bearer_token()
        except secretspec_exec.BoundaryUnavailable as exc:
            msg = f"Refusing to start HTTP transport: SecretSpec boundary unavailable: {_sanitize_error(exc)}"
            _log(ERROR, msg)
            print(msg, file=sys.stderr)
            return 78  # EX_CONFIG
        if not token or not _is_valid_bearer_token(token):
            msg = (
                f"Refusing to start HTTP transport: {secretspec_exec.APPROVED_SECRET} "
                "did not resolve or was invalid. Declare it with `sudo-secretspec add` and set it with "
                "`sudo-secretspec set` before starting this service."
            )
            _log(ERROR, msg)
            print(msg, file=sys.stderr)
            return 78  # EX_CONFIG

        try:
            host = validated_host if validated_host is not None else _validate_bind_host(get_tailscale_ip())
            # The MCP SDK enables DNS-rebinding protection by default with an empty
            # allowlist, which rejects EVERY Host header. That is why this service
            # answered `421 Invalid Host header` to every request and never served
            # a single successful session. Bind-address and port must be allowed
            # explicitly.
            url_host = f"[{host}]" if ":" in host else host
            app = mcp.streamable_http_app(
                host=host,
                transport_security=TransportSecuritySettings(
                    allowed_hosts=[url_host, f"{url_host}:{port}"],
                    allowed_origins=[f"http://{url_host}:{port}"],
                ),
            )
            app.add_middleware(TokenAuthMiddleware, token=token)
            uvicorn.run(app, host=host, port=port)
        except KeyboardInterrupt:
            return 130
        except Exception as exc:
            msg = f"Failed to start HTTP transport: {_sanitize_error(exc, secrets=(token,))}"
            _log(ERROR, msg)
            print(msg, file=sys.stderr)
            return 1
        return 0

    return 2


def main(argv: list[str] | None = None) -> int:
    try:
        return _run_main(argv)
    except KeyboardInterrupt:
        return 130
    except SystemExit as exc:
        if isinstance(exc.code, bool):
            return int(exc.code)
        if isinstance(exc.code, int):
            return exc.code
        return 1 if exc.code else 0
    except (OSError, ValueError, RuntimeError) as exc:
        msg = f"ERROR: {_sanitize_error(exc)}"
        _log(ERROR, msg)
        print(msg, file=sys.stderr)
        return 2
    except Exception as exc:
        msg = f"ERROR: {_sanitize_error(exc)}"
        _log(ERROR, msg)
        print(msg, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
