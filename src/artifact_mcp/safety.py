"""Safety layer: tool annotations, read-only mode, confirmation gates, and HTTP access control.

The same file is used by the other DevOps MCP servers by Pawan Gunjkar. Keep the copies identical.

Environment:
    MCP_READ_ONLY=true              Only register tools that cannot change anything.
    MCP_AUTH_TOKEN=<secret>         Bearer token that HTTP clients must send.
    MCP_ALLOW_UNAUTHENTICATED=true  Listen beyond localhost without a token. Only for a server
                                    that sits behind something else that checks who is calling.
"""

from __future__ import annotations

import functools
import hmac
import inspect
import os
import sys
from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable

from mcp.types import ToolAnnotations

_TRUE = {"1", "true", "yes", "on"}
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_PREVIEW_CHARS = 2000


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE


def read_only_mode() -> bool:
    return env_flag("MCP_READ_ONLY")


# ------------------------------------------------------------
# Tool registration
# ------------------------------------------------------------

def install(mcp: Any, *, read: Iterable[str], local: Iterable[str] = (), destructive: Iterable[str] = ()) -> None:
    """Make every later @mcp.tool() carry annotations and respect read-only mode.

    read: name patterns of tools that never change anything.
    local: tools that only touch this server's own sessions or saved credentials.
    destructive: extra tools to mark destructive. Tools using @confirm_first are marked already.

    A tool that matches neither read nor local counts as a write, so a tool somebody forgets
    to classify is left out in read-only mode instead of slipping through.
    """
    read, local, destructive = tuple(read), tuple(local), tuple(destructive)
    register = mcp.tool

    def matches(name: str, patterns: tuple[str, ...]) -> bool:
        return any(fnmatchcase(name, pattern) for pattern in patterns)

    def tool(*args: Any, **kwargs: Any) -> Callable:
        def decorate(func: Callable) -> Callable:
            name = kwargs.get("name") or (args[0] if args else func.__name__)
            is_read = matches(name, read)
            is_local = matches(name, local)
            if read_only_mode() and not (is_read or is_local):
                return func
            options = dict(kwargs)
            options.setdefault(
                "annotations",
                ToolAnnotations(
                    readOnlyHint=is_read,
                    destructiveHint=not is_read
                    and (hasattr(func, "__confirm_first__") or matches(name, destructive)),
                ),
            )
            return register(*args, **options)(func)

        return decorate

    mcp.tool = tool


def confirm_first(action: str, when: Callable[[dict], bool] | None = None) -> Callable:
    """Add confirm=False to a tool. Until confirm is true it only says what it would do.

    action is a format string over the tool's own arguments, for example "delete branch {branch}".
    when limits the gate to some calls, for example only action == "stop".
    """

    def decorate(func: Callable) -> Callable:
        signature = inspect.signature(func, eval_str=True)

        @functools.wraps(func)
        def wrapper(*args: Any, confirm: bool = False, **kwargs: Any) -> Any:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            if confirm is not True and (when is None or when(bound.arguments)):
                shown = action.format(**bound.arguments)
                if len(shown) > _PREVIEW_CHARS:
                    shown = f"{shown[:_PREVIEW_CHARS]}… [{len(shown) - _PREVIEW_CHARS} more characters]"
                return (
                    f"⚠️ Nothing has been changed yet. This would {shown}\n\n"
                    "Show this to the user. Call again with confirm=true only after they agree."
                )
            return func(*args, **kwargs)

        parameters = [
            *signature.parameters.values(),
            inspect.Parameter("confirm", inspect.Parameter.KEYWORD_ONLY, default=False, annotation=bool),
        ]
        wrapper.__signature__ = signature.replace(parameters=parameters)  # type: ignore[attr-defined]
        wrapper.__annotations__ = {
            **{p.name: p.annotation for p in parameters if p.annotation is not inspect.Parameter.empty},
            "return": signature.return_annotation,
        }
        scope = "Always" if when is None else "For risky calls it"
        wrapper.__doc__ = (
            f"{inspect.cleandoc(func.__doc__ or '')}\n\n"
            f"{scope} returns a preview first. Pass confirm=true only after the user approves that preview."
        )
        wrapper.__confirm_first__ = True  # type: ignore[attr-defined]
        return wrapper

    return decorate


# ------------------------------------------------------------
# Transport
# ------------------------------------------------------------

class BearerAuth:
    """ASGI wrapper that needs "Authorization: Bearer <token>" on everything except /health."""

    def __init__(self, app: Any, token: str) -> None:
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope.get("path") != "/health":
            sent = next((value for key, value in scope.get("headers", []) if key.lower() == b"authorization"), b"")
            if not hmac.compare_digest(sent, self.expected):
                await send({
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
                })
                await send({"type": "http.response.body", "body": b'{"error":"Missing or wrong bearer token"}'})
                return
        await self.app(scope, receive, send)


def run(mcp: Any) -> None:
    """Start on stdio, or on HTTP when MCP_TRANSPORT or --http asks for it."""
    transport = os.environ.get("MCP_TRANSPORT", "").strip().lower()
    if not transport:
        transport = "streamable-http" if "--http" in sys.argv or os.environ.get("K_SERVICE") else "stdio"
    if transport not in ("http", "streamable-http", "sse"):
        mcp.run(transport="stdio")
        return

    host = os.environ.get("HOST", "").strip() or ("0.0.0.0" if os.environ.get("K_SERVICE") else "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    token = os.environ.get("MCP_AUTH_TOKEN", "").strip()
    loopback = host in _LOOPBACK

    if not loopback and not token and not env_flag("MCP_ALLOW_UNAUTHENTICATED"):
        print(
            f"Refusing to listen on {host} without a token: anyone who can reach this port could use your "
            "saved credentials. Set MCP_AUTH_TOKEN to a long random value, or use HOST=127.0.0.1. "
            "If a gateway in front already checks callers, set MCP_ALLOW_UNAUTHENTICATED=true.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    import uvicorn
    from mcp.server.transport_security import TransportSecuritySettings

    mcp.settings.host = host
    mcp.settings.port = port
    mcp.settings.stateless_http = True
    mcp.settings.json_response = True
    # On localhost, only accept localhost host names, so a web page cannot reach the server
    # by pointing its own domain at 127.0.0.1. Elsewhere the public name is unknown and the
    # token does the protecting.
    names = [f"{name}:*" for name in ("127.0.0.1", "localhost", "[::1]")]
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=loopback,
        allowed_hosts=names if loopback else [],
        allowed_origins=[f"http://{name}" for name in names] if loopback else [],
    )
    app = mcp.sse_app() if transport == "sse" else mcp.streamable_http_app()
    uvicorn.run(BearerAuth(app, token) if token else app, host=host, port=port, log_level="warning")
