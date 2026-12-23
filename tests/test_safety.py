"""Safety layer tests: annotations, read-only mode, confirmation gates, and HTTP access control."""

import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
CACHE = tempfile.mkdtemp()
ISOLATED = {"MCP_READ_ONLY": "", "ARTIFACT_MCP_CACHE_DIR": CACHE}
os.environ.update(ISOLATED)

from artifact_mcp import safety, server  # noqa: E402

MODULE = "artifact_mcp"
WRITES = {
    "artifact_cleanup_old_snapshots", "artifact_promote_release", "artifact_upload_binary",
}
GATED: dict = {}


def tools(read_only: bool) -> dict:
    code = (
        "import asyncio, json\n"
        f"from {MODULE}.server import mcp\n"
        "print(json.dumps({t.name: t.annotations.readOnlyHint for t in asyncio.run(mcp.list_tools())}))"
    )
    env = {**os.environ, **ISOLATED, "MCP_READ_ONLY": str(read_only).lower(), "PYTHONPATH": str(ROOT / "src")}
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


class AnnotationTests(unittest.TestCase):
    def test_every_tool_is_annotated_and_gated_tools_are_destructive(self):
        found = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
        self.assertTrue(all(t.annotations for t in found.values()))
        for name in GATED:
            self.assertTrue(found[name].annotations.destructiveHint, name)
            self.assertIn("confirm", found[name].inputSchema["properties"], name)
            self.assertNotIn("confirm", found[name].inputSchema.get("required", []), name)

    def test_read_only_mode_removes_every_write_tool(self):
        full, limited = tools(False), tools(True)
        self.assertEqual(WRITES, set(full) - set(limited))
        self.assertTrue(limited)


class ConfirmTests(unittest.TestCase):
    def test_confirm_reaches_the_tool_through_mcp(self):
        calls = []

        @safety.confirm_first("remove {what}")
        def remove(what: str, count: int = 1) -> str:
            """Remove something."""
            calls.append((what, count))
            return "removed"

        from mcp.server.fastmcp import FastMCP

        app = FastMCP("t")
        app.tool()(remove)

        def call(**args):
            return str(asyncio.run(app.call_tool("remove", args)))

        self.assertIn("remove disk", call(what="disk"))
        self.assertEqual([], calls)
        self.assertIn("removed", call(what="disk", count=2, confirm=True))
        self.assertEqual([("disk", 2)], calls)


class AutoConnectTests(unittest.TestCase):
    def test_environment_session_connects_once_in_the_server_loop(self):
        loops = []

        async def connect():
            loops.append(asyncio.get_running_loop())

        async def start():
            async with server._lifespan(server.mcp):
                pass
            async with server._lifespan(server.mcp):
                pass
            return asyncio.get_running_loop()

        with mock.patch.object(server, "_autoconnect_done", False), mock.patch.object(server, "_try_autoconnect", connect):
            loop = asyncio.run(start())
        self.assertEqual([loop], loops)


class HttpTests(unittest.TestCase):
    def test_public_address_without_token_is_refused(self):
        env = {"MCP_TRANSPORT": "http", "HOST": "0.0.0.0", "MCP_AUTH_TOKEN": "", "MCP_ALLOW_UNAUTHENTICATED": ""}
        with mock.patch.dict(os.environ, env), mock.patch("uvicorn.run") as run:
            with self.assertRaises(SystemExit):
                safety.run(server.mcp)
            run.assert_not_called()

    def test_token_and_host_name_are_checked_on_a_real_server(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env = {
            **os.environ, **ISOLATED, "MCP_TRANSPORT": "http", "PORT": str(port), "MCP_AUTH_TOKEN": "s3cret-token",
            "PYTHONPATH": str(ROOT / "src"),
        }
        env.pop("HOST", None)
        process = subprocess.Popen(
            [sys.executable, "-m", f"{MODULE}.server"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        def post(token="", host=""):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
            headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            if host:
                headers["Host"] = host
            request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", body, headers)
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    return response.status
            except urllib.error.HTTPError as exc:
                return exc.code

        try:
            for _ in range(150):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2).close()
                    break
                except OSError:
                    time.sleep(0.2)
            self.assertEqual(401, post())
            self.assertEqual(401, post("wrong"))
            self.assertEqual(200, post("s3cret-token"))
            self.assertIn(post("s3cret-token", host="evil.example"), (403, 421))
        finally:
            process.kill()
            process.wait()


if __name__ == "__main__":
    unittest.main()
