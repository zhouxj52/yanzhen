"""Runs only inside the isolated application container. No expected values mounted."""

import importlib
import sys
import subprocess
import tempfile
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ForkingMixIn
from pathlib import Path

calls = json.loads(
    Path("/runner/calls.json").read_text(),
    object_hook=lambda d: tuple(d["$tuple"]) if list(d) == ["$tuple"] else d,
)


class Invoke(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
        self.send_response(status)
        if status == 422:
            self.send_header("X-YZ-Invocation-Error", "1")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200 if self.path == "/" else 404, {})

    def do_POST(self):
        try:
            index = json.loads(
                self.rfile.read(min(1024, int(self.headers["Content-Length"])))
            )["id"]
            if (
                self.path != "/invoke"
                or type(index) != int
                or not 0 <= index < len(calls)
            ):
                raise ValueError
            spec = calls[index]
            module = importlib.import_module(spec["module"])
            path = Path(module.__file__).resolve()
            if not path.is_relative_to("/source") and not path.is_relative_to(
                "/tmp/installed"
            ):
                raise ImportError
            if spec.get("script"):
                with tempfile.TemporaryDirectory() as folder:
                    script = Path(folder) / spec["method"]
                    script.write_text(spec["script"])
                    proc = subprocess.run(
                        [sys.executable, "-P", str(script), *spec["args"]],
                        input=spec["stdin"],
                        capture_output=True,
                        text=True,
                        cwd=folder,
                        timeout=5,
                    )
                    self.reply(
                        200,
                        {
                            "value": proc.stdout.removesuffix("\n"),
                            "exit": proc.returncode,
                        },
                    )
                return
            for setter in spec.get("setup", []):
                method = module
                for segment in setter["path"]:
                    if not segment.isidentifier() or segment.startswith("_"):
                        raise ValueError
                    method = getattr(method, segment)
                method(setter["argument"])
            value = getattr(module, spec["method"])(*spec["args"], **spec["kwargs"])
            if spec.get("materialize"):
                value = list(value)
            if spec.get("canonical"):
                value = json.dumps(
                    value,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                )
            self.reply(200, {"value": value})
        except Exception as exc:
            self.reply(422, {"error": type(exc).__name__})


class IsolatedServer(ForkingMixIn, HTTPServer):
    # The Linux runner isolates module globals and locale state per request.
    pass


IsolatedServer(("0.0.0.0", 8080), Invoke).serve_forever()
