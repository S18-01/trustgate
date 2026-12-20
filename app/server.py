"""Minimal service that TrustGate builds, signs and deploys.

The service itself is intentionally small: the point of this repository is the
supply chain around it (build provenance, signing, SBOM, admission policy).
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import struct
from pathlib import Path

MODEL = Path(__file__).parent / "models" / "risk-model.safetensors"


def model_info() -> dict:
    """Read the safetensors header only (a format that cannot carry code)."""
    raw = MODEL.read_bytes()
    (n,) = struct.unpack("<Q", raw[:8])
    header = json.loads(raw[8:8 + n])
    return {"metadata": header.pop("__metadata__", {}), "tensors": {k: v["shape"] for k, v in header.items()}}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (http.server naming)
        if self.path == "/healthz":
            body = json.dumps({"status": "ok"}).encode()
        elif self.path == "/model":
            body = json.dumps(model_info()).encode()
        else:
            body = json.dumps({
                "service": "trustgate-demo",
                "version": os.environ.get("APP_VERSION", "dev"),
            }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
