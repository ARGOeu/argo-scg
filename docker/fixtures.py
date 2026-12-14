"""Local, editable response fixtures for the POEM and WebAPI clients."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent / "fixtures"
ROUTES = {
    "/api/v2/metrics": ("metrics.json", False),
    "/api/v2/metricoverrides": ("overrides.json", False),
    "/api/v2/default_ports": ("default-ports.json", False),
    "/api/v2/metric_profiles": ("profiles.json", True),
    "/api/v2/topology/endpoints": ("endpoints.json", True),
    "/api/v2/topology/groups": ("groups.json", True),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/probe/health", "/probe/override"):
            result = {"status": "ok", "path": path}
        elif path in ROUTES:
            filename, wrapped = ROUTES[path]
            try:
                result = json.loads((ROOT / filename).read_text())
            except (OSError, ValueError) as error:
                self.send_error(500, str(error))
                return
            if wrapped:
                result = {"data": result}
        else:
            self.send_error(404)
            return
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
