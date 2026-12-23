from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import socket
from urllib.parse import urlsplit


SOCKET_PATH = os.environ.get("DOCKER_SOCKET_PATH", "/var/run/docker.sock")
APP_NAME = os.environ.get("DOCKER_ALLOWED_APP", "hexbounty-phase47-app-phase48")
NETWORK_NAME = os.environ.get(
    "DOCKER_ALLOWED_NETWORK", "hexbounty-phase47-lab-20261107"
)
API_PATH = re.compile(r"^(?P<prefix>/v[0-9]+\.[0-9]+)?(?P<route>/.*)$")
INSPECT_PATH = re.compile(r"^/containers/([^/]+)/json$")


class UnixHTTPConnection(HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET_PATH)


class DockerReadOnlyProxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.headers.get("Content-Length", "0") != "0":
            self._deny(400, "GET request bodies are not allowed")
            return

        parsed = urlsplit(self.path)
        match = API_PATH.fullmatch(parsed.path)
        if not match or (parsed.query and match.group("route") != "/containers/json"):
            self._deny(403, "Docker API route is not allowed")
            return

        prefix = match.group("prefix") or ""
        route = match.group("route")
        if route in ("/_ping", "/version", "/info"):
            self._forward(prefix + route, route)
            return
        if route == "/containers/json":
            self._list_containers(prefix)
            return
        if route == f"/networks/{NETWORK_NAME}":
            self._forward(prefix + route, route)
            return

        inspect = INSPECT_PATH.fullmatch(route)
        if inspect and inspect.group(1) in self._allowed_container_ids(prefix):
            self._inspect_app_container(prefix + route)
            return

        self._deny(403, "Docker API route is not allowed")

    def do_HEAD(self):
        self._deny(405, "Docker API method is not allowed")

    def do_POST(self):
        self._deny(405, "Docker API method is not allowed")

    def do_PUT(self):
        self._deny(405, "Docker API method is not allowed")

    def do_PATCH(self):
        self._deny(405, "Docker API method is not allowed")

    def do_DELETE(self):
        self._deny(405, "Docker API method is not allowed")

    def _list_containers(self, prefix):
        response = self._request(prefix + "/containers/json")
        if response is None:
            return
        status, headers, body = response
        if status != 200:
            self._respond(status, headers, body)
            return
        try:
            containers = json.loads(body)
            allowed = [
                item
                for item in containers
                if f"/{APP_NAME}" in item.get("Names", [])
            ]
            self._respond(status, headers, json.dumps(allowed).encode())
        except (TypeError, ValueError):
            self._deny(502, "Docker returned an invalid container list")

    def _allowed_container_ids(self, prefix):
        response = self._request(prefix + "/containers/json")
        if response is None:
            return set()
        status, _, body = response
        if status != 200:
            return set()
        try:
            containers = json.loads(body)
            return {
                item["Id"]
                for item in containers
                if f"/{APP_NAME}" in item.get("Names", []) and item.get("Id")
            }
        except (TypeError, ValueError):
            return set()

    def _inspect_app_container(self, path):
        response = self._request(path)
        if response is None:
            return
        status, headers, body = response
        if status != 200:
            self._respond(status, headers, body)
            return
        try:
            item = json.loads(body)
            config = item.get("Config") or {}
            safe = {
                "Id": item.get("Id", ""),
                "Name": item.get("Name", ""),
                "Config": {"Hostname": config.get("Hostname", "")},
                "Mounts": [],
            }
            self._respond(status, headers, json.dumps(safe).encode())
        except (TypeError, ValueError):
            self._deny(502, "Docker returned an invalid container inspection")

    def _forward(self, path, route):
        response = self._request(path)
        if response is None:
            return
        status, headers, body = response
        if status == 200 and route == "/info":
            try:
                info = json.loads(body)
                safe = {
                    key: info.get(key)
                    for key in ("ID", "Name", "ServerVersion", "Architecture")
                }
                body = json.dumps(safe).encode()
            except (TypeError, ValueError):
                self._deny(502, "Docker returned invalid daemon information")
                return
        self._respond(status, headers, body)

    def _request(self, path):
        connection = UnixHTTPConnection("localhost", timeout=5)
        try:
            connection.request("GET", path, headers={"Host": "docker"})
            response = connection.getresponse()
            body = response.read(2 * 1024 * 1024 + 1)
            if len(body) > 2 * 1024 * 1024:
                self._deny(502, "Docker response exceeded the proxy limit")
                return None
            headers = {
                name: value
                for name, value in response.getheaders()
                if name.lower() in ("content-type", "api-version", "docker-experimental")
            }
            return response.status, headers, body
        except (OSError, TimeoutError) as error:
            self._deny(502, f"Docker daemon request failed: {error.__class__.__name__}")
            return None
        finally:
            connection.close()

    def _respond(self, status, headers, body):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _deny(self, status, message):
        body = json.dumps({"message": message}).encode()
        self._respond(status, {"Content-Type": "application/json"}, body)

    def log_message(self, fmt, *args):
        print(f"{self.command} {urlsplit(self.path).path} status={args[1]}", flush=True)


ThreadingHTTPServer(("0.0.0.0", 2375), DockerReadOnlyProxy).serve_forever()
