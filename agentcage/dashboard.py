"""Ephemeral loopback dashboard. No shell or arbitrary file API."""
from __future__ import annotations

import json
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .cloak import redact_output
from .workspace import (apply_changes, filter_workspace_diff, load_history,
                        show_snapshot, undo_snapshot)

ASSETS = Path(__file__).with_name("dashboard_assets")
PAGES = {"/": ("index.html", "text/html"), "/desk.js": ("desk.js", "text/javascript"),
         "/desk.css": ("desk.css", "text/css")}


class Desk:
    def __init__(self, root, shadow=None, diff=None, command="", hidden=None):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Expected a workspace directory")
        self.shadow, self.diff, self.hidden = shadow, diff, hidden
        self.command = self.clean(command)
        self.closed = False
        self.lock = threading.Lock()
        self.token = secrets.token_urlsafe(32)
        self.last = time.monotonic()

    def clean(self, value):
        return redact_output(str(value), self.hidden)[0]

    def file(self, item, index):
        return dict(key=index, name=self.clean(item["rel_path"]), kind=item["kind"],
                    drifted=bool(item.get("drifted")),
                    binary=bool(item.get("is_binary")),
                    note=self.clean(item.get("preview_note") or ""),
                    lines=[self.clean(line) for line in item.get("diff_lines", [])])

    def state(self):
        history = [dict(id=e["id"], command=self.clean(e.get("command", "")),
                        status="undone" if e.get("undone") else e.get("status","applied"),
                        timestamp=e.get("timestamp", ""),
                        count=sum(len(e.get(k, [])) for k in ("added", "modified", "deleted")))
                   for e in reversed(load_history(self.root))]
        files = [] if self.diff is None else [
            self.file(vars(change), i) for i, change in enumerate(self.diff.all_changes)]
        return dict(project=self.clean(self.root.name), command=self.command,
                    history=history, files=files, closed=self.closed)

    def request(self, data):
        with self.lock:
            if self.closed or not isinstance(data, dict):
                raise ValueError("Session closed or malformed request")
            self.last = time.monotonic()
            action = data.get("action")
            if action == "state":
                return self.state()
            if action == "close":
                self.closed = True
                return {"closed": True}
            if action in ("snapshot", "restore"):
                sid = data.get("id")
                if not isinstance(sid, str) or not sid or not any(
                        e["id"] == sid for e in load_history(self.root)):
                    raise ValueError("Unknown snapshot")
                snap = show_snapshot(self.root, sid)
                if action == "snapshot":
                    return {"files": [self.file(f, i) for i, f in enumerate(snap["files"])]}
                if (self.diff is not None or snap["status"] != "applied"
                        or any(f["drifted"] for f in snap["files"])):
                    raise ValueError("Review pending changes or workspace drift first")
                undo_snapshot(self.root, sid)
                return self.state()
            if action not in ("approve", "reject") or self.diff is None:
                raise ValueError("No review pending")
            if action == "approve":
                keys, changes = data.get("keys"), self.diff.all_changes
                if (not isinstance(keys, list) or not keys or
                        any(type(k) is not int or not 0 <= k < len(changes) for k in keys)
                        or len(set(keys)) != len(keys)):
                    raise ValueError("Invalid selection")
                selected = filter_workspace_diff(self.diff, {changes[k].rel_path for k in keys})
                apply_changes(self.root, self.shadow, selected, command=self.command,
                              redaction_secrets=self.hidden)
            self.diff = None
            return self.state()


def make_server(desk):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def reply(self, code, body, mime="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host") != authority or self.path not in PAGES:
                self.reply(404, b"{}")
                return
            name, mime = PAGES[self.path]
            self.reply(200, (ASSETS / name).read_bytes(), mime)

        def do_POST(self):
            if (self.path != "/desk" or self.headers.get("Host") != authority or
                    self.headers.get("Origin") != "http://" + authority or
                    not secrets.compare_digest(self.headers.get("X-Desk", "").encode(), desk.token.encode()) or
                    self.headers.get_content_type() != "application/json"):
                self.reply(403, b"{}")
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 65536:
                    raise ValueError("Invalid length")
                result = desk.request(json.loads(self.rfile.read(size)))
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                self.reply(409, b'{"error":"workspace conflict"}')
                return
            self.reply(200, json.dumps(result).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    authority = "127.0.0.1:" + str(server.server_port)
    return server


def serve(desk, browser=True):
    with make_server(desk) as server:
        url = f"http://127.0.0.1:{server.server_port}/#{desk.token}"
        server.timeout = .4
        print("Local dashboard. Keep this one-time address private. Ctrl+C to close.", flush=True)
        if not browser or not webbrowser.open(url):
            print(url, flush=True)
        try:
            while not desk.closed and time.monotonic() - desk.last < 1800:
                server.handle_request()
        except KeyboardInterrupt:
            pass
        finally:
            with desk.lock:
                desk.closed = True
    return 0


def dashboard_command(args):
    return serve(Desk(args.cwd), not args.no_browser)
