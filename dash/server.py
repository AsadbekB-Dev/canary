#!/usr/bin/env python3
"""
dash/server.py - CANary dashboard server (runs in Ubuntu, Python standard library only).

canary.sh dash pipes canary_tel's JSON lines (from QNX, over SSH) into this
program's stdin. It re-broadcasts each line to every open browser tab using
Server-Sent Events, and serves the dashboard page.

Open http://localhost:8080 in your Windows browser.
"""
import json
import os
import queue
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("CANARY_DASH_PORT", "8080"))
HERE = os.path.dirname(os.path.abspath(__file__))

clients = []            # one queue per open browser tab
clients_lock = threading.Lock()
recent_logs = []        # last log lines, so a freshly opened tab isn't empty
sticky_logs = []        # IDS startup lines (blocking on/off, model loaded): always replayed
latest = {"line": None}


def broadcast(line):
    with clients_lock:
        for q in list(clients):
            try:
                q.put_nowait(line)
            except queue.Full:
                pass    # that tab is too slow; it will catch up with newer data


def read_stdin():
    for raw in sys.stdin:
        line = raw.strip()
        if not line.startswith("{"):
            print("canary_tel:", line, file=sys.stderr)  # error text from QNX
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "log" in msg:
            text = msg.get("line", "")
            if "canary_ids: watching" in text:
                sticky_logs.clear()          # a new IDS run starts over
            if ("canary_ids:" in text or "LEARNED drivetrain" in text
                    or "LEARNED physics" in text or "LEARNED model" in text):
                sticky_logs.append(line)
                del sticky_logs[:-10]
            recent_logs.append(line)
            del recent_logs[:-60]
        else:
            latest["line"] = line
        broadcast(line)
    print("dash: telemetry stream ended (did the car stop or SSH drop?)", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):   # keep the terminal quiet
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            q = queue.Queue(maxsize=500)
            for line in list(sticky_logs):
                if line not in recent_logs:
                    q.put_nowait(line)
            for line in list(recent_logs):
                q.put_nowait(line)
            if latest["line"]:
                q.put_nowait(latest["line"])
            with clients_lock:
                clients.append(q)
            try:
                while True:
                    try:
                        line = q.get(timeout=5)
                        self.wfile.write(("data: " + line + "\n\n").encode())
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                with clients_lock:
                    clients.remove(q)
            return
        self.send_error(404)


def main():
    threading.Thread(target=read_stdin, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print(f"dash: open http://localhost:{PORT} in your browser (Ctrl+C to stop)", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
