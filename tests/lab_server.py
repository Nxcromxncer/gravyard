"""A small lab web app for webtest tests — stdlib http.server, in-thread.

Serves deliberately misconfigured and hardened pages so the webtest tools
can be exercised offline. Start once per test class with start_lab() and
request http://127.0.0.1:<port>/... — no external network is touched.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE_HTML = """<!doctype html>
<html><head><meta name="generator" content="WordPress 6.4.2"><title>lab</title></head>
<body><div id="wp-content">hello lab</div><script src="/wp-includes/js/jquery.min.js"></script></body>
</html>"""

ROBOTS_TXT = """User-agent: *
Disallow: /admin
Disallow: /backup.zip
Disallow: /wp-admin/
Allow: /
Sitemap: http://localhost/sitemap.xml
"""

PASSWD_BODY = (b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
               b"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")
WININI_BODY = b"[fonts]\n[extensions]\n; for 16-bit app support\n"
ERROR_BODY = (b"Warning: failed to open stream: No such file or directory "
              b"in /var/www/html/index.php on line 12")
MYSQL_ERROR = (b"You have an error in your SQL syntax; check the manual that "
               b"corresponds to your MySQL server version for the right syntax")
FORM_PAGE = """<!doctype html>
<html><head><title>feedback</title></head>
<body>
<form action="/form-submit" method="post">
  <input type="text" name="username" value="">
  <textarea name="comment"></textarea>
  <input type="submit" name="submit" value="go">
</form>
</body></html>"""

SECURITY_TXT = """Contact: mailto:security@lab.local
Expires: 2099-01-01T00:00:00Z
Policy: https://lab.local/policy
Preferred-Languages: en
"""

# (status, extra headers, body) per route; CORS reflection is added dynamically
ROUTES = {
    "/": (200, {
        "Content-Type": "text/html; charset=utf-8",
        "Set-Cookie": "PHPSESSID=abc123; Path=/",
    }, PAGE_HTML),
    "/hardened": (200, {
        "Content-Type": "text/html; charset=utf-8",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=()",
        "Cache-Control": "no-store",
        "Set-Cookie": "session=xyz; Path=/; Secure; HttpOnly; SameSite=Strict",
    }, PAGE_HTML),
    "/leaky": (200, {
        "Content-Type": "application/json",
        "X-Powered-By": "PHP/7.2.34",
        "Cache-Control": "public, max-age=300",
        "Set-Cookie": "sessionid=leaky123; Path=/",
    }, b'{"user": "victim", "role": "admin"}'),
    "/admin": (200, {"Content-Type": "text/html"}, PAGE_HTML),
    "/backup.zip": (200, {"Content-Type": "application/zip"}, b"PK\x03\x04fakezip"),
    "/redirect": (302, {"Location": "/hardened"}, b""),
    "/robots.txt": (200, {"Content-Type": "text/plain"}, ROBOTS_TXT),
    "/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, SECURITY_TXT),
    "/security.txt": (200, {"Content-Type": "text/plain"}, "Contact: mailto:old@lab.local\n"),
    "/api": (200, {"Content-Type": "application/json"}, b'{"status": "ok"}'),
    # declared text/html, body is a PNG — MIME mismatch
    "/mime-trick": (200, {"Content-Type": "text/html"}, b"\x89PNG\r\n\x1a\nxxxx"),
    # no content type at all
    "/notype": (200, {}, b"<!doctype html><html><body>plain</body></html>"),
    "/missing": (404, {"Content-Type": "text/plain"}, b"not found"),
    # static filesystem-error page (traversal "indicator" case)
    "/phperror": (200, {"Content-Type": "text/html"}, ERROR_BODY),
    "/form": (200, {"Content-Type": "text/html"}, FORM_PAGE),
}


class LabHandler(BaseHTTPRequestHandler):
    # single realistic Server header for every response (version_string)
    server_version = "nginx/1.14.0"
    sys_version = ""

    def _send(self, status: int, headers: dict, body: bytes) -> None:
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dynamic(self, path: str, query: dict, method: str = "GET") -> tuple[int, dict, bytes] | None:
        """Routes that echo query parameters (redirect/traversal lessons)."""
        if path == "/open" and "url" in query:
            return 302, {"Location": query["url"][0], "Content-Type": "text/plain"}, b""
        if path == "/safego":
            return 302, {"Location": "/hardened", "Content-Type": "text/plain"}, b""
        if path == "/meta" and "url" in query:
            body = ('<!doctype html><html><head><meta http-equiv="refresh" '
                    f'content="0; url={query["url"][0]}"></head><body>go</body></html>')
            return 200, {"Content-Type": "text/html"}, body
        if path == "/download" and "file" in query:
            # one naive strip pass over BOTH slash styles (a common attempt),
            # like a sloppy realpath filter; only paths that STILL escape
            # after the strip reach the sensitive files
            final = query["file"][0].replace("../", "").replace("..\\", "")
            still_escapes = final.startswith("../") or final.startswith("..\\")
            if still_escapes and "etc/passwd" in final:
                return 200, {"Content-Type": "text/plain"}, PASSWD_BODY
            if still_escapes and "win.ini" in final:
                return 200, {"Content-Type": "text/plain"}, WININI_BODY
            return 200, {"Content-Type": "text/html"}, ERROR_BODY
        # --- phase 4: injection routes ---
        if method == "POST" and path == "/login":
            import html as _html
            from urllib.parse import parse_qs as _parse_qs
            length = int(self.headers.get("Content-Length", 0) or 0)
            form = {k: v[0] for k, v in _parse_qs(
                self.rfile.read(length).decode(errors="replace"), keep_blank_values=True).items()}
            user, password = form.get("username", ""), form.get("password", "")
            if user == "admin" and password == "S3cure!lab":
                return 200, {"Content-Type": "text/html",
                             "Set-Cookie": "session=admin-ok; Path=/"}, "<h1>Welcome admin</h1>"
            if user == "admin":
                return 401, {"Content-Type": "text/plain"}, "Invalid password for user admin"
            return 401, {"Content-Type": "text/plain"}, f"No such user: {user}"
        if method == "POST" and path == "/form-submit":
            import html as _html
            from urllib.parse import unquote_plus
            length = int(self.headers.get("Content-Length", 0) or 0)
            fields = {}
            for pair in self.rfile.read(length).decode(errors="replace").split("&"):
                key, _, value = pair.partition("=")
                fields[key] = unquote_plus(value)
            username, comment = fields.get("username", ""), fields.get("comment", "")
            # username echoed RAW (reflected XSS), comment escaped (safe)
            return 200, {"Content-Type": "text/html"}, \
                f"<h1>Hello {username}!</h1><p>Comment: {_html.escape(comment)}</p>"
        if path == "/search" and "q" in query:
            import re as _re
            import time as _time
            q = query["q"][0]
            if "SLEEP(" in q.upper():
                match = _re.search(r"SLEEP\((\d+)\)", q, _re.I)
                _time.sleep(min(float(match.group(1)) if match else 1.0, 6.0))
                return 200, {"Content-Type": "text/plain"}, MYSQL_ERROR
            if "'" in q or '"' in q:
                return 200, {"Content-Type": "text/plain"}, MYSQL_ERROR
            return 200, {"Content-Type": "text/html"}, b"<h1>Search results</h1>"
        if path == "/item" and "id" in query:
            import re as _re
            # boolean-injection simulation: 1' AND '1'='1 finds the item,
            # 1' AND '1'='2 does not
            if _re.match(r"^1(' AND '1'='1)?$", query["id"][0]):
                return 200, {"Content-Type": "text/html"}, \
                    b"<h1>Item one</h1><p>ITEMONE-FOUND with this distinctive longer body</p>"
            return 404, {"Content-Type": "text/plain"}, b"<h1>No item found</h1>"
        # --- phase 5: auth/authz/ratelimit routes ---
        if path.startswith("/api/invoice/"):
            import json as _json
            auth = self.headers.get("Authorization", "")
            if auth not in ("Bearer alice-token", "Bearer bob-token"):
                return 401, {"Content-Type": "application/json"}, \
                    b'{"error": "unauthorized"}'
            invoice_id = path.rsplit("/", 1)[-1]
            owner = "alice" if invoice_id == "1" else "bob"
            # deliberately NO ownership check — alice can read bob's invoice (IDOR)
            return 200, {"Content-Type": "application/json"}, \
                _json.dumps({"invoice": invoice_id, "owner": owner, "amount": 250}).encode()
        if path == "/api/unlimited":
            return 200, {"Content-Type": "application/json"}, b'{"ok": true}'
        if path == "/api/crash" and method == "POST":
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length).decode(errors="replace")
            if "boom" in body:
                return 500, {"Content-Type": "application/json"}, \
                    b'{"error": "internal server error"}'
            return 400, {"Content-Type": "application/json"}, b'{"error": "bad request"}'
        if path == "/hello" and "name" in query:
            # raw echo — reflected XSS by design
            return 200, {"Content-Type": "text/html"}, \
                f"<h1>Hello {query['name'][0]}</h1>".encode()
        if path == "/api/throttled":
            counts = getattr(self.server, "gravyard_throttle", None)
            if counts is None:
                counts = self.server.gravyard_throttle = {"n": 0}
            counts["n"] += 1
            if counts["n"] > 5:
                return 429, {"Content-Type": "application/json", "Retry-After": "10"}, \
                    b'{"error": "too many requests"}'
            return 200, {"Content-Type": "application/json"}, b'{"ok": true}'
        return None

    def _respond(self, method: str) -> None:
        from urllib.parse import parse_qs, urlsplit

        split = urlsplit(self.path)
        path, query = split.path, parse_qs(split.query, keep_blank_values=True)
        dynamic = self._dynamic(path, query, method)
        if dynamic is not None:
            self._send(*dynamic)
            return
        route = ROUTES.get(path)
        origin = self.headers.get("Origin")
        if route is None:
            self._send(404, {"Content-Type": "text/plain"}, b"not found")
            return
        status, headers, body = route
        if method == "OPTIONS":
            self.send_response(204)
            if origin and path in ("/leaky", "/api"):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if origin and path in ("/leaky", "/api"):
            headers = {**headers, "Access-Control-Allow-Origin": origin,
                       "Access-Control-Allow-Credentials": "true"}
        self._send(status, headers, body)

    def do_GET(self):
        self._respond("GET")

    def do_POST(self):
        self._respond("POST")

    def do_OPTIONS(self):
        self._respond("OPTIONS")

    def log_message(self, *args):
        pass  # keep test output clean


def start_lab() -> tuple[str, threading.Thread]:
    """Start the lab app on an ephemeral port; returns (base_url, thread)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{server.server_port}", thread


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def start_ws_lab() -> tuple[int, threading.Thread]:
    """Minimal RFC 6455 echo server.

    /ws       accepts ANY Origin and echoes messages without auth (vulnerable)
    /ws-strict only accepts Origin http://lab.local, rejects others with 403
    Returns (port, thread).
    """
    import base64
    import hashlib
    import socket

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(1024)
                if not chunk:
                    return
                data += chunk
            head = data.decode("latin-1", errors="replace")
            path = head.split(" ")[1] if " " in head else "/"
            origin = next((line.split(":", 1)[1].strip() for line in head.splitlines()
                           if line.lower().startswith("origin:")), "")
            key = next((line.split(":", 1)[1].strip() for line in head.splitlines()
                        if line.lower().startswith("sec-websocket-key:")), "")
            if path == "/ws-strict" and origin != "http://lab.local":
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            while True:
                header = conn.recv(2)
                if len(header) < 2:
                    return
                opcode = header[0] & 0x0F
                length = header[1] & 0x7F
                if length == 126:
                    length = int.from_bytes(conn.recv(2), "big")
                elif length == 127:
                    length = int.from_bytes(conn.recv(8), "big")
                mask = b""
                while len(mask) < 4:
                    mask += conn.recv(4 - len(mask))
                payload = bytearray()
                while len(payload) < length:
                    chunk = conn.recv(length - len(payload))
                    if not chunk:
                        return
                    payload += chunk
                for i in range(len(payload)):
                    payload[i] ^= mask[i % 4]
                if opcode == 0x8:  # close
                    return
                conn.sendall(bytes([0x81, len(payload)]) + bytes(payload))
        except (OSError, socket.timeout):
            pass
        finally:
            conn.close()

    def serve() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread


def stop_lab(server_thread: threading.Thread) -> None:
    pass  # daemon thread dies with the process; kept for API symmetry
