"""The browser service: reads a page through Camoufox for Saarbar's article watch.

Some sites turn a program away: a 403, a dropped connection, or a challenge page that only a
browser running its script gets past.  Saarbar tries a plain request first, and asks this
service only then.  POST /fetch {"url": "https://..."} answers 200 with the page's own bytes
once a browser has loaded it, its challenge waited out, or another status with why.
GET /healthz answers 200 while the browser runs.

The service reads whatever a page leads to, so it refuses every address of this machine or
its network, for the page asked for, each redirect, and everything the page loads: a page
cannot lead it to Ollama, to Saarbar or to a cloud's metadata service.  The browser reaches
the network through a proxy of the service's own, on 127.0.0.1, which resolves each host
once, refuses it unless every address is outside, and connects to the address it checked:
a name that answers another address the second time it is asked leads nowhere new, and a
WebSocket or a service worker's request, which no route of the browser sees, is held to
the same rule.  BROWSER_REFUSE names more networks to refuse, comma-separated, such as the
public address of the host the service runs on.  It serves one page at a time: the article
watch asks for few, one after the other.
"""

import ipaddress
import json
import os
import selectors
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

LIMIT = 16 << 20
TIMEOUT_MS = int(os.environ.get("BROWSER_TIMEOUT_MS", "45000"))
PORT = int(os.environ.get("BROWSER_PORT", "8099"))
# Neither is needed to read an article, and both take long to load.
SKIPPED = {"image", "media", "font"}

SHARED = ipaddress.ip_network("100.64.0.0/10")


def networks(text):
    """The networks named in text, comma-separated: an address alone is a network of one."""
    return [ipaddress.ip_network(n.strip(), strict=False) for n in text.split(",") if n.strip()]


REFUSED = networks(os.environ.get("BROWSER_REFUSE", ""))


class Refused(Exception):
    """An address this service will not read, with why."""


def inside(ip):
    """Whether an address is of this machine, its network, or one refused besides."""
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_unspecified or ip.is_reserved or getattr(ip, "is_site_local", False)
            or ip in SHARED
            or any(ip.version == n.version and ip in n for n in REFUSED))


def addresses(host, resolve=socket.getaddrinfo, refuse=inside):
    """The addresses a host name resolves to, once, when every one of them is outside."""
    if not host:
        raise Refused("no host")
    try:
        infos = resolve(host, None)
    except OSError as e:
        raise Refused(f"{host} does not resolve: {e}") from None
    found = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if refuse(ip):
            raise Refused(f"{host} is an address of this network or of this machine")
        if ip not in found:
            found.append(ip)
    if not found:
        raise Refused(f"{host} resolves to nothing")
    return found


def outside(host, resolve=socket.getaddrinfo):
    """Whether every address a host name resolves to is outside this machine and network."""
    try:
        addresses(host, resolve)
    except Refused:
        return False
    return True


def check(url, resolve=socket.getaddrinfo):
    """Refuses a url that is no http address of the outside."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Refused(f"{url!r} is not an http address")
    if not outside(parts.hostname, resolve):
        raise Refused(f"{parts.hostname} is an address of this network or of this machine")


class Egress(socketserver.ThreadingTCPServer):
    """The browser's one way out: an HTTP proxy on 127.0.0.1.  For each connection it
    resolves the host once, refuses it unless every address is outside, and connects to an
    address it checked, so that what the browser reaches is what was checked.  It tunnels
    HTTPS and WebSockets with CONNECT, and forwards plain HTTP one request a connection."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, resolve=socket.getaddrinfo, refuse=inside):
        self.resolve, self.refuse = resolve, refuse
        super().__init__(("127.0.0.1", 0), EgressHandler)

    @property
    def address(self):
        return "http://127.0.0.1:%d" % self.server_address[1]

    def connect(self, host, port):
        last = None
        for ip in addresses(host, self.resolve, self.refuse):
            try:
                return socket.create_connection((str(ip), port), timeout=TIMEOUT_MS / 1000)
            except OSError as e:
                last = e
        raise Refused(f"{host}:{port} does not answer: {last}")


def hostport(target, default):
    """The host and port of a CONNECT's target or of a URL's netloc, brackets taken off."""
    parts = urlsplit("//" + target)
    return parts.hostname or "", parts.port or default


def pipe(a, b):
    """Copies each way between two sockets until one of them closes."""
    with selectors.DefaultSelector() as sel:
        sel.register(a, selectors.EVENT_READ, b)
        sel.register(b, selectors.EVENT_READ, a)
        while True:
            events = sel.select(timeout=TIMEOUT_MS / 1000)
            if not events:
                return
            for key, _ in events:
                data = key.fileobj.recv(1 << 16)
                if not data:
                    return
                key.data.sendall(data)


class EgressHandler(socketserver.StreamRequestHandler):
    # Unbuffered: whatever follows the head, a body or a TLS hello, stays in the socket
    # for pipe to pass on.
    rbufsize = 0

    def refuse(self, status, why):
        body = why.encode()
        self.wfile.write(b"HTTP/1.1 %d Refused\r\nContent-Type: text/plain\r\n"
                         b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
                         % (status, len(body), body))

    def handle(self):
        self.connection.settimeout(TIMEOUT_MS / 1000)
        try:
            method, target, version = self.rfile.readline(8192).decode("latin-1").split()
            head = []
            while True:
                line = self.rfile.readline(8192)
                if line in (b"\r\n", b"\n", b""):
                    break
                head.append(line)
                if len(head) > 200:
                    raise ValueError("too long a head")
        except (ValueError, OSError):
            return
        try:
            if method == "CONNECT":
                upstream = self.server.connect(*hostport(target, 443))
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                parts = urlsplit(target)
                if parts.scheme != "http":
                    raise Refused(f"{target!r} is not an http address")
                upstream = self.server.connect(*hostport(parts.netloc, 80))
                path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
                kept = [h for h in head if not h.lower().startswith((b"proxy-", b"connection:"))]
                upstream.sendall(f"{method} {path} {version}\r\n".encode("latin-1") + b"".join(kept)
                                 + b"Connection: close\r\n\r\n")
        except Refused as e:
            self.server_log(f"refused {method} {target}: {e}")
            self.refuse(403, str(e))
            return
        with upstream:
            try:
                pipe(self.connection, upstream)
            except OSError:
                pass

    def server_log(self, text):
        sys.stderr.write("browser: " + text + "\n")


class Reader:
    """One browser, kept running, and a fresh context for each page."""

    def __init__(self, browser):
        self.browser = browser

    def guard(self, route):
        # The proxy holds every request to the outside; this turns away early, and with a
        # reason in the log, what the page loads that it has no need of or that the proxy
        # would refuse anyway.
        request = route.request
        if request.resource_type in SKIPPED or not outside(urlsplit(request.url).hostname or ""):
            route.abort()
        else:
            route.continue_()

    def read(self, url):
        """The page's bytes: a feed Firefox saves as a file, as it comes; any other page as
        the browser holds it once loaded, its challenge waited out.  Every request, each
        redirect included, goes through the browser and its guard."""
        check(url)
        context = self.browser.new_context(accept_downloads=True)
        try:
            context.route("**/*", self.guard)
            page = context.new_page()
            downloads, landed = [], []
            # Playwright marks a handler, which a builtin method cannot be: hence the lambdas.
            page.on("download", lambda d: downloads.append(d))
            # The pages the browser lands on, the last one being what a challenge led to.
            page.on("response", lambda r: landed.append(r)
                    if r.request.is_navigation_request() and r.frame == page.main_frame else None)
            try:
                response = page.goto(url, wait_until="domcontentloaded", timeout=TIMEOUT_MS)
            except Exception as e:
                # A feed served as one, such as application/rss+xml, is a download to Firefox:
                # the navigation stops there, and the file is the feed.
                if "Download is starting" not in str(e):
                    raise
                if not downloads:
                    downloads.append(page.wait_for_event("download", timeout=TIMEOUT_MS))
                path = downloads[0].path()
                with open(path, "rb") as f:
                    return f.read(LIMIT)
            # A challenge page answers first, runs its script and loads the page it guards.
            try:
                page.wait_for_load_state("networkidle", timeout=15000)
            except Exception:
                pass
            last = landed[-1] if landed else response
            if last is not None and last.status >= 400:
                raise Refused(f"GET {last.url}: {last.status} {last.status_text}")
            return page.content().encode()[:LIMIT]
        finally:
            context.close()


class Handler(BaseHTTPRequestHandler):
    reader = None

    def answer(self, status, body, kind="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self.answer(200, b"ok")
        else:
            self.answer(404, b"not found")

    def do_POST(self):
        if self.path != "/fetch":
            self.answer(404, b"not found")
            return
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 1 << 16)
            asked = json.loads(self.rfile.read(length) or b"{}")
            url = asked.get("url") if isinstance(asked, dict) else None
            if not isinstance(url, str):
                raise ValueError("no url")
        except ValueError as e:
            self.answer(400, f"the request is not {{\"url\": ...}}: {e}".encode())
            return
        try:
            body = self.reader.read(url)
        except Refused as e:
            self.answer(422, str(e).encode())
        except Exception as e:  # what the browser met: a timeout, a page that failed
            self.answer(502, f"{type(e).__name__}: {e}".encode()[:2000])
        else:
            self.answer(200, body, "application/octet-stream")

    def log_message(self, format, *args):
        sys.stderr.write("browser: " + (format % args) + "\n")


# Everything goes through the proxy, the machine's own addresses included, which Firefox
# would otherwise reach directly; WebRTC, which no proxy carries, is off, and nothing is looked
# up or fetched ahead of the page asking.
PREFS = {
    "network.proxy.allow_hijacking_localhost": True,
    "network.proxy.no_proxies_on": "",
    "network.proxy.socks_remote_dns": True,
    "network.dns.disablePrefetch": True,
    "network.prefetch-next": False,
    "network.http.speculative-parallel-limit": 0,
    "media.peerconnection.enabled": False,
}


def launch(egress):
    """The browser, its every request through egress."""
    from camoufox.sync_api import Camoufox

    # A virtual display: a headless browser is easier to tell from a person's.
    return Camoufox(headless="virtual", proxy={"server": egress.address}, block_webrtc=True,
                    firefox_user_prefs=PREFS)


def main():
    egress = Egress()
    threading.Thread(target=egress.serve_forever, daemon=True).start()
    with launch(egress) as browser:
        Handler.reader = Reader(browser)
        server = HTTPServer(("0.0.0.0", PORT), Handler)
        sys.stderr.write(f"browser: listening on :{PORT}\n")
        server.serve_forever()


if __name__ == "__main__":
    main()
