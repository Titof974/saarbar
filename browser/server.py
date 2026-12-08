"""The browser service: reads a page through Camoufox for Saarbar's article watch.

Some sites turn a program away: a 403, a dropped connection, or a challenge page that only a
browser running its script gets past.  Saarbar tries a plain request first, and asks this
service only then.  POST /fetch {"url": "https://..."} answers 200 with the page's own bytes
once a browser has loaded it, its challenge waited out, or another status with why.
GET /healthz answers 200 while the browser runs.

The service reads whatever a page leads to, so it refuses every address of this machine or
its network, for the page asked for, each redirect, and everything the page loads: a page
cannot lead it to Ollama, to Saarbar or to a cloud's metadata service.  It serves one page
at a time: the article watch asks for few, one after the other.
"""

import ipaddress
import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

LIMIT = 16 << 20
TIMEOUT_MS = int(os.environ.get("BROWSER_TIMEOUT_MS", "45000"))
PORT = int(os.environ.get("BROWSER_PORT", "8099"))
# Neither is needed to read an article, and both take long to load.
SKIPPED = {"image", "media", "font"}

SHARED = ipaddress.ip_network("100.64.0.0/10")


class Refused(Exception):
    """An address this service will not read, with why."""


def outside(host, resolve=socket.getaddrinfo):
    """Whether every address a host name resolves to is outside this machine and network."""
    if not host:
        return False
    try:
        infos = resolve(host, None)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_unspecified or ip.is_reserved or ip in SHARED):
            return False
    return True


def check(url, resolve=socket.getaddrinfo):
    """Refuses a url that is no http address of the outside."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Refused(f"{url!r} is not an http address")
    if not outside(parts.hostname, resolve):
        raise Refused(f"{parts.hostname} is an address of this network or of this machine")


class Reader:
    """One browser, kept running, and a fresh context for each page."""

    def __init__(self, browser):
        self.browser = browser
        self.seen = {}

    def allowed(self, url):
        host = urlsplit(url).hostname or ""
        if host not in self.seen:
            self.seen[host] = outside(host)
        return self.seen[host]

    def guard(self, route):
        request = route.request
        if request.resource_type in SKIPPED or not self.allowed(request.url):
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


def main():
    from camoufox.sync_api import Camoufox

    # A virtual display: a headless browser is easier to tell from a person's.
    with Camoufox(headless="virtual") as browser:
        Handler.reader = Reader(browser)
        server = HTTPServer(("0.0.0.0", PORT), Handler)
        sys.stderr.write(f"browser: listening on :{PORT}\n")
        server.serve_forever()


if __name__ == "__main__":
    main()
