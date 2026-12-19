"""The rule the browser service fetches by: the outside only.  Run: python -m unittest."""

import ipaddress
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from server import Egress, Refused, check, inside, networks, outside


def resolving(*addresses):
    """A resolver answering the addresses given, as socket.getaddrinfo does."""
    return lambda host, port: [(0, 0, 0, "", (a, 0)) for a in addresses]


def failing(host, port):
    raise OSError("no such host")


class OutsideTest(unittest.TestCase):
    def test_the_outside_is_read(self):
        self.assertTrue(outside("example.org", resolving("93.184.215.14")))
        self.assertTrue(outside("example.org", resolving("2606:2800:21f:cb07:6820:80da:af6b:8b2c")))

    def test_this_machine_and_network_are_not(self):
        for address in ["127.0.0.1", "10.0.0.5", "172.18.0.3", "192.168.1.10", "169.254.169.254",
                        "100.64.0.1", "0.0.0.0", "::1", "fe80::1%eth0", "fd00::1", "::ffff:10.0.0.5",
                        "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "fec0::1", "240.0.0.1"]:
            with self.subTest(address=address):
                self.assertFalse(outside("inside", resolving(address)))

    def test_one_address_inside_is_enough(self):
        self.assertFalse(outside("both", resolving("93.184.215.14", "10.0.0.5")))

    def test_a_name_that_does_not_resolve_is_not(self):
        self.assertFalse(outside("nowhere", failing))
        self.assertFalse(outside("", resolving("93.184.215.14")))
        self.assertFalse(outside("empty", resolving()))

    def test_check_refuses_what_is_no_http_address_of_the_outside(self):
        outsider = resolving("93.184.215.14")
        check("https://example.org/feed", outsider)
        for url, resolve in [("file:///etc/passwd", outsider), ("ftp://example.org/x", outsider),
                             ("https:///nohost", outsider), ("http://ollama:11434/api/tags", resolving("172.18.0.2"))]:
            with self.subTest(url=url):
                with self.assertRaises(Refused):
                    check(url, resolve)

    def test_networks_refused_besides(self):
        refused = networks(" 203.0.113.7, 2001:db8::/32 ,")
        self.assertEqual([str(n) for n in refused], ["203.0.113.7/32", "2001:db8::/32"])


class Site(BaseHTTPRequestHandler):
    """A site on this machine, which answers the path and the host it was asked for."""

    def do_GET(self):
        body = f"{self.path} {self.headers.get('Host')} {self.headers.get('Proxy-Authorization')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class EgressTest(unittest.TestCase):
    """The proxy, against a site on this machine: refused as such, and reached only when
    the test lets this machine count as the outside."""

    def setUp(self):
        self.site = HTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=self.site.serve_forever, daemon=True).start()
        self.addCleanup(self.site.server_close)
        self.addCleanup(self.site.shutdown)
        self.port = self.site.server_address[1]
        self.asked = []

    def egress(self, refuse):
        def resolve(host, port):
            self.asked.append(host)
            return [(0, 0, 0, "", ("127.0.0.1", 0))]
        proxy = Egress(resolve=resolve, refuse=refuse)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        return proxy.server_address[1]

    def ask(self, port, head):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(head)
            answer = b""
            while chunk := s.recv(65536):
                answer += chunk
                if head.startswith(b"CONNECT") and answer.endswith(b"\r\n\r\n"):
                    s.sendall(b"GET /tunnelled HTTP/1.1\r\nHost: site.example.org\r\nConnection: close\r\n\r\n")
                    head = b""
            return answer

    def test_an_address_inside_is_refused_however_it_is_asked(self):
        port = self.egress(inside)
        for head in [b"GET http://site.example.org:%d/feed HTTP/1.1\r\nHost: x\r\n\r\n" % self.port,
                     b"CONNECT site.example.org:%d HTTP/1.1\r\n\r\n" % self.port,
                     b"GET ftp://site.example.org/feed HTTP/1.1\r\n\r\n"]:
            with self.subTest(head=head):
                self.assertTrue(self.ask(port, head).startswith(b"HTTP/1.1 403"))

    def test_the_address_checked_is_the_one_reached(self):
        loopback = ipaddress.ip_address("127.0.0.1")
        port = self.egress(lambda ip: ip != loopback)
        answer = self.ask(port, b"GET http://site.example.org:%d/feed?x=1 HTTP/1.1\r\n"
                                b"Host: site.example.org\r\nProxy-Authorization: Basic eA==\r\n\r\n" % self.port)
        self.assertIn(b"200", answer.split(b"\r\n")[0])
        self.assertTrue(answer.endswith(b"/feed?x=1 site.example.org None"), answer)
        answer = self.ask(port, b"CONNECT site.example.org:%d HTTP/1.1\r\n\r\n" % self.port)
        self.assertIn(b"/tunnelled site.example.org", answer)
        # The name is resolved once a connection, and the address checked is the one
        # connected to: a name that answers another address when asked again, as one that
        # rebinds does, is never asked again.
        self.assertEqual(self.asked, ["site.example.org", "site.example.org"])


if __name__ == "__main__":
    unittest.main()
