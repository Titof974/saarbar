"""The rule the browser service fetches by: the outside only.  Run: python -m unittest."""

import unittest

from server import Refused, check, outside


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
                        "100.64.0.1", "0.0.0.0", "::1", "fe80::1%eth0", "fd00::1", "::ffff:10.0.0.5"]:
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


if __name__ == "__main__":
    unittest.main()
