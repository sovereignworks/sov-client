"""Trusted loopback proxy-identity auth tests (Tailscale Serve + oauth2-proxy OIDC)."""

from __future__ import annotations

import http.client
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_client.events import EventBus
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority


class SovClientProxyIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = FactoryStore(self.root / "proxy.sqlite3")
        self.bus = EventBus()
        self.auth = HumanAuthority(("hmac-" + "c" * 20).encode("utf-8"))
        self.user_a = "operator" + "@" + "example.invalid"
        self.user_b = "second" + "@" + "example.invalid"

    def _start_proxy_server(
        self, users: tuple[str, ...] | None = None, *, allowed_hosts: tuple[str, ...] | None = None
    ):
        srv = create_server(
            "127.0.0.1",
            0,
            self.store,
            self.bus,
            self.auth,
            trusted_proxy_users=users or (self.user_a,),
            allowed_hosts=allowed_hosts,
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        t.start()

        def _stop():
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())

        self.addCleanup(_stop)
        return port

    def _req(
        self,
        port: int,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict | None = None,
    ):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            hdrs = {"Host": f"127.0.0.1:{port}"}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def _raw_status(self, port: int, raw_headers: str) -> bytes:
        raw = f"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{raw_headers}Connection: close\r\n\r\n".encode(
            "latin-1"
        )
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            try:
                s.sendall(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass
            resp = s.recv(4096)
            return resp.splitlines()[0] if resp else b""

    def test_mandatory_auth_and_non_loopback_or_bad_config_rejected(self):
        # require_auth=False cannot disable authentication!
        with self.assertRaises(ValueError):
            create_server("127.0.0.1", 0, self.store, self.bus, self.auth, require_auth=False)
        with self.assertRaises(ValueError):
            create_server("127.0.0.1", 0, self.store, self.bus, self.auth)
        with self.assertRaises(ValueError):
            create_server(
                "198.51.100.5",
                0,
                self.store,
                self.bus,
                self.auth,
                trusted_proxy_users=(self.user_a,),
            )
        for bad_users in ((), ("",), ("*",), (" " + self.user_a,), (self.user_a + "\n",)):
            with self.assertRaises(ValueError):
                create_server(
                    "127.0.0.1", 0, self.store, self.bus, self.auth, trusted_proxy_users=bad_users
                )
        with self.assertRaises(ValueError):
            create_server(
                "127.0.0.1",
                0,
                self.store,
                self.bus,
                self.auth,
                trusted_proxy_users=(self.user_a,),
                trusted_proxy_headers=("X-Evil-Header",),
            )

    def test_trusted_https_proxy_explain_requires_matching_https_origin(self):
        port = self._start_proxy_server(allowed_hosts=("example.local",))
        headers = {
            "Tailscale-User-Login": self.user_a,
            "X-Forwarded-Proto": "https",
            "Host": "example.local",
            "Content-Type": "application/json",
        }
        with mock.patch(
            "sov_client.server.dispatch_api_post",
            side_effect=lambda handler, *_: handler._send_json(200, {"ok": True}),
        ) as dispatch:
            for origin, expected in (
                ("https://example.local", 200),
                ("http://example.local", 403),
                ("https://evil.example", 403),
            ):
                with self.subTest(origin=origin):
                    status, _ = self._req(
                        port,
                        "POST",
                        "/api/explain",
                        body=b"{}",
                        headers={**headers, "Origin": origin},
                    )
                    self.assertEqual(status, expected)
            dispatch.assert_called_once()
            self.assertEqual(dispatch.call_args.args[-2:], ("/api/explain", {}))

    def test_raw_wire_whitespace_smuggling_conflicts_non_loopback_peer_and_mutations(self):
        # Allow BOTH user_a and user_b to verify conflicting allowlisted headers still fail closed!
        port = self._start_proxy_server(users=(self.user_a, self.user_b))
        for path in ("/", "/health", "/api/snapshot", "/events?once=1"):
            self.assertEqual(self._req(port, "GET", path)[0], 401, path)

        for hdr in (
            {"Tailscale-User-Login": self.user_a.upper()},
            {"X-Auth-Request-Email": self.user_b},
        ):
            for path in ("/", "/health", "/api/snapshot", "/events?once=1"):
                self.assertEqual(self._req(port, "GET", path, headers=hdr)[0], 200, (hdr, path))

        # Raw wire leading tab, extra leading space, trailing space, non-ASCII, wildcard, duplicate, conflicting allowlisted
        for bad_wire in (
            f"Tailscale-User-Login: \t{self.user_a}\r\n",
            f"Tailscale-User-Login:  {self.user_a}\r\n",
            f"Tailscale-User-Login: {self.user_a} \r\n",
            f"Tailscale-User-Login: {self.user_a}\x1f\r\n",
            "Tailscale-User-Login: \xe9\r\n",
            "Tailscale-User-Login: *\r\n",
            f"Tailscale-User-Login: {self.user_a}\r\nTailscale-User-Login: {self.user_b}\r\n",
            f"Tailscale-User-Login: {self.user_a}\r\nX-Auth-Request-Email: {self.user_b}\r\n",
        ):
            self.assertIn(b"401", self._raw_status(port, bad_wire), repr(bad_wire))

        # Non-loopback peer IP rejected even with valid proxy header
        with mock.patch(
            "ipaddress.IPv4Address.is_loopback", new_callable=mock.PropertyMock, return_value=False
        ):
            self.assertEqual(
                self._req(
                    port, "GET", "/api/snapshot", headers={"Tailscale-User-Login": self.user_a}
                )[0],
                401,
            )

        # Proxy header alone CANNOT bypass HMAC on ANY mutation route
        prop = self.store.create_proposal("T", "example/repo", "low", ["o1"])
        phdr = {"Tailscale-User-Login": self.user_a}
        for path, body in (
            ("/api/sprints/pause", b'{"paused":true}'),
            ("/api/sprints/schedule", b'{"title":"S","repo":"example/repo","story_ids":["S1"]}'),
            ("/api/proposals", b'{"title":"a","repo":"r","risk_tier":"low","oracles":["x"]}'),
            (f"/api/proposals/{prop['id']}/decide", b'{"decision":"approve"}'),
        ):
            self.assertEqual(self._req(port, "POST", path, body=body, headers=phdr)[0], 403, path)

    def test_oversized_padding_folded_crlf_and_malformed_header_bypass_rejected(self):
        port = self._start_proxy_server(users=(self.user_a, self.user_b))
        # Oversized (>64KiB) header section hiding duplicate or conflicting identity -> rejected (431, never 200!)
        pad = "X-Pad-1: " + ("p" * 40000) + "\r\nX-Pad-2: " + ("q" * 40000) + "\r\n"
        from sov_client.auth import ProxyIdentityAuth

        with mock.patch.object(
            ProxyIdentityAuth, "authenticated_user", wraps=ProxyIdentityAuth.authenticated_user
        ) as spy:
            for tail_hdr in (
                f"Tailscale-User-Login: {self.user_a}\r\n{pad}Tailscale-User-Login: {self.user_b}\r\n",
                f"Tailscale-User-Login: {self.user_a}\r\n{pad}X-Auth-Request-Email: {self.user_b}\r\n",
            ):
                first = self._raw_status(port, tail_hdr)
                self.assertIn(b"431", first)
            self.assertEqual(spy.call_count, 0)

        # Folded continuation (space or tab), double CR (\r\r\n), and malformed prior header line -> 401!
        for bad_wire in (
            f"Tailscale-User-Login: {self.user_a}\r\n {self.user_b}\r\n",
            f"Tailscale-User-Login: {self.user_a}\r\n\t{self.user_b}\r\n",
            f"Tailscale-User-Login: {self.user_a}\r\r\n",
            f"MalformedHeaderWithoutColon\r\nTailscale-User-Login: {self.user_a}\r\n",
            f"Tailscale-User-Login: {self.user_a}\r\nX-Pad: x\r\r\nHost: attacker.invalid\r\n",
        ):
            self.assertIn(b"401", self._raw_status(port, bad_wire), repr(bad_wire))


if __name__ == "__main__":
    unittest.main()
