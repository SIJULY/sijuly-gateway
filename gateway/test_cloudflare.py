#!/usr/bin/env python3
"""Local test for cloudflare.py against a mock Cloudflare API.

Spins up a tiny HTTP server on 127.0.0.1 that mimics the v4 endpoints
the client uses (token verify, zones, dns_records list/update/create),
then checks update / no-op / create / zone-not-found / API-error /
bad-token behaviour. No real Cloudflare calls.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from cloudflare import CloudflareClient, CfError  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


class MockCF(BaseHTTPRequestHandler):
    # zone example.com, one A record node1.example.com -> 1.1.1.1 (proxied)
    zone = {"id": "zone-1", "name": "example.com"}
    records = [{"id": "rec-1", "type": "A", "name": "node1.example.com",
                "content": "1.1.1.1", "ttl": 300, "proxied": True}]
    log = []

    def _send(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth_ok(self):
        return (self.headers.get("Authorization") or "") == "Bearer good-token"

    def do_GET(self):
        u = urlparse(self.path)
        if not self._auth_ok():
            self._send({"success": False, "errors": [{"message": "Invalid token"}]}, 403)
            return
        if u.path == "/user/tokens/verify":
            self._send({"success": True, "result": {"id": "tok-1", "status": "active"}})
            return
        if u.path == "/zones":
            name = parse_qs(u.query).get("name", [""])[0]
            found = [self.zone] if name == self.zone["name"] else []
            self._send({"success": True, "result": found})
            return
        if u.path.startswith("/zones/") and u.path.endswith("/dns_records"):
            q = parse_qs(u.query)
            name = q.get("name", [""])[0]
            found = [r for r in self.records
                     if r["name"] == name and r.get("type") == "A"]
            self._send({"success": True, "result": found})
            return
        self._send({"success": False, "errors": [{"message": "not found"}]}, 404)

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n).decode()) if n else {}

    def do_PUT(self):
        if not self._auth_ok():
            self._send({"success": False, "errors": [{"message": "Invalid token"}]}, 403)
            return
        body = self._read()
        rid = self.path.rsplit("/", 1)[1]
        for r in self.records:
            if r["id"] == rid:
                r.update(body)
                self.log.append(("PUT", rid, dict(body)))
                self._send({"success": True, "result": r})
                return
        self._send({"success": False, "errors": [{"message": "record not found"}]}, 404)

    def do_POST(self):
        if not self._auth_ok():
            self._send({"success": False, "errors": [{"message": "Invalid token"}]}, 403)
            return
        body = self._read()
        rec = dict(body, id="rec-new")
        self.records.append(rec)
        self.log.append(("POST", None, dict(body)))
        self._send({"success": True, "result": rec})

    def log_message(self, *a):
        pass


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockCF)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % port
    try:
        # 1) verify token
        cf = CloudflareClient("good-token", base=base)
        check("verify token -> active", cf.verify_token() == "active")

        # 2) update an existing record: content changes, proxied kept
        msg = cf.update_a_record("node1.example.com", "2.2.2.2")
        rec = MockCF.records[0]
        check("update existing A record",
              msg == "A 记录已更新为 2.2.2.2" and rec["content"] == "2.2.2.2"
              and rec["proxied"] is True and rec["ttl"] == 300, msg)

        # 3) already current -> no-op, no PUT
        before = len(MockCF.log)
        msg = cf.update_a_record("node1.example.com", "2.2.2.2")
        check("already current -> no-op",
              "无需更新" in msg and len(MockCF.log) == before, msg)

        # 4) no record -> create (DNS-only, ttl auto)
        msg = cf.update_a_record("node2.example.com", "3.3.3.3")
        created = [r for r in MockCF.records if r["name"] == "node2.example.com"]
        check("missing record -> create",
              "已新建" in msg and len(created) == 1
              and created[0]["content"] == "3.3.3.3"
              and created[0]["proxied"] is False, msg)

        # 5) zone not found
        try:
            cf.update_a_record("host.example.org", "4.4.4.4")
            check("unknown zone -> CfError", False, "no error raised")
        except CfError as e:
            check("unknown zone -> CfError", "找不到" in str(e), str(e))

        # 6) bad token -> CfError naming the API message
        bad = CloudflareClient("bad-token", base=base)
        try:
            bad.verify_token()
            check("bad token -> CfError", False, "no error raised")
        except CfError as e:
            check("bad token -> CfError", "Invalid token" in str(e), str(e))

        # 7) empty token -> constructor refuses
        try:
            CloudflareClient("")
            check("empty token -> CfError", False, "no error raised")
        except CfError:
            check("empty token -> CfError", True)
    finally:
        srv.shutdown()
    bad = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(bad)}/{len(results)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
