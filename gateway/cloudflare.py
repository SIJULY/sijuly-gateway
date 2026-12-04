#!/usr/bin/env python3
"""Cloudflare DNS client (stdlib only) — update a domain's A record.

Used by the AZ1 panel after a node rotates its public IP: the node's
domain (e.g. node1.example.com) is re-pointed at the new IP.

The API token needs Zone:DNS:Edit + Zone:Zone:Read on the zone
(the "Edit zone DNS" template in the Cloudflare dashboard covers
both). The token itself is stored only in cloudflare.json on the
panel box (600), never in this repo.
"""

import json
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.cloudflare.com/client/v4"


class CfError(Exception):
    pass


class CloudflareClient:
    def __init__(self, token, base=API):
        self.token = (token or "").strip()
        self.base = base.rstrip("/")
        if not self.token:
            raise CfError("没配 Cloudflare API Token")

    def _req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Authorization": "Bearer " + self.token,
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                d = json.load(resp)
        except urllib.error.HTTPError as e:
            try:
                d = json.load(e)
            except Exception:
                raise CfError("Cloudflare 返回 HTTP %s" % e.code)
        except Exception as e:
            raise CfError("连不上 Cloudflare：%s" % e)
        if not d.get("success"):
            errs = d.get("errors") or []
            msg = "; ".join(str(x.get("message", x)) for x in errs) or "未知错误"
            raise CfError(msg)
        return d.get("result")

    def verify_token(self):
        """GET /user/tokens/verify — returns the token status (active)."""
        r = self._req("GET", "/user/tokens/verify")
        return (r or {}).get("status", "active")

    def _find_zone(self, domain):
        """Find the zone a domain belongs to, longest suffix first:
        node1.example.com -> try the full name, then example.com."""
        parts = domain.split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            res = self._req("GET", "/zones?name=" + urllib.parse.quote(cand))
            zones = res if isinstance(res, list) else []
            for z in zones:
                if z.get("name") == cand:
                    return z
        raise CfError("找不到域名 %s 对应的 zone（Token 需要 Zone:Read 权限）"
                      % domain)

    def update_a_record(self, domain, new_ip):
        """Point domain's A record at new_ip (update, or create if none).
        Returns a short Chinese description of what happened."""
        domain = domain.strip().rstrip(".")
        zone = self._find_zone(domain)
        zid = zone["id"]
        recs = self._req("GET", "/zones/%s/dns_records?type=A&name=%s"
                         % (zid, urllib.parse.quote(domain)))
        recs = recs if isinstance(recs, list) else []
        for r in recs:
            if r.get("name") == domain and r.get("type") == "A":
                if r.get("content") == new_ip:
                    return "A 记录本来就是 %s，无需更新" % new_ip
                # Only the address changes; keep ttl / proxied as they were.
                body = {"type": "A", "name": domain, "content": new_ip,
                        "ttl": r.get("ttl", 1),
                        "proxied": bool(r.get("proxied", False))}
                self._req("PUT", "/zones/%s/dns_records/%s" % (zid, r["id"]),
                          body)
                return "A 记录已更新为 %s" % new_ip
        body = {"type": "A", "name": domain, "content": new_ip,
                "ttl": 1, "proxied": False}
        self._req("POST", "/zones/%s/dns_records" % zid, body)
        return "A 记录已新建为 %s" % new_ip
