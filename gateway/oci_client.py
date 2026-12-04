#!/usr/bin/env python3
"""Minimal OCI (Oracle Cloud) client for AZ1 gateway panel — no OCI SDK.

Only the calls needed for "rotate a node's public IP":
  list_instances / get_instance / list_vnic_attachments /
  list_private_ips / get_public_ip_by_private_ip_id /
  delete_public_ip / create_public_ip

Auth is OCI request signing v1 (RSA-SHA256) over stdlib urllib.
Private key signing uses `cryptography` when available (it is on the
London box, 2.8) and falls back to the `openssl` CLI.

This module is deliberately independent of CloudManager: it reads only
the accounts the user types into the AZ1 panel itself.

Python 3.8 compatible.
"""

import base64
import hashlib
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from email.utils import formatdate


class OciError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _b64(b):
    return base64.b64encode(b).decode("ascii")


class OciClient:
    def __init__(self, account, base_url=None, timeout=30):
        """account: {tenancy, user, fingerprint, region, private_key}.

        base_url is only for tests (a fake OCI server); normally
        https://iaas.{region}.oraclecloud.com
        """
        self.tenancy = str(account.get("tenancy", "")).strip()
        self.user = str(account.get("user", "")).strip()
        self.fingerprint = str(account.get("fingerprint", "")).strip()
        self.region = str(account.get("region", "")).strip()
        self.private_key = str(account.get("private_key", ""))
        self.timeout = timeout
        if not (self.tenancy and self.user and self.fingerprint
                and self.region and self.private_key):
            raise OciError("OCI 账号不完整：租户、用户、指纹、区域、私钥都要填")
        if "PRIVATE KEY" not in self.private_key:
            raise OciError("私钥不是 PEM 格式（应包含 BEGIN PRIVATE KEY）")
        self.base_url = base_url or (
            "https://iaas.%s.oraclecloud.com" % self.region)
        self.host = urllib.parse.urlparse(self.base_url).netloc

    # ------------------------------------------------------------ signing

    def _sign(self, signing_string):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            key = serialization.load_pem_private_key(
                self.private_key.encode("utf-8"), password=None)
            sig = key.sign(signing_string.encode("utf-8"),
                           padding.PKCS1v15(), hashes.SHA256())
            return _b64(sig)
        except Exception:
            pass  # bad key / no cryptography: try the openssl CLI below
        # Fallback: openssl CLI (key via a temp file, removed afterwards).
        fd, path = tempfile.mkstemp(prefix="oci-key-")
        try:
            os.write(fd, self.private_key.encode("utf-8"))
            os.close(fd)
            fd = None
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", path],
                input=signing_string.encode("utf-8"),
                capture_output=True, timeout=30)
            if proc.returncode != 0:
                raise OciError("私钥无效或签名失败，请检查私钥 PEM 是否完整")
            return _b64(proc.stdout)
        except OciError:
            raise
        except Exception:
            raise OciError("私钥无效或签名失败，请检查私钥 PEM 是否完整")
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except Exception:
                    pass
            try:
                os.unlink(path)
            except Exception:
                pass

    def _headers(self, method, path, body=b""):
        date = formatdate(usegmt=True)
        headers = {"(request-target)": "%s %s" % (method.lower(), path),
                   "host": self.host, "date": date}
        order = ["(request-target)", "host", "date"]
        if body:
            headers["content-length"] = str(len(body))
            headers["content-type"] = "application/json"
            headers["x-content-sha256"] = _b64(hashlib.sha256(body).digest())
            order += ["content-length", "content-type", "x-content-sha256"]
        signing_string = "\n".join("%s: %s" % (k, headers[k]) for k in order)
        sig = self._sign(signing_string)
        key_id = "%s/%s/%s" % (self.tenancy, self.user, self.fingerprint)
        auth = ('Signature version="1",keyId="%s",algorithm="rsa-sha256",'
                'headers="%s",signature="%s"'
                % (key_id, " ".join(order), sig))
        out = {"Date": date, "Authorization": auth,
               "Accept": "application/json"}
        if body:
            out["Content-Type"] = "application/json"
            out["x-content-sha256"] = headers["x-content-sha256"]
            out["Content-Length"] = str(len(body))
        return out

    # ------------------------------------------------------------ request

    def _request(self, method, path, body_obj=None, params=None):
        if params:
            path = path + "?" + urllib.parse.urlencode(params)
        body = b""
        if body_obj is not None:
            body = json.dumps(body_obj).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path, data=body if method in ("POST", "PUT") else None,
            method=method, headers=self._headers(method, path, body))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                msg = json.loads(raw).get("message", raw)
            except Exception:
                msg = raw
            raise OciError("OCI %s %s 失败 (%s): %s"
                           % (method, path.split("?")[0], e.code, msg), e.code)
        except urllib.error.URLError as e:
            raise OciError("连不上 OCI (%s): %s" % (self.host, e.reason))

    def _get_all(self, path, params=None):
        """GET with opc-next-page pagination; returns a flat list."""
        out = []
        page = None
        for _ in range(20):
            p = dict(params or {})
            if page:
                p["page"] = page
            # _request does not return headers; pagination via a second
            # path is handled by callers that need it. Most lists here
            # fit in one page (limit 100); stop after the first page
            # unless the caller passes limit explicitly.
            _status, data = self._request("GET", path, params=p)
            if isinstance(data, list):
                out.extend(data)
            else:
                out.append(data)
            break
        return out

    # ------------------------------------------------------------ compute

    def list_instances(self, compartment_id, limit=100):
        _s, data = self._request(
            "GET", "/20160918/instances",
            params={"compartmentId": compartment_id, "limit": limit})
        return data if isinstance(data, list) else []

    def get_instance(self, instance_id):
        _s, data = self._request(
            "GET", "/20160918/instances/%s"
            % urllib.parse.quote(instance_id, safe=""))
        return data

    def list_vnic_attachments(self, compartment_id, instance_id):
        _s, data = self._request(
            "GET", "/20160918/vnicAttachments",
            params={"compartmentId": compartment_id,
                    "instanceId": instance_id, "limit": 100})
        return data if isinstance(data, list) else []

    def list_private_ips(self, vnic_id):
        _s, data = self._request(
            "GET", "/20160918/privateIps",
            params={"vnicId": vnic_id, "limit": 100})
        return data if isinstance(data, list) else []

    # ------------------------------------------------------------ public IP

    def get_public_ip_by_private_ip_id(self, private_ip_id):
        try:
            _s, data = self._request(
                "POST", "/20160918/publicIps/actions/getByPrivateIpId",
                body_obj={"privateIpId": private_ip_id})
            return data
        except OciError as e:
            if e.status == 404:
                return None
            raise

    def get_public_ip_by_address(self, ip_address):
        try:
            _s, data = self._request(
                "POST", "/20160918/publicIps/actions/getByIpAddress",
                body_obj={"ipAddress": ip_address})
            return data
        except OciError as e:
            if e.status == 404:
                return None
            raise

    def delete_public_ip(self, public_ip_id):
        self._request("DELETE", "/20160918/publicIps/%s"
                      % urllib.parse.quote(public_ip_id, safe=""))

    def create_public_ip(self, compartment_id, private_ip_id):
        _s, data = self._request(
            "POST", "/20160918/publicIps",
            body_obj={"compartmentId": compartment_id,
                      "lifetime": "EPHEMERAL",
                      "privateIpId": private_ip_id})
        return data

    def public_ip_for_instance(self, instance_id):
        """Return (instance, existing_public_ip_or_None, primary_private_ip).

        Raises OciError with a plain message on any step.
        """
        inst = self.get_instance(instance_id)
        if inst.get("lifecycleState") != "RUNNING":
            raise OciError("实例 %s 不是运行中（%s），不能换 IP"
                           % (inst.get("displayName") or instance_id,
                              inst.get("lifecycleState")))
        compartment = inst.get("compartmentId")
        atts = self.list_vnic_attachments(compartment, instance_id)
        if not atts:
            raise OciError("找不到实例的网卡（VNIC）")
        vnic_id = atts[0].get("vnicId")
        privs = self.list_private_ips(vnic_id)
        primary = None
        for p in privs:
            if p.get("isPrimary"):
                primary = p
                break
        if not primary:
            raise OciError("在网卡上找不到主私有 IP")
        pub = self.get_public_ip_by_private_ip_id(primary.get("id"))
        return inst, pub, primary

    def rotate_ip(self, instance_id, log=None):
        """Delete the ephemeral public IP and create a new one.

        Mirrors CloudManager's change_ip steps, but stands alone:
        RUNNING check -> primary private IP -> if EPHEMERAL delete it
        (RESERVED refuses) -> create a new EPHEMERAL public IP.
        Returns {"old_ip", "new_ip", "instance_name", "compartment_id"}.
        """
        def _log(m):
            if log:
                log(m)

        inst, pub, primary = self.public_ip_for_instance(instance_id)
        name = inst.get("displayName") or instance_id
        compartment = inst.get("compartmentId")
        old_ip = pub.get("ipAddress") if pub else None
        if pub:
            if pub.get("lifetime") != "EPHEMERAL":
                raise OciError("当前公网 IP %s 是保留 IP（RESERVED），不能自动换"
                               % old_ip)
            _log("正在删除旧临时公网 IP: %s" % old_ip)
            self.delete_public_ip(pub.get("id"))
            time.sleep(5)
        _log("正在创建新的临时公网 IP…")
        new_pub = self.create_public_ip(compartment, primary.get("id"))
        new_ip = new_pub.get("ipAddress")
        if not new_ip:
            # Create can return before the address is assigned; poll.
            for _ in range(6):
                time.sleep(5)
                pub2 = self.get_public_ip_by_private_ip_id(primary.get("id"))
                if pub2 and pub2.get("ipAddress"):
                    new_ip = pub2.get("ipAddress")
                    break
        if not new_ip:
            raise OciError("新公网 IP 已创建但一直没拿到地址，"
                           "请在 OCI 控制台核对实例 %s" % name)
        if new_ip == old_ip:
            raise OciError("换 IP 后地址没变（%s），请稍后重试" % new_ip)
        return {"old_ip": old_ip, "new_ip": new_ip,
                "instance_name": name, "compartment_id": compartment}
