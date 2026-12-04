#!/usr/bin/env python3
"""AZ1 gateway panel — node management web UI (stdlib only).

Listens on 0.0.0.0:15973. Single-password login; the password lives only
in /opt/az1-gateway/panel.json on this box. Node edits are written to
/opt/az1-gateway/upstreams.json (only the "upstreams" array; "listen"
and "users" are preserved). "Apply" restarts the az1-gateway service.

Run under systemd (az1-panel.service). Python 3.8 compatible.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from oci_client import OciClient, OciError
except Exception:  # pragma: no cover - oci_client.py ships beside panel.py
    OciClient = None
    OciError = Exception
try:
    from cloudflare import CloudflareClient, CfError
except Exception:  # pragma: no cover - cloudflare.py ships beside panel.py
    CloudflareClient = None
    CfError = Exception

BASE = "/opt/az1-gateway"
UPSTREAMS_FILE = os.path.join(BASE, "upstreams.json")
PANEL_FILE = os.path.join(BASE, "panel.json")
OCI_ACCOUNTS_FILE = os.path.join(BASE, "oci_accounts.json")
CF_FILE = os.path.join(BASE, "cloudflare.json")
ROTATE_STATE_FILE = os.path.join(BASE, "rotate_state.json")
ROTATE_CONFIG_FILE = os.path.join(BASE, "rotate_config.json")
USAGE_FILE = os.path.join(BASE, "usage.json")
GATEWAY_SERVICE = "az1-gateway"
GATEWAY_PORT = 15971
# 改成你这台服务器的公网 IP（装机脚本 install.sh 会自动填；换 IP 安全闸
# 也用它判断“网关本机”那台节点，填错会导致该保护失效）。
GATEWAY_PUBLIC_IP = "203.0.113.1"  # 示例地址（文档保留段）；装机脚本会填成真 IP

_lock = threading.Lock()
_sessions = set()
_fail = {}  # ip -> [count, blocked_until]
_dirty = [False]  # config saved but not applied
_rotate_locks = {}  # node name -> threading.Lock
_rotate_locks_guard = threading.Lock()
_watcher_started = [False]


def _rotate_lock(name):
    with _rotate_locks_guard:
        return _rotate_locks.setdefault(name, threading.Lock())


# ---------------------------------------------------------------- config

def load_cfg():
    with open(UPSTREAMS_FILE, encoding="utf-8") as fh:
        return json.load(fh)


def load_nodes():
    return list(load_cfg().get("upstreams", []))


HY2_CONFIG = "/opt/hy2-gateway/config.json"
HY2_HOST = "hy2.example.com"  # HY2 随机口的域名（改成你自己的域名或服务器 IP）
HY2_RAND_PORT = 15000


def _gw_port(cfg):
    return cfg.get("listen", {}).get("port", GATEWAY_PORT)


def az1_line(cfg):
    """AZ1 填法：host:port:az1gw:密码。密码从网关配置的 users 里现取，
    代码里不再写死（旧版 AZ1_LINE 常量已删）。"""
    pw = (cfg.get("users") or {}).get("az1gw", "")
    if not pw:
        return ""
    return "%s:%d:az1gw:%s" % (GATEWAY_PUBLIC_IP, _gw_port(cfg), pw)


def socks5_line(cfg):
    pw = (cfg.get("users") or {}).get("az1gw", "")
    if not pw:
        return ""
    return "socks5://az1gw-rand:%s@%s:%d" % (pw, GATEWAY_PUBLIC_IP, _gw_port(cfg))


def hy2_rand_line():
    try:
        with open(HY2_CONFIG, encoding="utf-8") as fh:
            c = json.load(fh)
        users = (c.get("inbounds") or [{}])[0].get("users") or []
        pw = users[0].get("password", "") if users else ""
    except Exception:
        return ""
    if not pw:
        return ""
    return ("hy2://%s@%s:%d?peer=www.bing.com&insecure=1"
            "&sni=www.bing.com#Hy2-随机" % (pw, HY2_HOST, HY2_RAND_PORT))


def save_nodes(nodes):
    cfg = load_cfg()
    cfg["upstreams"] = nodes
    tmp = UPSTREAMS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, UPSTREAMS_FILE)


def load_panel_password():
    with open(PANEL_FILE, encoding="utf-8") as fh:
        return json.load(fh)["password"]


def save_panel_password(new_pw):
    data = {}
    try:
        with open(PANEL_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        pass
    data["password"] = new_pw
    tmp = PANEL_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, PANEL_FILE)


# ------------------------------------------------- OCI accounts (panel-only)
# Stored only here, in oci_accounts.json (600). Never read from, and
# never written to, CloudManager — the user explicitly wants the two
# panels kept separate.

def load_oci_accounts():
    try:
        with open(OCI_ACCOUNTS_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return list(data.get("accounts", []))
        return []
    except Exception:
        return []


def save_oci_accounts(accounts):
    tmp = OCI_ACCOUNTS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"accounts": accounts}, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, OCI_ACCOUNTS_FILE)


# ------------------------------------------- Cloudflare (panel-only)
# API Token for the DNS update after a rotate. Stored only here, in
# cloudflare.json (600), never echoed back to the frontend.

def load_cf_token():
    try:
        with open(CF_FILE, encoding="utf-8") as fh:
            return str(json.load(fh).get("token", "") or "").strip()
    except Exception:
        return ""


def save_cf_token(token):
    tmp = CF_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"token": token}, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CF_FILE)


def masked_account(a):
    """What the frontend may see: everything except the private key."""
    return {"id": a.get("id", ""), "alias": a.get("alias", ""),
            "region": a.get("region", ""),
            "tenancy": a.get("tenancy", ""), "user": a.get("user", ""),
            "fingerprint": a.get("fingerprint", ""),
            "has_key": bool(a.get("private_key")),
            "created_at": a.get("created_at", "")}


def get_oci_account(account_id):
    for a in load_oci_accounts():
        if a.get("id") == account_id:
            return a
    return None


def validate_oci_account(a):
    alias = str(a.get("alias", "")).strip()
    if not alias or len(alias) > 32:
        return False, "账号别名不能为空（≤32 字符），如 A"
    region = str(a.get("region", "")).strip()
    if not re.match(r"^[a-z]{2}-[a-z]+-\d+$", region):
        return False, "区域格式不对，如 uk-london-1"
    tenancy = str(a.get("tenancy", "")).strip()
    user = str(a.get("user", "")).strip()
    if not tenancy.startswith("ocid1.tenancy."):
        return False, "租户 OCID 应以 ocid1.tenancy. 开头"
    if not user.startswith("ocid1.user."):
        return False, "用户 OCID 应以 ocid1.user. 开头"
    fp = str(a.get("fingerprint", "")).strip()
    if not re.match(r"^([0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}$", fp):
        return False, "指纹格式不对，如 aa:bb:…（16 组十六进制，冒号分隔）"
    key = str(a.get("private_key", ""))
    if key and "PRIVATE KEY" not in key:
        return False, "私钥不是 PEM 格式"
    a["alias"] = alias
    a["region"] = region
    a["tenancy"] = tenancy
    a["user"] = user
    a["fingerprint"] = fp
    return True, ""


def import_oci_profiles(data):
    """Import accounts from a CloudManager desktop export file.

    Format: {"profiles": {alias: {user, tenancy, region, fingerprint,
    key_content}}, "profile_order": [...]} — also accepts a bare
    {alias: {...}} dict. key_content is the PEM; "private_key" is
    accepted as an alias for it (AZ1's own field name).
    Conservative rules: same alias exists -> skip, never overwrite;
    missing field or non-PEM key -> invalid, skip. Only alias names
    are ever returned; key material is never logged or echoed.
    Returns (imported, skipped_existing, invalid) alias lists.
    """
    if not isinstance(data, dict) or not data:
        raise ValueError("导入文件为空或不是 JSON 对象")
    profiles = data.get("profiles") \
        if isinstance(data.get("profiles"), dict) else data
    if not profiles:
        raise ValueError("所选文件不包含有效的账号数据")
    ordered = []
    if isinstance(data.get("profile_order"), list):
        ordered = [a for a in data["profile_order"] if a in profiles]
    ordered += [a for a in profiles if a not in ordered]
    imported, skipped, invalid = [], [], []
    accounts = load_oci_accounts()
    existing = {a.get("alias") for a in accounts}
    for alias in ordered:
        p = profiles.get(alias)
        if not isinstance(alias, str) or not alias.strip() \
                or not isinstance(p, dict):
            invalid.append(str(alias))
            continue
        if alias in existing:
            skipped.append(alias)
            continue
        key = p.get("key_content") or p.get("private_key") or ""
        acct = {"alias": alias.strip(),
                "region": str(p.get("region", "")).strip(),
                "tenancy": str(p.get("tenancy", "")).strip(),
                "user": str(p.get("user", "")).strip(),
                "fingerprint": str(p.get("fingerprint", "")).strip(),
                "private_key": str(key)}
        ok, _err = validate_oci_account(acct)
        if not ok or not acct["private_key"]:
            invalid.append(alias)
            continue
        acct["id"] = secrets.token_hex(8)
        acct["created_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        accounts.append(acct)
        existing.add(alias)
        imported.append(alias)
    if imported:
        save_oci_accounts(accounts)
    return imported, skipped, invalid


# ------------------------------------------------------- rotate state/config

def load_rotate_config():
    try:
        with open(ROTATE_CONFIG_FILE, encoding="utf-8") as fh:
            cfg = json.load(fh)
        if isinstance(cfg, dict):
            return cfg
    except Exception:
        pass
    return {"idle_minutes": 10, "rotate_token": ""}


def save_rotate_config(cfg):
    tmp = ROTATE_CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, ROTATE_CONFIG_FILE)


def get_rotate_token():
    cfg = load_rotate_config()
    tok = cfg.get("rotate_token") or ""
    if not tok:
        tok = secrets.token_hex(16)
        cfg["rotate_token"] = tok
        try:
            save_rotate_config(cfg)
        except Exception:
            pass
    return tok


def load_rotate_state():
    try:
        with open(ROTATE_STATE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"nodes": {}, "history": []}


def save_rotate_state(state):
    tmp = ROTATE_STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, ROTATE_STATE_FILE)


def load_usage():
    try:
        with open(USAGE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def record_rotation(node_name, trigger, ok, old_ip, new_ip, error="", dns=""):
    with _lock:
        state = load_rotate_state()
        entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "node": node_name, "trigger": trigger, "ok": bool(ok),
                 "old_ip": old_ip or "", "new_ip": new_ip or "",
                 "error": error or "", "dns": dns or ""}
        hist = state.get("history", [])
        hist.insert(0, entry)
        state["history"] = hist[:100]
        node_state = state.setdefault("nodes", {}).setdefault(node_name, {})
        if ok:
            node_state["last_rotated_at"] = time.time()
            node_state["last_old_ip"] = old_ip or ""
            node_state["last_new_ip"] = new_ip or ""
            usage = load_usage().get(node_name, {})
            node_state["conns_at_rotation"] = int(usage.get("total", 0))
            node_state.pop("last_failed_at", None)
        else:
            # Back off auto retries after a failure (manual retries are
            # unaffected): don't hammer OCI every 30 s on a bad key.
            node_state["last_failed_at"] = time.time()
        save_rotate_state(state)
    return entry


def enabled_nodes(nodes):
    return [n for n in nodes if n.get("enabled", True)]


def gateway_active():
    try:
        r = subprocess.run(["systemctl", "is-active", GATEWAY_SERVICE],
                           capture_output=True, text=True, timeout=10)
        return r.stdout.strip() == "active"
    except Exception:
        return False


def validate_node(n):
    """Return (ok, error). Normalises port to int."""
    if not isinstance(n, dict):
        return False, "节点不是对象"
    name = str(n.get("name", "")).strip()
    if not name or len(name) > 64:
        return False, "名称不能为空（≤64 字符）"
    if not re.match(r"^[\w\-. ]+$", name):
        return False, "名称只能用字母、数字、下划线、横线、点、空格"
    host = str(n.get("host", "")).strip()
    if not host or len(host) > 253:
        return False, "主机不能为空"
    try:
        port = int(n.get("port"))
    except Exception:
        return False, "端口必须是数字"
    if not 1 <= port <= 65535:
        return False, "端口范围 1-65535"
    n["port"] = port
    n["name"] = name
    n["host"] = host
    n["user"] = str(n.get("user") or "")
    n["pass"] = str(n.get("pass") or "")
    n["enabled"] = bool(n.get("enabled", True))
    # OCI binding (optional): which account this node belongs to, the
    # instance OCID under that account, and whether to auto-rotate its
    # IP after one account has finished using it.
    n["oci_account"] = str(n.get("oci_account") or "")[:64]
    n["oci_instance"] = str(n.get("oci_instance") or "").strip()
    if n["oci_instance"] and not n["oci_instance"].startswith("ocid1.instance."):
        return False, "实例 OCID 应以 ocid1.instance. 开头"
    n["oci_instance_name"] = str(n.get("oci_instance_name") or "")[:128]
    n["auto_rotate"] = bool(n.get("auto_rotate", False))
    if n["auto_rotate"] and not (n["oci_account"] and n["oci_instance"]):
        return False, "开“用完自动换 IP”前，要先选 OCI 账号并填实例 OCID"
    # Domain (optional): after a rotate, the panel re-points this
    # domain's A record at the new IP via Cloudflare. Empty = skip.
    n["domain"] = str(n.get("domain") or "").strip().lower().rstrip(".")
    if n["domain"]:
        if not re.match(r"^(?!-)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$",
                        n["domain"]):
            return False, "域名格式不对（如 node1.example.com）"
    return True, ""


# ------------------------------------------------------- session preview

def preview_node(suffix):
    """Same routing rule as az1_gateway.pick_upstream, enabled nodes only."""
    nodes = enabled_nodes(load_nodes())
    if not nodes:
        return None, 0, 0
    s = str(suffix or "")
    for marker in ("-session-", "-sid-"):
        if marker in s:
            s = s.rsplit(marker, 1)[1]
            break
    idx = int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big") % len(nodes)
    return nodes[idx].get("name"), idx, len(nodes)


# ------------------------------------------------------------ node test

def test_node(host, port, user, pw, timeout=15):
    """SOCKS5 CONNECT through the node to api.ipify.org:80, return exit IP."""
    t0 = time.time()

    def ms():
        return int((time.time() - t0) * 1000)

    s = None
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.settimeout(timeout)
        if user:
            s.sendall(bytes([5, 2, 0, 2]))
        else:
            s.sendall(bytes([5, 1, 0]))
        resp = s.recv(2)
        if len(resp) < 2 or resp[0] != 5:
            return False, "不是 SOCKS5 回应", ms()
        if resp[1] == 2:
            if not user:
                return False, "节点要求账号密码", ms()
            ub = user.encode()
            pb = (pw or "").encode()
            s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aresp = s.recv(2)
            if len(aresp) < 2 or aresp[0] != 1 or aresp[1] != 0:
                return False, "账号或密码不对", ms()
        elif resp[1] != 0:
            return False, "节点不接受该认证方式", ms()
        target = b"api.ipify.org"
        s.sendall(bytes([5, 1, 0, 3, len(target)]) + target + (80).to_bytes(2, "big"))
        head = s.recv(4)
        if len(head) < 4 or head[1] != 0:
            return False, "CONNECT 被拒 (rep=%s)" % (head[1] if len(head) >= 2 else "?"), ms()
        atyp = head[3]
        if atyp == 1:
            s.recv(6)
        elif atyp == 3:
            ln = s.recv(1)[0]
            s.recv(ln + 2)
        elif atyp == 4:
            s.recv(18)
        s.sendall(b"GET / HTTP/1.0\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
        data = b""
        while len(data) < 8192:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        body = data.split(b"\r\n\r\n", 1)[1].decode("utf-8", "replace").strip() if b"\r\n\r\n" in data else ""
        ip = body.strip().split("\n")[0].strip()
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return False, "节点返回异常: %r" % ip[:40], ms()
        return True, ip, ms()
    except socket.timeout:
        return False, "连接超时", ms()
    except ConnectionRefusedError:
        return False, "连接被拒（主机/端口不通）", ms()
    except OSError as e:
        return False, "网络错误: %s" % e, ms()
    except Exception as e:
        return False, "错误: %s" % e, ms()
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


# ------------------------------------------------------- IP rotation (OCI)
# Flow (same steps as CloudManager's change_ip, re-implemented here so
# this panel never touches CloudManager): instance must be RUNNING ->
# primary private IP -> delete its EPHEMERAL public IP (a RESERVED one
# refuses) -> create a new EPHEMERAL public IP -> the gateway upstream
# host is rewritten to the NEW IP (per the user's call: after an auto
# rotation the node address is an IP, not the old domain) -> restart
# the gateway -> test the node through the new IP.

def _update_node_dns(node, new_ip):
    """After a rotate, re-point the node's domain A record at the new
    IP via Cloudflare. Returns "" when the node has no domain (skip),
    otherwise one short sentence with the outcome. A DNS failure never
    fails the rotate itself — the IP already changed."""
    domain = (node.get("domain") or "").strip()
    if not domain:
        return ""
    if CloudflareClient is None:
        return "域名 %s 未更新：服务器上缺少 cloudflare.py" % domain
    token = load_cf_token()
    if not token:
        return "域名 %s 未更新：没配 Cloudflare API Token，先在面板里填" % domain
    try:
        return "域名 %s：%s" % (domain,
                               CloudflareClient(token).update_a_record(domain, new_ip))
    except CfError as e:
        return "域名 %s 更新失败：%s" % (domain, e)
    except Exception as e:
        return "域名 %s 更新失败：%s" % (domain, e)


def rotate_node_ip(node, trigger, account=None):
    """Rotate one bound node's public IP. Returns (ok, new_ip, message).

    Does NOT delete anything until the OCI calls have proved the
    account/instance are reachable: the instance, VNIC and current
    public IP are all read first, and a RESERVED IP or the gateway's
    own box refuses before any delete happens.
    """
    name = node.get("name")
    if OciClient is None:
        return False, "", "服务器上缺少 oci_client.py，换 IP 不可用"
    if not node.get("oci_account") or not node.get("oci_instance"):
        return False, "", "该节点没绑定 OCI 账号/实例，先在节点里选好"
    if account is None:
        account = get_oci_account(node.get("oci_account"))
    if account is None:
        return False, "", "绑定的 OCI 账号找不到了，先重新保存账号"
    lock = _rotate_lock(name)
    if not lock.acquire(blocking=False):
        return False, "", "该节点正在换 IP，等它换完再点"
    try:
        usage = load_usage().get(name, {})
        if int(usage.get("active", 0)) > 0:
            return False, "", "该节点现在还有连接在用，等它空闲再换"
        try:
            client = OciClient(account)
        except OciError as e:
            return False, "", str(e)
        except Exception as e:
            return False, "", "OCI 客户端初始化失败: %s" % e
        # Read first: proves auth + instance, and catches the two
        # must-not-touch cases before anything is deleted.
        try:
            inst, pub, _primary = client.public_ip_for_instance(
                node.get("oci_instance"))
        except OciError as e:
            record_rotation(name, trigger, False, "", "", str(e))
            return False, "", str(e)
        except Exception as e:
            record_rotation(name, trigger, False, "", "", "OCI 调用失败: %s" % e)
            return False, "", "OCI 调用失败: %s" % e
        old_ip = pub.get("ipAddress") if pub else ""
        if old_ip == GATEWAY_PUBLIC_IP:
            msg = ("这是网关本机（%s），换 IP 会把面板自己断掉，"
                   "禁止换；要换请去 OCI 控制台手动操作" % GATEWAY_PUBLIC_IP)
            record_rotation(name, trigger, False, old_ip, "", msg)
            return False, "", msg
        try:
            res = client.rotate_ip(node.get("oci_instance"))
        except OciError as e:
            record_rotation(name, trigger, False, old_ip, "", str(e))
            return False, "", str(e)
        except Exception as e:
            record_rotation(name, trigger, False, old_ip, "", "OCI 调用失败: %s" % e)
            return False, "", "OCI 调用失败: %s" % e
        new_ip = res["new_ip"]
        # Point the gateway at the new IP (not the old domain).
        with _lock:
            nodes = load_nodes()
            hit = False
            for n in nodes:
                if n.get("name") == name:
                    n["host"] = new_ip
                    hit = True
                    break
            if not hit:
                record_rotation(name, trigger, False, old_ip, new_ip,
                                "换 IP 成功但节点已不在列表里，网关没改")
                return False, new_ip, "换 IP 成功（新 IP %s），但节点已不在列表里" % new_ip
            save_nodes(nodes)
            _dirty[0] = True
        try:
            subprocess.run(["systemctl", "restart", GATEWAY_SERVICE],
                           capture_output=True, timeout=30)
        except Exception as e:
            record_rotation(name, trigger, False, old_ip, new_ip,
                            "网关重启失败: %s" % e)
            return False, new_ip, "新 IP 是 %s，但网关重启失败，请手动应用" % new_ip
        time.sleep(1)
        if not gateway_active():
            record_rotation(name, trigger, False, old_ip, new_ip,
                            "网关重启后未运行")
            return False, new_ip, "新 IP 是 %s，但网关重启后未运行" % new_ip
        _dirty[0] = False
        ok, ip, ms = test_node(new_ip, node.get("port"),
                               node.get("user") or "", node.get("pass") or "")
        dns_msg = _update_node_dns(node, new_ip)
        record_rotation(name, trigger, True, old_ip, new_ip, "", dns_msg)
        if ok:
            msg = ("换 IP 成功：%s → %s，测通出口 %s（%dms）"
                   % (old_ip, new_ip, ip, ms))
        else:
            msg = ("换 IP 成功：%s → %s，但刚测不通（%s），"
                   "等一会儿再点测试" % (old_ip, new_ip, ip))
        if dns_msg:
            msg += "；" + dns_msg
        return True, new_ip, msg
    finally:
        lock.release()


def _auto_rotate_check():
    """Watcher: rotate a node once it has been used and then gone idle.

    The gateway cannot know when an AZ1 account finishes — it only sees
    SOCKS connections — so "finished" here means: the node was used
    since its last rotation, it now has zero active connections, and
    its last connection ended at least idle_minutes ago. A long
    in-run pause (waiting for a mail code / 3DS) therefore must be
    shorter than idle_minutes, or the rotation waits; the precise
    trigger is POST /api/account_finished (see below).
    """
    try:
        cfg = load_rotate_config()
        idle = int(cfg.get("idle_minutes") or 0)
        if idle <= 0:
            return
        nodes = load_nodes()
        usage = load_usage()
        state = load_rotate_state()
        now = time.time()
        for node in nodes:
            if not node.get("auto_rotate"):
                continue
            if not node.get("enabled", True):
                continue
            name = node.get("name")
            u = usage.get(name, {})
            total = int(u.get("total", 0))
            if total == 0:
                continue
            if int(u.get("active", 0)) > 0:
                continue
            last_end = float(u.get("last_end") or 0)
            if not last_end:
                continue
            node_state = state.get("nodes", {}).get(name, {})
            if int(node_state.get("conns_at_rotation", 0)) >= total:
                continue  # already rotated after this usage
            if time.time() - float(node_state.get("last_failed_at") or 0) < 600:
                continue  # failed recently; back off 10 min
            if now - last_end < idle * 60:
                continue
            rotate_node_ip(node, "auto")
    except Exception:
        pass


def _watcher_loop():
    while True:
        _auto_rotate_check()
        time.sleep(30)


def start_watcher():
    if _watcher_started[0]:
        return
    _watcher_started[0] = True
    th = threading.Thread(target=_watcher_loop, daemon=True)
    th.start()


# ---------------------------------------------------------------- pages

LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AZ1 网关面板 - 登录</title>
<style>
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#111827;color:#e5e7eb;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
.box{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:28px 32px;width:320px}
h1{font-size:18px;margin:0 0 4px}.sub{color:#9ca3af;font-size:13px;margin:0 0 18px}
input{width:100%;box-sizing:border-box;background:#111827;border:1px solid #4b5563;color:#e5e7eb;border-radius:8px;padding:10px 12px;font-size:15px;margin-bottom:12px}
button{width:100%;background:#2563eb;border:0;color:#fff;border-radius:8px;padding:11px;font-size:15px;cursor:pointer}
button:hover{background:#1d4ed8}.err{color:#f87171;font-size:13px;min-height:18px;margin-bottom:6px}
</style></head><body><div class="box">
<h1>AZ1 网关面板</h1><p class="sub">伦敦 __GATEWAY_PUBLIC_IP__ · 网关 15971 · 面板 15973</p>
<div class="err" id="err"></div>
<input type="password" id="pw" placeholder="面板密码" autocomplete="current-password">
<button onclick="login()">登录</button>
</div><script>
function login(){
  var pw=document.getElementById('pw').value;
  fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})})
  .then(function(r){return r.json().then(function(j){return {st:r.status,j:j};});})
  .then(function(x){
    if(x.st===200&&x.j.ok){location.href='/';}
    else{document.getElementById('err').textContent=x.j.error||('登录失败 ('+x.st+')');}
  }).catch(function(e){document.getElementById('err').textContent='请求失败: '+e;});
}
document.getElementById('pw').addEventListener('keydown',function(e){if(e.key==='Enter')login();});
</script></body></html>"""

DASH_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AZ1 网关面板</title>
<style>
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#111827;color:#e5e7eb;margin:0;padding:20px}
.wrap{max-width:1320px;margin:0 auto}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:0 0 10px}
.sub{color:#9ca3af;font-size:13px;margin:0 0 18px}
.card{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:16px 18px;margin-bottom:16px;overflow-x:auto}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600}
.pill.ok{background:#065f46;color:#a7f3d0}.pill.bad{background:#7f1d1d;color:#fecaca}
.pill.warn{background:#78350f;color:#fde68a}.pill.mut{background:#374151;color:#d1d5db}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
code{background:#111827;border:1px solid #374151;border-radius:6px;padding:3px 8px;font-size:13px;word-break:break-all}
input,select{box-sizing:border-box;background:#111827;border:1px solid #4b5563;color:#e5e7eb;border-radius:8px;padding:8px 10px;font-size:14px}
input[type=text],input[type=password],input[type=number]{width:100%}
button{background:#2563eb;border:0;color:#fff;border-radius:8px;padding:8px 14px;font-size:14px;cursor:pointer}
button:hover{background:#1d4ed8}button.ghost{background:#374151}button.ghost:hover{background:#4b5563}
button.danger{background:#b91c1c}button.danger:hover{background:#991b1b}
button.okbtn{background:#047857}button.okbtn:hover{background:#065f46}
button:disabled{opacity:.5;cursor:default}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:8px 10px;border-bottom:1px solid #374151;text-align:center;vertical-align:middle;white-space:nowrap}
.acts{display:flex;gap:6px;flex-wrap:nowrap;align-items:center;justify-content:center}
.acts button{padding:7px 10px;white-space:nowrap}
th{color:#9ca3af;font-weight:600;text-align:center}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.msg{font-size:13px;margin-top:10px;min-height:18px}.msg.err{color:#f87171}.msg.good{color:#34d399}
label{display:block;font-size:12px;color:#9ca3af;margin-bottom:4px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.grid .full{grid-column:1/-1}
.hint{font-size:12px;color:#9ca3af;margin-top:8px;line-height:1.6}
.topbar{display:flex;justify-content:space-between;align-items:flex-start}
a{color:#93c5fd}
</style></head><body><div class="wrap">
<div class="topbar"><div><h1>AZ1 网关面板</h1><p class="sub">伦敦 __GATEWAY_PUBLIC_IP__ · 网关端口 15971 · 面板端口 15973 · 只支持 SOCKS5 上游</p></div>
<button class="ghost" onclick="logout()">退出登录</button></div>

<div class="card"><h2>状态</h2><div class="row" id="status">加载中…</div>
<div class="row" style="margin-top:12px"><span style="color:#9ca3af;font-size:13px">AZ1 填法：</span><code id="az1line"></code>
<button class="ghost" onclick="copyLine('az1line')">复制</button></div>
<div class="row" style="margin-top:12px"><span style="color:#9ca3af;font-size:13px">通用 SOCKS5：</span><code id="socks5line"></code>
<button class="ghost" onclick="copyLine('socks5line')">复制</button></div>
<div class="row" style="margin-top:12px" id="hy2row"><span style="color:#9ca3af;font-size:13px">HY2 随机：</span><code id="hy2line"></code>
<button class="ghost" onclick="copyLine('hy2line')">复制</button></div>
<div class="msg" id="dirty"></div></div>

<div class="card"><h2>节点（<span id="nodecount"></span>）</h2>
<table><thead><tr><th>名称</th><th>主机</th><th>端口</th><th>用户名</th><th>OCI 账号 / 实例</th><th>用完自动换 IP</th><th>上次使用</th><th>启用</th><th>操作</th></tr></thead>
<tbody id="nodes"></tbody></table>
<div class="msg" id="nodemsg"></div>
<p class="hint">“换 IP”在下面 OCI 账号卡里绑好账号和实例后才能用：删旧临时公网 IP、建新 IP，节点主机自动改成新 IP（域名会被新 IP 替换），再重启网关、测通。节点里填了“域名”的，换完还会自动把该域名的 A 记录改成新 IP（下面 Cloudflare 卡里配好 Token 才行）。网关本机那台禁止换 IP。</p></div>

<div class="card"><h2 id="formtitle">添加节点（SOCKS5）</h2>
<div class="grid">
<div><label>名称</label><input type="text" id="f_name" placeholder="如 london"></div>
<div><label>主机（IP 或域名）</label><input type="text" id="f_host" placeholder="如 143.47.234.137"></div>
<div><label>域名（换 IP 后自动改 A 记录，可空）</label><input type="text" id="f_domain" placeholder="如 node1.example.com"></div>
<div><label>端口</label><input type="number" id="f_port" placeholder="如 37970" min="1" max="65535"></div>
<div><label>用户名（可空）</label><input type="text" id="f_user" placeholder="可空"></div>
<div><label>密码（可空）</label><input type="password" id="f_pass" placeholder="可空"></div>
<div><label>OCI 账号（换 IP 用，可空）</label><select id="f_oci_account" style="width:100%"><option value="">不绑定</option></select></div>
<input type="hidden" id="f_oci_instance">
<input type="hidden" id="f_oci_instance_name">
</div>
<div class="row" style="margin-top:12px">
<label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" id="f_enabled" checked style="width:auto"> 启用</label>
<label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" id="f_auto_rotate" style="width:auto"> 用完自动换 IP</label>
<button class="okbtn" onclick="saveNode()">保存节点</button>
<button class="ghost" onclick="testForm()">测试（不保存）</button>
<button class="ghost" onclick="fetchInstances()">拉取该账号的实例</button>
<button class="ghost" onclick="resetForm()">清空</button>
</div>
<div class="msg" id="formmsg"></div>
<p class="hint">保存后只改配置文件，网关仍用旧配置跑；点下面「应用并重启网关」才生效。停用/删除最后一个启用节点会被拦住（网关至少要 1 个上游）。</p></div>

<div class="card"><div class="row" style="justify-content:space-between">
<button class="okbtn" id="applybtn" onclick="applyCfg()">应用并重启网关</button>
<span class="hint" style="margin:0">重启约 1-2 秒，正在跑的单不受影响（新连接才走新配置）。</span></div>
<div class="msg" id="applymsg"></div></div>

<div class="card"><h2>OCI 账号（换 IP 用，可选）</h2>
<p class="hint" style="margin-top:0">只存在这台机器的 <span class="mono">oci_accounts.json</span>（600 权限），私钥保存后不再回显、不写日志；<b>和 CloudManager 那边完全分开，不会自动读它的数据</b>——下面“导入账号文件”是你自己选一次导出的文件传进来。先加账号、保存，再去节点里选这个账号和实例、打开“用完自动换 IP”。不用的时候不填就行，网关照常跑。</p>
<div id="ocilist"></div>
<div class="grid" style="margin-top:10px">
<div><label>别名（如 A）</label><input type="text" id="o_alias" placeholder="A"></div>
<div><label>区域（如 uk-london-1）</label><input type="text" id="o_region" placeholder="uk-london-1"></div>
<div><label>租户 OCID</label><input type="text" id="o_tenancy" placeholder="ocid1.tenancy.…"></div>
<div><label>用户 OCID</label><input type="text" id="o_user" placeholder="ocid1.user.…"></div>
<div><label>API 密钥指纹</label><input type="text" id="o_fp" placeholder="aa:bb:cc:…（16 组）"></div>
<div class="full"><label>私钥 PEM（-----BEGIN PRIVATE KEY----- …，保存后不再显示）</label><textarea id="o_key" rows="4" style="width:100%;box-sizing:border-box;background:#111827;border:1px solid #4b5563;color:#e5e7eb;border-radius:8px;padding:8px 10px;font-size:13px;font-family:ui-monospace,Menlo,Consolas,monospace" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>
</div>
<div class="row" style="margin-top:12px">
<button class="okbtn" onclick="saveOci()">保存账号</button>
<button class="ghost" onclick="resetOciForm()">清空</button>
</div>
<div class="row" style="margin-top:12px">
<input type="file" id="oci_import_file" accept=".json,application/json" style="display:none">
<button class="ghost" onclick="document.getElementById('oci_import_file').click()">导入账号文件</button>
<span class="hint" style="margin:0">选 CloudManager 桌面版导出的 oci_profiles_backup.json（同格式也行）：同别名跳过不覆盖，缺字段或私钥不是 PEM 的跳过。</span>
</div>
<div class="msg" id="ocimsg"></div></div>

<div class="card"><h2>Cloudflare（换 IP 后自动改域名，可选）</h2>
<p class="hint" style="margin-top:0">Token 只存在这台机器的 <span class="mono">cloudflare.json</span>（600 权限），保存后不再回显。去 Cloudflare 后台 → 我的个人资料 → API 令牌，新建一个令牌，权限要 <b>Zone:DNS:Edit</b> 和 <b>Zone:Zone:Read</b>（“Edit zone DNS”模板就带这两个），区域选你的域名所在的 zone。节点里填了域名后，换 IP 成功后会自动把该域名的 A 记录改成新 IP（没有就新建一条，代理状态和 TTL 保持原样）；没填域名或没配 Token 的节点不受影响。</p>
<div class="row"><input type="password" id="cf_token" placeholder="Cloudflare API Token" style="flex:1;min-width:200px">
<button class="okbtn" onclick="saveCf()">保存 Token</button>
<button class="ghost" onclick="verifyCf()">验证</button>
<span class="mono" id="cfstatus" style="font-size:12px;color:#9ca3af"></span></div>
<div class="msg" id="cfmsg"></div></div>

<div class="card"><h2>用完自动换 IP</h2>
<p class="hint" style="margin-top:0">触发只有两种：① 网关发现某节点用过、且空闲满下面这个分钟数（0 = 不按空闲自动换）；② 一个号跑完后由 AZ1/脚本调精确接口（见 token）。网关自己看不到“账号跑完了”，所以空闲判定是近似的：跑单中途等验证码、等 3DS 的空闲如果比这个值长，换 IP 会等到真正空闲才动手，正在跑的连接不会被断。换 IP 时节点先确认没有在用连接，保留 IP 和网关本机那台直接拒绝。</p>
<div class="row"><label style="display:flex;gap:6px;align-items:center;margin:0">用过后空闲满 <input type="number" id="idle_minutes" min="0" max="120" style="width:70px"> 分钟自动换 IP</label>
<button onclick="saveIdle()">保存</button>
<span class="mono" id="rotatetoken" style="font-size:12px;color:#9ca3af"></span></div>
<div class="msg" id="idlemsg"></div>
<p class="hint">精确触发（AZ1 跑完一个号后调）：<code id="webhookhint"></code></p>
<table><thead><tr><th>时间</th><th>节点</th><th>触发</th><th>旧 IP → 新 IP</th><th>结果</th></tr></thead>
<tbody id="rothist"></tbody></table>
<div class="msg" id="rotmsg"></div></div>

<div class="card"><h2>Session 预览</h2>
<div class="row"><input type="text" id="pv_suffix" placeholder="后缀，如 a1b2c3d4-t-60" style="flex:1;min-width:200px">
<button onclick="preview()">看落到哪个节点</button></div>
<div class="msg" id="pvmsg"></div>
<p class="hint">网关按用户名里 -session-（或 -sid-）后面的部分算 sha256 % 启用节点数；同一个后缀永远落同一台。这里算的和网关是同一规则。</p></div>

<div class="card"><h2>改密码</h2>
<div class="grid">
<div><label>旧密码</label><input type="password" id="pw_old"></div>
<div><label>新密码（≥8 位）</label><input type="password" id="pw_new"></div>
<div><label>确认新密码</label><input type="password" id="pw_new2"></div>
</div>
<div class="row" style="margin-top:12px"><button onclick="changePw()">改密码</button></div>
<div class="msg" id="pwmsg"></div></div>
</div>
<script>
var editing=null;
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function api(path,body){
  return fetch(path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined})
  .then(function(r){if(r.status===401){location.href='/login';throw new Error('未登录');}return r.json();});
}
function msg(id,text,good){var e=document.getElementById(id);e.textContent=text;e.className='msg '+(good?'good':'err');}
var ociAccounts=[];
var rotateInfo={};
function fmtTime(ts){if(!ts)return '-';var d=new Date(ts*1000);return d.toLocaleString();}
function load(){
  api('/api/status').then(function(j){
    if(!j.ok){msg('nodemsg',j.error||'加载失败');return;}
    var st=document.getElementById('status');
    st.innerHTML='<span class="pill '+(j.gateway_active?'ok':'bad')+'">网关 '+(j.gateway_active?'运行中':'未运行')+'</span>'
      +'<span class="pill mut">监听 '+esc(j.listen_port)+'</span>'
      +'<span class="pill mut">节点 '+j.enabled_count+'/'+j.node_count+' 启用</span>'
      +'<span class="pill mut">刷新 '+new Date().toLocaleTimeString()+'</span>';
    document.getElementById('az1line').textContent=j.az1_line;
    document.getElementById('socks5line').textContent=j.socks5_line||'';
    document.getElementById('hy2line').textContent=j.hy2_line||'';
    document.getElementById('hy2row').style.display=j.hy2_line?'':'none';
    document.getElementById('nodecount').textContent=j.enabled_count+'/'+j.node_count+' 启用';
    document.getElementById('dirty').textContent=j.dirty?'配置已改，还没应用到网关。':'';
    document.getElementById('dirty').className='msg err';
    window._nodes=j.nodes;
    renderNodes();
  }).catch(function(e){msg('nodemsg','加载失败: '+e);});
  loadOci();loadRotate();loadCf();
}
function renderNodes(){
  var nodes=window._nodes||[];
  var tb=document.getElementById('nodes');tb.innerHTML='';
  nodes.forEach(function(n){
    var r=rotateInfo[n.name]||{};
    var oci=(n.oci_account?esc((ociAccounts.filter(function(a){return a.id===n.oci_account;})[0]||{}).alias||n.oci_account):'-')
      +(n.oci_instance_name?' / '+esc(n.oci_instance_name):(n.oci_instance?' / 实例已绑':''));
    var tr=document.createElement('tr');
    tr.innerHTML='<td>'+esc(n.name)+'</td><td class="mono">'+esc(n.host)+(n.domain?'<br><span style="color:#9ca3af;font-size:12px">'+esc(n.domain)+'</span>':'')+'</td><td>'+esc(n.port)+'</td><td class="mono">'+esc(n.user||'-')+'</td>'
      +'<td>'+oci+'</td><td>'+(n.auto_rotate?'✅':'—')+'</td>'
      +'<td>'+(r.last_end?fmtTime(r.last_end):'-')+(r.active?'（在用 '+r.active+'）':'')+'</td>'
      +'<td>'+(n.enabled?'✅':'—')+'</td>'
      +'<td><div class="acts"><button class="ghost" onclick="testNode(&quot;'+esc(n.name)+'&quot;)">测试</button>'
      +'<button class="ghost" onclick="rotateNode(&quot;'+esc(n.name)+'&quot;)" '+((n.oci_account&&n.oci_instance)?'':'disabled')+'>换 IP</button>'
      +'<button class="ghost" onclick="editNode(&quot;'+esc(n.name)+'&quot;)">编辑</button>'
      +'<button class="ghost" onclick="toggleNode(&quot;'+esc(n.name)+'&quot;,'+(!n.enabled)+')">'+(n.enabled?"停用":"启用")+'</button>'
      +'<button class="danger" onclick="delNode(&quot;'+esc(n.name)+'&quot;)">删除</button></div></td>';
    tb.appendChild(tr);
  });
}
function loadOci(){
  api('/api/oci/accounts').then(function(j){
    if(!j.ok)return;
    ociAccounts=j.accounts||[];
    var sel=document.getElementById('f_oci_account');
    var cur=sel.value;
    sel.innerHTML='<option value="">不绑定</option>';
    ociAccounts.forEach(function(a){var o=document.createElement('option');o.value=a.id;o.textContent=a.alias+'（'+a.region+'）';sel.appendChild(o);});
    if(cur)sel.value=cur;
    var list=document.getElementById('ocilist');list.innerHTML='';
    ociAccounts.forEach(function(a){
      var d=document.createElement('div');
      d.className='row';d.style.marginBottom='6px';
      d.innerHTML='<span class="pill mut">'+esc(a.alias)+'</span><span class="mono" style="font-size:13px">'+esc(a.region)+' · '+esc(a.fingerprint)+'</span>'
        +'<span style="font-size:12px;color:#9ca3af">私钥 '+(a.has_key?'已保存':'未保存')+'</span>'
        +'<button class="ghost" onclick="testOci(&quot;'+esc(a.id)+'&quot;)">连通测试</button>'
        +'<button class="ghost" onclick="editOci(&quot;'+esc(a.id)+'&quot;)">编辑</button>'
        +'<button class="danger" onclick="delOci(&quot;'+esc(a.id)+'&quot;)">删除</button>';
      list.appendChild(d);
    });
    if(!ociAccounts.length)list.innerHTML='<p class="hint">还没加 OCI 账号。换 IP 功能是可选的，不加也能正常用网关。</p>';
  });
}
function loadRotate(){
  api('/api/rotate/status').then(function(j){
    if(!j.ok)return;
    rotateInfo={};
    (j.nodes||[]).forEach(function(r){rotateInfo[r.name]=r;});
    var im=document.getElementById('idle_minutes');
    if(document.activeElement!==im)im.value=j.idle_minutes;
    document.getElementById('rotatetoken').textContent='精确触发 token：'+j.rotate_token;
    document.getElementById('webhookhint').textContent='POST /api/account_finished {"token":"'+j.rotate_token+'","suffix":"<一号一 IP 的后缀>"}';
    var tb=document.getElementById('rothist');tb.innerHTML='';
    (j.history||[]).forEach(function(h){
      var tr=document.createElement('tr');
      tr.innerHTML='<td>'+esc(h.time)+'</td><td>'+esc(h.node)+'</td><td>'+esc(h.trigger)+'</td><td class="mono">'+esc(h.old_ip||'-')+' → '+esc(h.new_ip||'-')+'</td><td>'+(h.ok?'✅':'❌ '+esc(h.error||''))+(h.dns?'<br><span style="color:#9ca3af;font-size:12px">'+esc(h.dns)+'</span>':'')+'</td>';
      tb.appendChild(tr);
    });
    if(!(j.history||[]).length)tb.innerHTML='<tr><td colspan="5" style="color:#9ca3af">还没有换 IP 记录</td></tr>';
    renderNodes();
  });
}
function loadCf(){
  api('/api/cloudflare/status').then(function(j){
    if(!j.ok)return;
    document.getElementById('cfstatus').textContent=j.configured?'Token 已配置':'Token 未配置';
  });
}
function saveCf(){
  var t=document.getElementById('cf_token').value.trim();
  if(!t){msg('cfmsg','先填 Token');return;}
  api('/api/cloudflare/token',{token:t}).then(function(j){
    if(j.ok){msg('cfmsg','✅ 已保存。Token 只存本机，不再回显。',true);document.getElementById('cf_token').value='';loadCf();}
    else{msg('cfmsg',j.error||'保存失败');}
  }).catch(function(e){msg('cfmsg','请求失败: '+e);});
}
function verifyCf(){
  msg('cfmsg','正在验证 Token …');
  api('/api/cloudflare/verify',{}).then(function(j){
    if(j.ok){msg('cfmsg','✅ Token 有效（状态：'+(j.status||'active')+'）',true);}
    else{msg('cfmsg','❌ '+(j.error||'验证失败'));}
  }).catch(function(e){msg('cfmsg','请求失败: '+e);});
}
var editingOci=null;
function resetOciForm(){editingOci=null;['o_alias','o_region','o_tenancy','o_user','o_fp','o_key'].forEach(function(id){document.getElementById(id).value='';});msg('ocimsg','');}
function saveOci(){
  var a={alias:document.getElementById('o_alias').value.trim(),region:document.getElementById('o_region').value.trim(),
    tenancy:document.getElementById('o_tenancy').value.trim(),user:document.getElementById('o_user').value.trim(),
    fingerprint:document.getElementById('o_fp').value.trim(),private_key:document.getElementById('o_key').value};
  api('/api/oci/accounts',{action:editingOci?'update':'add',id:editingOci,account:a}).then(function(j){
    if(j.ok){msg('ocimsg','✅ 已保存。私钥存在本机，不再回显。',true);resetOciForm();loadOci();}
    else{msg('ocimsg',j.error||'保存失败');}
  }).catch(function(e){msg('ocimsg','请求失败: '+e);});
}
function editOci(id){
  var a=null;ociAccounts.forEach(function(x){if(x.id===id)a=x;});
  if(!a)return;
  editingOci=id;
  document.getElementById('o_alias').value=a.alias;document.getElementById('o_region').value=a.region;
  document.getElementById('o_tenancy').value=a.tenancy;document.getElementById('o_user').value=a.user;
  document.getElementById('o_fp').value=a.fingerprint;document.getElementById('o_key').value='';
  msg('ocimsg','编辑中：私钥留空表示不改（已保存的私钥不会显示）。');
}
function delOci(id){
  if(!confirm('删除这个 OCI 账号？已绑定它的节点会换不了 IP（要重新绑）。'))return;
  api('/api/oci/accounts',{action:'delete',id:id}).then(function(j){if(j.ok){loadOci();load();}else{msg('ocimsg',j.error||'删除失败');}});
}
document.getElementById('oci_import_file').addEventListener('change',function(){
  var f=this.files[0];if(!f)return;this.value='';
  var fd=new FormData();fd.append('file',f);
  msg('ocimsg','正在导入 '+f.name+'…');
  fetch('/api/oci/accounts/import',{method:'POST',body:fd}).then(function(r){return r.json();}).then(function(j){
    if(j.ok){msg('ocimsg','✅ '+j.message,true);loadOci();load();}
    else{msg('ocimsg','❌ '+(j.error||'导入失败'));}
  }).catch(function(e){msg('ocimsg','请求失败: '+e);});
});
function testOci(id){
  msg('ocimsg','正在连 OCI…');
  api('/api/oci/accounts/test',{id:id}).then(function(j){
    if(j.ok){msg('ocimsg','✅ OCI 连通，租户下实例 '+j.count+' 个'+(j.sample&&j.sample.length?'（如 '+j.sample.join('、')+'）':''),true);}
    else{msg('ocimsg','❌ '+j.error);}
  });
}
function fetchInstances(){
  var aid=document.getElementById('f_oci_account').value;
  if(!aid){msg('formmsg','先在“OCI 账号”里选一个账号');return;}
  msg('formmsg','正在拉取实例…');
  api('/api/oci/instances?account_id='+encodeURIComponent(aid)).then(function(j){
    if(!j.ok){msg('formmsg',j.error||'拉取失败');return;}
    if(!j.instances.length){msg('formmsg','该账号下没有实例');return;}
    var names=j.instances.map(function(x,i){return (i+1)+'. '+x.name+'（'+x.state+'）';}).join(String.fromCharCode(10));
    var pick=prompt('选实例（填序号）：'+String.fromCharCode(10)+names);
    var idx=parseInt(pick,10)-1;
    if(isNaN(idx)||idx<0||idx>=j.instances.length)return;
    document.getElementById('f_oci_instance').value=j.instances[idx].id;
    document.getElementById('f_oci_instance_name').value=j.instances[idx].name;
    msg('formmsg','已选 '+j.instances[idx].name+'，保存节点后生效。',true);
  });
}
function rotateNode(name){
  if(!confirm('给 '+name+' 换 IP？旧临时公网 IP 会被删掉、建一个新 IP，节点主机自动改成新 IP，网关会重启一次（约 1-2 秒）。'))return;
  msg('nodemsg','正在给 '+name+' 换 IP（删旧 IP、建新 IP、重启网关）…');
  api('/api/rotate',{name:name}).then(function(j){
    if(j.ok){msg('nodemsg','✅ '+j.msg,true);load();loadRotate();}
    else{msg('nodemsg','❌ 换 IP 失败：'+j.error);}
  }).catch(function(e){msg('nodemsg','请求失败: '+e);});
}
function saveIdle(){
  var v=parseInt(document.getElementById('idle_minutes').value,10);
  api('/api/rotate/settings',{idle_minutes:v}).then(function(j){
    if(j.ok){msg('idlemsg','✅ 已保存：空闲满 '+j.idle_minutes+' 分钟自动换 IP（0=不按空闲自动换）。',true);}
    else{msg('idlemsg',j.error||'保存失败');}
  });
}
function logout(){fetch('/api/logout',{method:'POST'}).then(function(){location.href='/login';});}
function copyLine(id){var t=document.getElementById(id).textContent;
  if(navigator.clipboard){navigator.clipboard.writeText(t);}else{var i=document.createElement('textarea');i.value=t;document.body.appendChild(i);i.select();document.execCommand('copy');i.remove();}}
function resetForm(){editing=null;document.getElementById('formtitle').textContent='添加节点（SOCKS5）';
  ['f_name','f_host','f_domain','f_port','f_user','f_pass','f_oci_instance','f_oci_instance_name'].forEach(function(id){document.getElementById(id).value='';});
  document.getElementById('f_oci_account').value='';
  document.getElementById('f_enabled').checked=true;document.getElementById('f_auto_rotate').checked=false;msg('formmsg','');}
function formNode(){return {name:document.getElementById('f_name').value.trim(),
  host:document.getElementById('f_host').value.trim(),
  domain:document.getElementById('f_domain').value.trim(),
  port:parseInt(document.getElementById('f_port').value,10),
  user:document.getElementById('f_user').value,
  pass:document.getElementById('f_pass').value,
  enabled:document.getElementById('f_enabled').checked,
  oci_account:document.getElementById('f_oci_account').value,
  oci_instance:document.getElementById('f_oci_instance').value.trim(),
  oci_instance_name:document.getElementById('f_oci_instance_name').value.trim(),
  auto_rotate:document.getElementById('f_auto_rotate').checked};}
function saveNode(){
  var n=formNode();
  api('/api/nodes',{action:editing?'update':'add',old_name:editing,node:n}).then(function(j){
    if(j.ok){msg('formmsg','已保存。记得点「应用并重启网关」。',true);resetForm();load();}
    else{msg('formmsg',j.error||'保存失败');}
  }).catch(function(e){msg('formmsg','请求失败: '+e);});
}
function editNode(name){
  api('/api/status').then(function(j){
    var n=null;j.nodes.forEach(function(x){if(x.name===name)n=x;});
    if(!n)return;
    editing=name;document.getElementById('formtitle').textContent='编辑节点：'+name+'（SOCKS5）';
    document.getElementById('f_name').value=n.name;document.getElementById('f_host').value=n.host;
    document.getElementById('f_domain').value=n.domain||'';
    document.getElementById('f_port').value=n.port;document.getElementById('f_user').value=n.user||'';
    document.getElementById('f_pass').value=n.pass||'';document.getElementById('f_enabled').checked=!!n.enabled;
    document.getElementById('f_oci_account').value=n.oci_account||'';
    document.getElementById('f_oci_instance').value=n.oci_instance||'';
    document.getElementById('f_oci_instance_name').value=n.oci_instance_name||'';
    document.getElementById('f_auto_rotate').checked=!!n.auto_rotate;
    window.scrollTo(0,document.getElementById('formtitle').offsetTop-10);
  });
}
function delNode(name){
  if(!confirm('删除节点 '+name+'？'))return;
  api('/api/nodes/delete',{name:name}).then(function(j){
    if(j.ok){msg('nodemsg','已删除。记得点「应用并重启网关」。',true);load();}
    else{msg('nodemsg',j.error||'删除失败');}
  });
}
function toggleNode(name,en){
  api('/api/nodes/toggle',{name:name,enabled:en}).then(function(j){
    if(j.ok){msg('nodemsg',en?'已启用。记得点「应用并重启网关」。':'已停用。记得点「应用并重启网关」。',true);load();}
    else{msg('nodemsg',j.error||'操作失败');}
  });
}
function testNode(name){
  msg('nodemsg','正在测 '+name+' …');
  api('/api/test',{name:name}).then(function(j){
    if(j.ok){msg('nodemsg','✅ '+name+' 出口 IP '+j.ip+'（'+j.ms+'ms）',true);}
    else{msg('nodemsg','❌ '+name+' 不通：'+j.error);}
  }).catch(function(e){msg('nodemsg','请求失败: '+e);});
}
function testForm(){
  var n=formNode();
  msg('formmsg','正在测试（不保存）…');
  api('/api/test',{host:n.host,port:n.port,user:n.user,pass:n.pass}).then(function(j){
    if(j.ok){msg('formmsg','✅ 出口 IP '+j.ip+'（'+j.ms+'ms）',true);}
    else{msg('formmsg','❌ 不通：'+j.error);}
  }).catch(function(e){msg('formmsg','请求失败: '+e);});
}
function applyCfg(){
  var b=document.getElementById('applybtn');b.disabled=true;
  msg('applymsg','正在重启网关…');
  api('/api/apply',{}).then(function(j){
    b.disabled=false;
    if(j.ok){msg('applymsg','✅ 已应用，网关运行中。',true);load();}
    else{msg('applymsg','❌ '+(j.error||'应用失败'));}
  }).catch(function(e){b.disabled=false;msg('applymsg','请求失败: '+e);});
}
function preview(){
  var s=document.getElementById('pv_suffix').value.trim();
  if(!s){msg('pvmsg','先填一个后缀');return;}
  api('/api/preview?suffix='+encodeURIComponent(s)).then(function(j){
    if(j.ok){msg('pvmsg','后缀 '+j.suffix+' → 节点 '+j.node+'（第 '+(j.index+1)+'/'+j.total+' 个）',true);}
    else{msg('pvmsg',j.error||'预览失败');}
  });
}
function changePw(){
  var o=document.getElementById('pw_old').value,n=document.getElementById('pw_new').value,n2=document.getElementById('pw_new2').value;
  if(n!==n2){msg('pwmsg','两次新密码不一致');return;}
  api('/api/password',{old:o,new:n}).then(function(j){
    if(j.ok){msg('pwmsg','✅ 密码已改，下次用新密码登录。',true);
      document.getElementById('pw_old').value='';document.getElementById('pw_new').value='';document.getElementById('pw_new2').value='';}
    else{msg('pwmsg',j.error||'改密码失败');}
  });
}
load();
// 每 30 秒自动刷新一次状态、节点表和换 IP 记录（App 或别处改了配置也能同步显示）。
// 只重绘表格和状态，不动正在填的表单；空闲分钟数那栏正在输入时不覆盖。
setInterval(load,30000);
</script></body></html>"""


# ---------------------------------------------------------------- handler

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # -- helpers
    def _ip(self):
        return self.client_address[0]

    def _authed(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("az1panel="):
                if part[len("az1panel="):] in _sessions:
                    return True
        return False

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html, status=200):
        body = html.replace("__GATEWAY_PUBLIC_IP__", GATEWAY_PUBLIC_IP).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        raw = self.rfile.read(n) if n > 0 else b""
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def _need_auth(self):
        if not self._authed():
            self._send_json({"ok": False, "error": "未登录"}, 401)
            return False
        return True

    # -- routes
    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            if self._authed():
                self._send_html(DASH_HTML)
            else:
                self._send_html(LOGIN_HTML)
            return
        if u.path == "/login":
            self._send_html(LOGIN_HTML)
            return
        if u.path == "/api/status":
            if not self._need_auth():
                return
            with _lock:
                nodes = load_nodes()
                cfg = load_cfg()
            self._send_json({
                "ok": True,
                "gateway_active": gateway_active(),
                "listen_port": cfg.get("listen", {}).get("port", GATEWAY_PORT),
                "node_count": len(nodes),
                "enabled_count": len(enabled_nodes(nodes)),
                "nodes": nodes,
                "az1_line": az1_line(cfg),
                "socks5_line": socks5_line(cfg),
                "hy2_line": hy2_rand_line(),
                "dirty": _dirty[0],
            })
            return
        if u.path == "/api/preview":
            if not self._need_auth():
                return
            q = parse_qs(u.query)
            suffix = (q.get("suffix") or [""])[0]
            if not suffix:
                self._send_json({"ok": False, "error": "后缀不能为空"})
                return
            name, idx, total = preview_node(suffix)
            if name is None:
                self._send_json({"ok": False, "error": "没有启用的节点"})
                return
            self._send_json({"ok": True, "suffix": suffix, "node": name,
                             "index": idx, "total": total})
            return
        if u.path == "/api/oci/accounts":
            if not self._need_auth():
                return
            self._send_json({"ok": True,
                             "accounts": [masked_account(a)
                                          for a in load_oci_accounts()]})
            return
        if u.path == "/api/oci/instances":
            if not self._need_auth():
                return
            q = parse_qs(u.query)
            account_id = (q.get("account_id") or [""])[0]
            account = get_oci_account(account_id)
            if account is None:
                self._send_json({"ok": False, "error": "找不到该 OCI 账号"})
                return
            if OciClient is None:
                self._send_json({"ok": False, "error": "服务器上缺少 oci_client.py"})
                return
            try:
                client = OciClient(account)
                insts = client.list_instances(account["tenancy"])
            except OciError as e:
                self._send_json({"ok": False, "error": str(e)})
                return
            out = []
            for inst in insts:
                out.append({"id": inst.get("id", ""),
                            "name": inst.get("displayName", ""),
                            "state": inst.get("lifecycleState", ""),
                            "region": account["region"]})
            self._send_json({"ok": True, "instances": out})
            return
        if u.path == "/api/rotate/status":
            if not self._need_auth():
                return
            usage = load_usage()
            state = load_rotate_state()
            cfg = load_rotate_config()
            nodes = load_nodes()
            accounts = {a.get("id"): a.get("alias")
                        for a in load_oci_accounts()}
            rows = []
            for n in nodes:
                name = n.get("name")
                u = usage.get(name, {})
                ns = state.get("nodes", {}).get(name, {})
                rows.append({
                    "name": name, "host": n.get("host"),
                    "oci_account": accounts.get(n.get("oci_account"), ""),
                    "oci_instance_name": n.get("oci_instance_name", ""),
                    "auto_rotate": bool(n.get("auto_rotate", False)),
                    "active": int(u.get("active", 0)),
                    "total": int(u.get("total", 0)),
                    "last_start": u.get("last_start") or 0,
                    "last_end": u.get("last_end") or 0,
                    "last_suffix": u.get("last_suffix", ""),
                    "last_rotated_at": ns.get("last_rotated_at") or 0,
                    "last_old_ip": ns.get("last_old_ip", ""),
                    "last_new_ip": ns.get("last_new_ip", ""),
                })
            self._send_json({"ok": True, "idle_minutes": int(cfg.get("idle_minutes") or 0),
                             "rotate_token": get_rotate_token(),
                             "nodes": rows,
                             "history": state.get("history", [])[:20]})
            return
        if u.path == "/api/cloudflare/status":
            if not self._need_auth():
                return
            self._send_json({"ok": True, "configured": bool(load_cf_token())})
            return
        self._send_json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/api/login":
            ip = self._ip()
            rec = _fail.get(ip, [0, 0])
            if rec[1] > time.time():
                self._send_json({"ok": False, "error": "失败次数太多，稍后再试"}, 429)
                return
            try:
                body = self._read_json()
            except Exception:
                self._send_json({"ok": False, "error": "请求体不是 JSON"}, 400)
                return
            pw = str(body.get("password", ""))
            try:
                real = load_panel_password()
            except Exception:
                self._send_json({"ok": False, "error": "面板密码未配置"}, 500)
                return
            if hmac.compare_digest(pw, real):
                _fail.pop(ip, None)
                tok = secrets.token_hex(16)
                _sessions.add(tok)
                body_bytes = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Set-Cookie", "az1panel=%s; Path=/; HttpOnly" % tok)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)
            else:
                rec[0] += 1
                if rec[0] >= 5:
                    rec[1] = time.time() + 300
                    rec[0] = 0
                _fail[ip] = rec
                self._send_json({"ok": False, "error": "密码不对"}, 401)
            return
        if u.path == "/api/logout":
            cookie = self.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("az1panel="):
                    _sessions.discard(part[len("az1panel="):])
            self._send_json({"ok": True})
            return
        if u.path == "/api/account_finished":
            # Precise "one account finished" trigger, for AZ1 / a script
            # to call when a run ends. Token auth (shown in the panel),
            # not the login cookie: AZ1 runs on another machine.
            # Body: {"token": "...", "suffix": "a1b2…"} or {"node": "…"}.
            try:
                body = self._read_json()
            except Exception:
                self._send_json({"ok": False, "error": "请求体不是 JSON"}, 400)
                return
            if str(body.get("token", "")) != get_rotate_token():
                self._send_json({"ok": False, "error": "token 不对"}, 403)
                return
            target_name = str(body.get("node", "")).strip()
            if not target_name:
                suffix = str(body.get("suffix", "")).strip()
                if suffix:
                    name, _idx, _total = preview_node(suffix)
                    target_name = name or ""
            if not target_name:
                self._send_json({"ok": False, "error": "要给 node 或 suffix"})
                return
            nodes = load_nodes()
            node = None
            for n in nodes:
                if n.get("name") == target_name:
                    node = n
                    break
            if node is None:
                self._send_json({"ok": False, "error": "找不到该节点"})
                return
            if not node.get("auto_rotate"):
                self._send_json({"ok": False,
                                 "error": "该节点没开“用完自动换 IP”"})
                return
            usage = load_usage().get(target_name, {})
            if int(usage.get("active", 0)) > 0:
                self._send_json({"ok": False,
                                 "error": "该节点现在还有连接在用，稍后再报"})
                return

            def _run():
                rotate_node_ip(node, "account_finished")

            threading.Thread(target=_run, daemon=True).start()
            self._send_json({"ok": True, "node": target_name,
                             "msg": "已开始换 IP，稍后在面板里看记录"})
            return
        if not self._need_auth():
            return
        if u.path == "/api/oci/accounts/import":
            # Import a CloudManager desktop export file
            # (oci_profiles_backup.json) the user picks by hand.
            # Multipart file upload; JSON body accepted as fallback.
            # Login cookie required (checked above); nothing is read
            # from CloudManager live — only this one file the user
            # chose. Key material is never logged or echoed back.
            try:
                ctype = self.headers.get("Content-Type") or ""
                data = None
                if "multipart/form-data" in ctype:
                    m = re.search(r"boundary=([^;]+)", ctype)
                    if not m:
                        self._send_json({"ok": False,
                                         "error": "上传缺少 boundary"}, 400)
                        return
                    boundary = m.group(1).strip().strip('"').encode()
                    n = int(self.headers.get("Content-Length") or 0)
                    if n <= 0 or n > 5 * 1024 * 1024 + 65536:
                        self._send_json({"ok": False,
                                         "error": "导入文件过大（超过 5 MB）"},
                                        400)
                        return
                    raw = self.rfile.read(n)
                    file_bytes = None
                    for part in raw.split(b"--" + boundary):
                        head, sep, body = part.partition(b"\r\n\r\n")
                        if not sep or b'name="file"' not in head:
                            continue
                        file_bytes = body[:-2] if body.endswith(b"\r\n") \
                            else body
                        break
                    if file_bytes is None:
                        self._send_json({"ok": False,
                                         "error": "没找到上传的文件"}, 400)
                        return
                    data = json.loads(file_bytes.decode("utf-8"))
                else:
                    data = self._read_json()
                with _lock:
                    imported, skipped, invalid = import_oci_profiles(data)
                msg = "成功导入 %d 个账号" % len(imported)
                if skipped:
                    msg += "，跳过已存在 %d 个（%s）" % (
                        len(skipped), "、".join(skipped))
                if invalid:
                    msg += "，无效未导入 %d 个（%s）" % (
                        len(invalid), "、".join(invalid))
                self._send_json({"ok": True, "imported": imported,
                                 "skipped_existing": skipped,
                                 "invalid": invalid, "message": msg})
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json({"ok": False,
                                 "error": "导入文件不是有效的 JSON，"
                                 "请选择 CloudManager 导出的 .json 文件"},
                                400)
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            except Exception as e:
                self._send_json({"ok": False, "error": "导入失败: %s" % e},
                                500)
            return
        try:
            body = self._read_json()
        except Exception:
            self._send_json({"ok": False, "error": "请求体不是 JSON"}, 400)
            return

        if u.path == "/api/nodes":
            action = body.get("action")
            node = body.get("node") or {}
            ok, err = validate_node(node)
            if not ok:
                self._send_json({"ok": False, "error": err})
                return
            with _lock:
                nodes = load_nodes()
                names = [n.get("name") for n in nodes]
                if action == "add":
                    if node["name"] in names:
                        self._send_json({"ok": False, "error": "已有同名节点"})
                        return
                    nodes.append(node)
                elif action == "update":
                    old = body.get("old_name")
                    if old not in names:
                        self._send_json({"ok": False, "error": "找不到原节点"})
                        return
                    if node["name"] != old and node["name"] in names:
                        self._send_json({"ok": False, "error": "新名称已被占用"})
                        return
                    for i, n in enumerate(nodes):
                        if n.get("name") == old:
                            nodes[i] = node
                            break
                else:
                    self._send_json({"ok": False, "error": "未知操作"})
                    return
                save_nodes(nodes)
                _dirty[0] = True
            self._send_json({"ok": True})
            return

        if u.path == "/api/nodes/delete":
            name = str(body.get("name", ""))
            with _lock:
                nodes = load_nodes()
                rest = [n for n in nodes if n.get("name") != name]
                if len(rest) == len(nodes):
                    self._send_json({"ok": False, "error": "找不到该节点"})
                    return
                if len(enabled_nodes(rest)) == 0:
                    self._send_json({"ok": False, "error": "不能删最后一个启用节点"})
                    return
                save_nodes(rest)
                _dirty[0] = True
            self._send_json({"ok": True})
            return

        if u.path == "/api/nodes/toggle":
            name = str(body.get("name", ""))
            en = bool(body.get("enabled", True))
            with _lock:
                nodes = load_nodes()
                hit = False
                for n in nodes:
                    if n.get("name") == name:
                        n["enabled"] = en
                        hit = True
                if not hit:
                    self._send_json({"ok": False, "error": "找不到该节点"})
                    return
                if not en and len(enabled_nodes(nodes)) == 0:
                    self._send_json({"ok": False, "error": "不能停用最后一个启用节点"})
                    return
                save_nodes(nodes)
                _dirty[0] = True
            self._send_json({"ok": True})
            return

        if u.path == "/api/test":
            if body.get("name"):
                with _lock:
                    nodes = load_nodes()
                node = None
                for n in nodes:
                    if n.get("name") == body.get("name"):
                        node = n
                        break
                if node is None:
                    self._send_json({"ok": False, "error": "找不到该节点"})
                    return
                ok, ip, ms = test_node(node.get("host"), node.get("port"),
                                      node.get("user") or "", node.get("pass") or "")
            else:
                host = str(body.get("host", "")).strip()
                try:
                    port = int(body.get("port"))
                except Exception:
                    self._send_json({"ok": False, "error": "端口必须是数字"})
                    return
                if not host or not 1 <= port <= 65535:
                    self._send_json({"ok": False, "error": "主机/端口不对"})
                    return
                ok, ip, ms = test_node(host, port,
                                      str(body.get("user") or ""),
                                      str(body.get("pass") or ""))
            if ok:
                self._send_json({"ok": True, "ip": ip, "ms": ms})
            else:
                self._send_json({"ok": False, "error": ip, "ms": ms})
            return

        if u.path == "/api/oci/accounts":
            action = body.get("action")
            if action == "delete":
                account_id = str(body.get("id", ""))
                with _lock:
                    accounts = [a for a in load_oci_accounts()
                                if a.get("id") != account_id]
                    save_oci_accounts(accounts)
                self._send_json({"ok": True})
                return
            account = body.get("account") or {}
            if action == "add":
                ok, err = validate_oci_account(account)
                if not ok:
                    self._send_json({"ok": False, "error": err})
                    return
                if not account.get("private_key"):
                    self._send_json({"ok": False, "error": "私钥不能为空"})
                    return
                account["id"] = secrets.token_hex(8)
                account["created_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                with _lock:
                    accounts = load_oci_accounts()
                    if any(a.get("alias") == account["alias"] for a in accounts):
                        self._send_json({"ok": False, "error": "已有同别名的账号"})
                        return
                    accounts.append(account)
                    save_oci_accounts(accounts)
                self._send_json({"ok": True, "id": account["id"]})
                return
            if action == "update":
                account_id = str(body.get("id", ""))
                with _lock:
                    accounts = load_oci_accounts()
                    hit = None
                    for a in accounts:
                        if a.get("id") == account_id:
                            hit = a
                            break
                    if hit is None:
                        self._send_json({"ok": False, "error": "找不到该账号"})
                        return
                    if not str(account.get("private_key", "")).strip():
                        account["private_key"] = hit.get("private_key", "")
                    ok, err = validate_oci_account(account)
                    if not ok:
                        self._send_json({"ok": False, "error": err})
                        return
                    account["id"] = account_id
                    account["created_at"] = hit.get("created_at", "")
                    for i, a in enumerate(accounts):
                        if a.get("id") == account_id:
                            accounts[i] = account
                            break
                    save_oci_accounts(accounts)
                self._send_json({"ok": True})
                return
            self._send_json({"ok": False, "error": "未知操作"})
            return

        if u.path == "/api/oci/accounts/test":
            account_id = str(body.get("id", ""))
            account = get_oci_account(account_id)
            if account is None:
                self._send_json({"ok": False, "error": "找不到该 OCI 账号"})
                return
            if OciClient is None:
                self._send_json({"ok": False, "error": "服务器上缺少 oci_client.py"})
                return
            try:
                client = OciClient(account)
                insts = client.list_instances(account["tenancy"], limit=5)
            except OciError as e:
                self._send_json({"ok": False, "error": str(e)})
                return
            self._send_json({"ok": True, "count": len(insts),
                             "sample": [i.get("displayName", "")
                                        for i in insts[:5]]})
            return

        if u.path == "/api/cloudflare/token":
            token = str(body.get("token", "")).strip()
            if not token:
                self._send_json({"ok": False, "error": "Token 不能为空"})
                return
            with _lock:
                save_cf_token(token)
            self._send_json({"ok": True})
            return

        if u.path == "/api/cloudflare/verify":
            if CloudflareClient is None:
                self._send_json({"ok": False, "error": "服务器上缺少 cloudflare.py"})
                return
            token = load_cf_token()
            if not token:
                self._send_json({"ok": False, "error": "先填 Token 再验证"})
                return
            try:
                st = CloudflareClient(token).verify_token()
                self._send_json({"ok": True, "status": st})
            except CfError as e:
                self._send_json({"ok": False, "error": str(e)})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)})
            return

        if u.path == "/api/rotate":
            name = str(body.get("name", ""))
            with _lock:
                nodes = load_nodes()
            node = None
            for n in nodes:
                if n.get("name") == name:
                    node = n
                    break
            if node is None:
                self._send_json({"ok": False, "error": "找不到该节点"})
                return
            ok, new_ip, msg = rotate_node_ip(node, "manual")
            if ok:
                self._send_json({"ok": True, "new_ip": new_ip, "msg": msg})
            else:
                self._send_json({"ok": False, "error": msg})
            return

        if u.path == "/api/rotate/settings":
            try:
                idle = int(body.get("idle_minutes", 10))
            except Exception:
                self._send_json({"ok": False, "error": "空闲分钟数必须是数字"})
                return
            if not 0 <= idle <= 120:
                self._send_json({"ok": False, "error": "空闲分钟数范围 0-120（0=只手动/精确触发，不自动）"})
                return
            cfg = load_rotate_config()
            cfg["idle_minutes"] = idle
            with _lock:
                save_rotate_config(cfg)
            self._send_json({"ok": True, "idle_minutes": idle})
            return

        if u.path == "/api/apply":
            with _lock:
                nodes = load_nodes()
                if len(enabled_nodes(nodes)) == 0:
                    self._send_json({"ok": False, "error": "没有启用的节点，无法应用"})
                    return
            try:
                subprocess.run(["systemctl", "restart", GATEWAY_SERVICE],
                               capture_output=True, timeout=30)
            except Exception as e:
                self._send_json({"ok": False, "error": "重启失败: %s" % e})
                return
            time.sleep(1)
            active = gateway_active()
            if active:
                _dirty[0] = False
                self._send_json({"ok": True, "gateway_active": True})
            else:
                self._send_json({"ok": False, "error": "网关重启后未运行，看 journalctl -u az1-gateway"})
            return

        if u.path == "/api/password":
            old = str(body.get("old", ""))
            new = str(body.get("new", ""))
            if len(new) < 8:
                self._send_json({"ok": False, "error": "新密码至少 8 位"})
                return
            try:
                real = load_panel_password()
            except Exception:
                self._send_json({"ok": False, "error": "面板密码未配置"}, 500)
                return
            if not hmac.compare_digest(old, real):
                self._send_json({"ok": False, "error": "旧密码不对"})
                return
            with _lock:
                save_panel_password(new)
            _sessions.clear()
            self._send_json({"ok": True})
            return

        self._send_json({"ok": False, "error": "not found"}, 404)


def main():
    if not os.path.exists(PANEL_FILE):
        print("panel.json missing: %s" % PANEL_FILE, file=sys.stderr)
        sys.exit(2)
    if not os.path.exists(UPSTREAMS_FILE):
        print("upstreams.json missing: %s" % UPSTREAMS_FILE, file=sys.stderr)
        sys.exit(2)
    start_watcher()
    srv = ThreadingHTTPServer(("0.0.0.0", 15973), Handler)
    print("az1-panel listening on 0.0.0.0:15973", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
