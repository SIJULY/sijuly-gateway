#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AdsPower窗口管理器（小龙女她爸专用）

解决的问题：AdsPower 里只加一个代理，打开窗口时随机取 4 个节点 IP 之一、
打开后全程固定 —— 一个静态代理条目做不到（同一个账号所有窗口必然同一出口，
随机口又是每条连接随机、窗口里一刷新就可能变）。

做法：打开窗口之前调 AdsPower 本地接口，先给环境随机分一个固定后缀
（br1-br4），再启动环境。窗口内全程固定；关掉重开会重新随机。
已开窗口占用的节点会自动避开（4 台全占了就随机撞一个）。
AdsPower 没开时自动拉起 /Applications/AdsPower Global.app，等接口通了
再继续（最多等 90 秒），不用先手动开客户端。

用法：
  桌面 App（~/Desktop/AdsPower窗口管理器.app）：双击出一个窗口，所有参数一页选完
      （窗口数默认 1、出口 IP、操作系统、Chrome 版本、浏览器内核、分辨率、
      语言、时区、硬件并发、设备内存，默认全随机/跟随），点【打开浏览器】。
  终端交互（打开已有环境）：python3 adspower-random-open.py
      列出环境后输入编号，多个用空格隔开（比如 1 2 3 4），q 退出。
  新建 N 个窗口并打开：
      python3 adspower-random-open.py --new N [--node br1|br2|br3|br4|random]
          [--os mac|pc|random] [--chrome <版本>|random] [--screen <宽_高>|random]
          [--kernel <主版本>|random|default] [--lang en-GB|en-US|zh-CN|random]
          [--tz <IANA 时区>|random] [--hw 4|6|8|12|16|random] [--mem 4|8|16|32|random]
      （一次最多 10 个；--node 固定后 N 个窗口共用这个 IP）
  桌面 App 内部接口：
      python3 adspower-random-open.py --list            # 输出 环境名|user_id|后缀|RUNNING
      python3 adspower-random-open.py --open <id> ...   # 打开指定环境（不问问题）
      python3 adspower-random-open.py --stop <id>       # 关闭正在运行的环境
      python3 adspower-random-open.py --delete <id>     # 删除环境（只删已关闭的，运行中拒绝）
      python3 adspower-random-open.py --panel-rotate <节点名>  # 面板换 IP（要面板登录密码，同步等结果）
      python3 adspower-random-open.py --panel-status         # 面板节点名|当前IP
      密码拿不到时 --new/--open 打印 NEED_PASSWORD 并 exit 2；
      面板密码拿不到时 --panel-* 打印 NEED_PANEL_PASSWORD 并 exit 2。

前置条件：AdsPower 客户端开着，本地 API 开着（http://127.0.0.1:50325）。
安全校验目前是关的，不用 API Key；以后开了就把 Key 填进环境变量 ADS_API_KEY。

网关密码：优先用环境当前代理里已存的密码（环境原来就配了网关线）；
其次读环境变量 ADS_GW_PASS；再读家目录 ~/.adspower-random-gwpass（600 权限）；
交互模式拿不到就问你要一次并存起来。脚本里不写密码、不写 API Key。

指纹生成：融合了用户提供的 browser_utils.py（按国家代码生成真实浏览器指纹）。
合并进来的部分：GB 的 OS 池（Windows + macOS）、Chrome 版本池、按 OS 分的
分辨率池、硬件并发数 / 设备内存池、GB 语言。
没合并的部分：sec-ch-ua 请求头、canvas/webgl/audio 哈希、视口/像素比 ——
这些不是 AdsPower fingerprint_config 的字段，AdsPower 自己生成；
异步真实浏览器取 metadata（Playwright + utils.real_fingerprint）是 AWS 注册
专用的，这里用不上，依赖也不存在。
注意：CHROME_VERSIONS 已更新到 158（2026-12-04 最新稳定版 158.0.8127.108），
随机池为 143-158；用户文件里的 129-138 已太旧，不再用。内核与 UA 的大版本
保持一致（rand_fingerprint 先定内核、UA 跟着走），避免内核 158 + UA 135
这种一眼就能看出来的不一致；Safari/537.36 是所有桌面 Chrome UA 里都有的
固定后缀，不是 Safari 浏览器，不用管。

指纹字段说明（按 AdsPower Local API 文档 fingerprint_config）：
  * 浏览器内核：browser_kernel_config {version, type}，version 是主版本号
    （如 158、134），须是客户端里已下载的版本，否则新建失败，改回默认即可。
    内核版本和 UA 里的 Chrome 版本可以不一样（实测窗口就是内核 158 + UA 134）。
  * 语言：language 只有 language_switch=0 时才生效；跟随 IP 时 language_switch=1。
  * 时区：automatic_timezone=1 跟随 IP；指定时区时 automatic_timezone=0。
  * 分辨率：手动指定时不限制操作系统（Mac 下也能选任意分辨率），只在随机
    抽取时按操作系统分池；格式 宽_高。
  * 语言默认 en-GB、时区默认跟随 IP：出口是英国，配 en-GB 和伦敦时区才对得上。
新建环境时 create 后再 update 一次把指纹压实（否则 ostype 不生效），
代理有时写不进去，再写一次并读回校验（照 AZ1 ads_client.py 的实测写法）。

后缀 -> 节点 -> 出口 IP（示例地址，203.0.113.x 是文档保留段；
节点换过 IP 后以窗口里 api.ipify.org 为准，节点名不会变）：
  br1 -> 伦敦3-ARM-2 -> 203.0.113.12
  br2 -> 伦敦3-ARM-1 -> 203.0.113.11
  br3 -> 伦敦3-ARM-3 -> 203.0.113.13
  br4 -> 伦敦3-ARM-4 -> 203.0.113.14
"""
import getpass
import json
import os
import random
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

BASE = "http://127.0.0.1:50325"
API_KEY = os.environ.get("ADS_API_KEY", "").strip()
ADS_GW_PASS = os.environ.get("ADS_GW_PASS", "").strip()
# 网关地址（改成你自己的网关 IP:端口；环境变量优先）
# 默认值是文档保留段 203.0.113.x，只是占位，不能真连。
GW_HOST = os.environ.get("AZ1_GW_HOST", "203.0.113.1")
GW_PORT = os.environ.get("AZ1_GW_PORT", "15971")
NODES = {
    "br1": ("伦敦3-ARM-2", "203.0.113.12"),
    "br2": ("伦敦3-ARM-1", "203.0.113.11"),
    "br3": ("伦敦3-ARM-3", "203.0.113.13"),
    "br4": ("伦敦3-ARM-4", "203.0.113.14"),
}
# 网关密码存家目录固定位置：打包成 App 后 opener 在临时目录里跑，放脚本旁边会丢
PASS_FILE = os.path.expanduser("~/.adspower-random-gwpass")

# AZ1 网关面板（App 里“更换 IP”调它；登录是明文 HTTP，和浏览器里登录面板一样）
# 改成你自己的面板地址；环境变量优先
PANEL_BASE = os.environ.get("AZ1_PANEL_URL", "http://203.0.113.1:15973").rstrip("/")
PANEL_PASS_FILE = os.path.expanduser("~/.adspower-random-panelpass")
# 面板上换过 IP 后，GUI/ opener 把新 IP 写进这个文件；下次启动读出来覆盖 NODES 表，
# 免得印出来的 IP 还是旧的（路由走 br 后缀，不受影响）。
NODE_IPS_FILE = os.path.expanduser("~/.adspower-random-nodes.json")


def _load_node_ip_overrides():
    try:
        with open(NODE_IPS_FILE, encoding="utf-8") as f:
            over = json.load(f)
    except Exception:
        return
    if not isinstance(over, dict):
        return
    by_name = {v[0]: k for k, v in NODES.items()}
    for name, ip in over.items():
        suf = by_name.get(str(name))
        if suf and str(ip):
            NODES[suf] = (NODES[suf][0], str(ip))


_load_node_ip_overrides()

# --- 指纹生成（融合自 browser_utils.py，GB）---
OS_CONFIGS_GB = [
    ("Windows NT 10.0; Win64; x64", "Windows"),
    ("Macintosh; Intel Mac OS X 10_15_7", "macOS"),
]
CHROME_VERSIONS = ["158.0.8127.108"] + [f"{v}.0.0.0" for v in range(157, 142, -1)]
# 客户端当前内核大版本（2026-12-04 实测窗口内核 158）；内核跟随客户端时
# UA 默认就用这个大版本，两边才对得上。客户端升级内核后这里也要跟着改。
CLIENT_KERNEL_MAJOR = "158"
# 各大版本对应的真实完整 UA 版本（只给最新版写全号，其余用 X.0.0.0）
UA_VERSIONS = {"158": "158.0.8127.108"}
SCREEN_POOLS = {
    "Windows": [(1920, 1080), (1366, 768), (1536, 864), (1440, 900), (2560, 1440)],
    "macOS": [(1920, 1080), (2560, 1440), (2880, 1800), (1440, 900)],
}
HARDWARE_CONCURRENCY = ["4", "6", "8", "12", "16"]
DEVICE_MEMORY = ["4", "8", "16", "32"]
KERNEL_POOL = ["158", "138", "136", "134", "132", "130"]
LANG_MAP = {
    "en-GB": ["en-GB", "en"],
    "en-US": ["en-US", "en"],
    "zh-CN": ["zh-CN", "zh", "en-US", "en"],
}
TZ_CHOICES = ["Europe/London", "Asia/Shanghai", "America/New_York", "America/Los_Angeles"]
_LIMIT_KEYS = ("exceeds the limit", "exceed the limit", "limit of",
               "please delete some", "reach the limit", "reached the limit",
               "maximum number", "max number", "too many accounts",
               "超过上限", "超过限制", "数量上限", "上限为", "环境数")

_last = [0.0]


def limit_hit(msg):
    s = str(msg or "").lower()
    return any(k in s for k in _LIMIT_KEYS)


def rand_fingerprint(os_choice="random", chrome="random", screen="random",
                     kernel="default", lang="random", tz="random",
                     hw="random", mem="random"):
    """按 browser_utils.py 的路子抽一套指纹（GB），再映射成 AdsPower 的
    fingerprint_config 字段。参数都能手动指定，默认全随机/跟随。
    os_choice: "mac" / "pc" / "random"；chrome: 具体版本 / "random"；
    screen: "宽_高" / "random"（手动指定时不限操作系统）；
    kernel: 主版本号 / "random" / "default"（跟随客户端）；
    lang: en-GB / en-US / zh-CN / "random"；tz: IANA 时区 / "random"；
    hw: 核数 / "random"；mem: 内存 GB / "random"。"""
    rnd = random.SystemRandom()
    if os_choice == "mac":
        os_string, os_name = OS_CONFIGS_GB[1]
    elif os_choice == "pc":
        os_string, os_name = OS_CONFIGS_GB[0]
    else:
        os_string, os_name = rnd.choice(OS_CONFIGS_GB)
    # 内核与 UA 的 Chrome 大版本保持一致：先定内核，再让没指定的 UA 跟着
    # 内核走（以前默认开出来的窗口是内核 158 + UA 135，一眼就能看出不对）。
    # kernel: "default" 跟随客户端 / "random" 从池子里抽 / 指定版本。
    # chrome: "random" 跟内核走 / 指定版本（明确指定的优先，内核能跟就跟）。
    chrome_major = None if chrome == "random" else chrome.split(".")[0]
    if kernel == "random":
        if chrome_major and chrome_major in KERNEL_POOL:
            kernel = chrome_major
        else:
            kernel = rnd.choice(KERNEL_POOL)
    kernel_major = CLIENT_KERNEL_MAJOR if kernel == "default" else kernel
    if chrome == "random":
        chrome = UA_VERSIONS.get(kernel_major, f"{kernel_major}.0.0.0")
    elif kernel == "default" and chrome_major in KERNEL_POOL:
        kernel = chrome_major  # UA 已指定，让内核跟着 UA 走
        kernel_major = chrome_major
    cv = chrome
    ua = (f"Mozilla/5.0 ({os_string}) AppleWebKit/537.36 "
          f"(KHTML, like Gecko) Chrome/{cv} Safari/537.36")
    # ostype / os_version 映射照 AZ1 ads_client.py 的写法
    if os_name == "macOS":
        ostype, os_version = "mac", "12"   # 10_15_7 -> 12
    else:
        ostype, os_version = "pc", "10"
    if screen != "random":
        try:
            w, h = screen.split("_")
            int(w), int(h)
            res = f"{w}_{h}"
        except Exception:
            w, h = rnd.choice(SCREEN_POOLS[os_name])
            res = f"{w}_{h}"
    else:
        w, h = rnd.choice(SCREEN_POOLS[os_name])
        res = f"{w}_{h}"
    fp = {
        "ostype": ostype,
        "os_version": os_version,
        "ua": ua,
        "screen_resolution": res,
        "webrtc": "disabled",
        "location": "allow",
        "location_switch": "1",
        "canvas": "1",
        "webgl_image": "1",
        "audio": "1",
        "fonts": ["all"],
        "hardware_concurrency": hw if hw != "random" else rnd.choice(HARDWARE_CONCURRENCY),
        "device_memory": mem if mem != "random" else rnd.choice(DEVICE_MEMORY),
    }
    if lang != "random" and lang in LANG_MAP:
        fp["language_switch"] = "0"
        fp["language"] = LANG_MAP[lang]
    else:
        fp["language_switch"] = "1"   # 跟随 IP 所在国家
        fp["language"] = ["en-GB", "en"]
    if tz != "random" and tz in TZ_CHOICES:
        fp["automatic_timezone"] = "0"
        fp["timezone"] = tz
    else:
        fp["automatic_timezone"] = "1"   # 跟随出口 IP
        fp["timezone"] = "auto"
    if kernel != "default":
        fp["browser_kernel_config"] = {"version": kernel, "type": "chrome"}
    return fp


# AdsPower 客户端在 Mac 上的位置（App 没开时自动拉起用；2026-12-04 在他 Mac 上核实过）
ADSPOWER_APP = "/Applications/AdsPower Global.app"
_ADS_AUTOSTARTED = [False]  # 本进程里只自动拉起一次


def _ads_api_up(timeout=5):
    """探一下本地 API 通不通（调个轻接口，超时短）。回了 HTTP 状态码
    （哪怕是 401）也算通——说明客户端在跑；只有连不上才算没开。"""
    try:
        r = urllib.request.Request(BASE + "/api/v1/browser/active")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(r, timeout=timeout) as resp:
            resp.read()
        return True
    except urllib.error.HTTPError:
        return True
    except Exception:
        return False


def ensure_adspower():
    """本地 API 不通时，把 AdsPower 客户端拉起来并等它就绪。
    返回 True 表示 API 通了，False 表示拉不起来（调用方照旧报错）。"""
    if _ads_api_up():
        return True
    if _ADS_AUTOSTARTED[0]:
        return False
    _ADS_AUTOSTARTED[0] = True
    try:
        r = subprocess.run(["open", ADSPOWER_APP],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        print(f"拉起 AdsPower 失败：{e}", flush=True)
        return False
    if r.returncode != 0:
        print("没找到 /Applications/AdsPower Global.app，手动打开 AdsPower 再试",
              flush=True)
        return False
    print("AdsPower 没开，正在帮你拉起来…", flush=True)
    for _ in range(45):  # 最多等约 90 秒
        time.sleep(2)
        if _ads_api_up():
            return True
    print("AdsPower 拉起来了但接口一直没通（超过 90 秒），手动打开 AdsPower 再试",
          flush=True)
    return False


def req(path, body=None, timeout=30):
    """调 AdsPower 本地接口。照 AZ1 里 ads_client 的经验：请求之间至少隔 1.05 秒，
    否则回 "Too many request per second"；遇限速退避重试。"""
    last_err = ""
    for attempt in range(6):
        dt = time.time() - _last[0]
        if dt < 1.05:
            time.sleep(1.05 - dt)
        _last[0] = time.time()
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if API_KEY:
            headers["Authorization"] = "Bearer " + API_KEY
        r = urllib.request.Request(BASE + path, data=data, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(r, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            try:
                raw = e.read().decode("utf-8", "replace")
            except Exception:
                raw = ""
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
            if "ConnectionRefused" in type(e).__name__ or "URLError" in type(e).__name__:
                # 客户端没开：拉起一次再重试（本进程里只拉一次，拉不起来照旧报错）
                if ensure_adspower():
                    continue
                if attempt >= 1:
                    break
                time.sleep(0.6)
                continue
            time.sleep(2 + attempt)
            continue
        try:
            d = json.loads(raw)
        except Exception:
            last_err = f"回的不是 JSON：{raw[:120]}"
            time.sleep(2 + attempt)
            continue
        msg = str(d.get("msg", ""))
        if "Too many request" in msg or "too many" in msg.lower():
            time.sleep(1.5 + attempt)
            continue
        if d.get("code") not in (0, "0", None):
            raise RuntimeError(f"{path} -> code={d.get('code')} msg={msg}")
        return d
    raise RuntimeError(f"{path} 请求失败：{last_err}")


def list_profiles():
    out = []
    for page in range(1, 21):
        d = req(f"/api/v1/user/list?page={page}&page_size=100")
        lst = (d.get("data") or {}).get("list") or []
        if not lst:
            break
        out.extend(lst)
        if len(lst) < 100:
            break
    return out


def active_user_ids():
    """正在运行的环境 user_id 集合；查不到返回 None（调用方按未知处理）。"""
    try:
        d = req("/api/v1/browser/active", timeout=30)
        data = d.get("data") or {}
        lst = data.get("list") or []
        return {str(b.get("user_id")) for b in lst if b.get("user_id")}
    except Exception:
        return None


def suffix_of(proxy_cfg):
    u = ((proxy_cfg or {}).get("proxy_user") or "").strip()
    if u.startswith("az1gw-session-"):
        return u[len("az1gw-session-"):]
    return None


def used_nodes(profiles, actives):
    used = set()
    if actives:
        by_id = {str(p.get("user_id")): p for p in profiles}
        for uid in actives:
            s = suffix_of((by_id.get(uid) or {}).get("user_proxy_config") or {})
            if s in NODES:
                used.add(s)
    return used


def load_saved_pass():
    try:
        with open(PASS_FILE, encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def save_pass(pw):
    try:
        with open(PASS_FILE, "w", encoding="utf-8") as f:
            f.write(pw)
        os.chmod(PASS_FILE, 0o600)
    except Exception as e:
        print(f"  （密码没存下来：{e}，下次还要再输一次）")


def gateway_password(profile=None, batch=False):
    """优先复用任一环境当前代理里已存的密码；其次环境变量；再读 .gwpass；
    交互模式拿不到就问一次并存起来；批处理模式拿不到返回空串。"""
    if profile is not None:
        cfg = (profile or {}).get("user_proxy_config") or {}
        if str(cfg.get("proxy_host") or "") == GW_HOST and cfg.get("proxy_password"):
            return str(cfg["proxy_password"])
    if ADS_GW_PASS:
        return ADS_GW_PASS
    pw = load_saved_pass()
    if pw:
        return pw
    if batch:
        return ""
    pw = getpass.getpass("网关密码（AdsPower 代理里那个，输一次，以后不用再输）：").strip()
    if pw:
        save_pass(pw)
    return pw


def resolve_gateway_password(profiles):
    """找网关密码：先看环境变量/已存文件，再看各环境的代理配置。
    （之前只在按环境的循环里查，环境数为 0 时环境变量和已存文件根本
    不会被查到，导致输了密码还报 NEED_PASSWORD。）"""
    pw = gateway_password(None, batch=True)
    if pw:
        return pw
    for p in profiles or []:
        pw = gateway_password(p, batch=True)
        if pw:
            return pw
    return ""


# --- AZ1 网关面板（App 里“更换 IP”调它）---
def load_panel_pass():
    try:
        with open(PANEL_PASS_FILE, encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def save_panel_pass(pw):
    try:
        with open(PANEL_PASS_FILE, "w", encoding="utf-8") as f:
            f.write(pw)
        os.chmod(PANEL_PASS_FILE, 0o600)
    except Exception as e:
        print(f"  （面板密码没存下来：{e}，下次还要再输一次）")


def panel_password():
    """面板登录密码：环境变量 ADS_PANEL_PASS 优先，其次已存文件。"""
    return os.environ.get("ADS_PANEL_PASS", "").strip() or load_panel_pass()


def panel_login(pw):
    """POST /api/login，返回 session cookie（az1panel=...）；失败抛错。
    面板 5 次输错会锁 5 分钟（429），密码不对别反复试。"""
    data = json.dumps({"password": pw}).encode()
    r = urllib.request.Request(PANEL_BASE + "/api/login", data=data,
                               headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(r, timeout=30) as resp:
            raw = resp.read().decode("utf-8", "replace")
            set_cookie = resp.headers.get("Set-Cookie") or ""
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
        raise RuntimeError(f"登录失败（HTTP {e.code}）：{raw[:120]}")
    d = json.loads(raw) if raw else {}
    if not d.get("ok"):
        raise RuntimeError(str(d.get("error", "未知错误")))
    cookie = ""
    for part in set_cookie.split(";"):
        part = part.strip()
        if part.startswith("az1panel="):
            cookie = part
            break
    if not cookie:
        raise RuntimeError("登录没返回 session cookie")
    return cookie


def panel_req(path, body=None, cookie="", timeout=60):
    """调面板 API（带登录后的 session cookie）。返回解析后的 dict；
    ok=False 时抛错，调用方直接报 error 文案。"""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    r = urllib.request.Request(PANEL_BASE + path, data=data, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(r, timeout=timeout) as resp:
        d = json.loads(resp.read().decode("utf-8", "replace"))
    if not d.get("ok"):
        raise RuntimeError(str(d.get("error", "面板返回失败")))
    return d


def proxy_cfg(suffix, pw):
    return {
        "proxy_soft": "other",
        "proxy_type": "socks5",
        "proxy_host": GW_HOST,
        "proxy_port": GW_PORT,
        "proxy_user": f"az1gw-session-{suffix}",
        "proxy_password": pw,
        "proxy_url": "",
    }


def set_proxy(uid, suffix, pw):
    req("/api/v1/user/update", {"user_id": uid, "user_proxy_config": proxy_cfg(suffix, pw)}, timeout=30)


def read_proxy(uid):
    d = req(f"/api/v1/user/list?page=1&page_size=1&user_id={uid}", timeout=30)
    lst = (d.get("data") or {}).get("list") or []
    if lst:
        return (lst[0] or {}).get("user_proxy_config") or {}
    return {}


def pick_suffix(used):
    avail = [s for s in NODES if s not in used]
    if not avail:
        avail = list(NODES)
    suffix = random.choice(avail)
    used.add(suffix)
    return suffix


def create_profile(name, suffix, pw, fp_opts=None):
    """新建一个环境并绑好代理。返回 user_id。
    照 AZ1 ads_client.create_profile 的实测写法：create 后再 update 一次把指纹压实，
    代理有时写不进去，再写一次并读回校验。指纹参数由 fp_opts 定（默认全随机）。"""
    fp_opts = fp_opts or {}
    fp = rand_fingerprint(fp_opts.get("os", "random"),
                          fp_opts.get("chrome", "random"),
                          fp_opts.get("screen", "random"),
                          fp_opts.get("kernel", "default"),
                          fp_opts.get("lang", "random"),
                          fp_opts.get("tz", "random"),
                          fp_opts.get("hw", "random"),
                          fp_opts.get("mem", "random"))
    body = {"name": name, "group_id": "0", "remark": "rand window",
            "fingerprint_config": fp,
            "user_proxy_config": proxy_cfg(suffix, pw)}
    d = req("/api/v1/user/create", body, timeout=60)
    uid = (d.get("data") or {}).get("id")
    if not uid:
        raise RuntimeError(f"创建环境没返回 id: {d}")
    update_fp = {k: fp[k] for k in ("ostype", "os_version", "ua",
                                    "screen_resolution", "language")}
    for k in ("browser_kernel_config", "language_switch",
              "automatic_timezone", "timezone"):
        if k in fp:
            update_fp[k] = fp[k]
    req("/api/v1/user/update", {"user_id": uid, "fingerprint_config": update_fp}, timeout=30)
    ok = False
    for _attempt in range(2):
        set_proxy(uid, suffix, pw)
        time.sleep(1.2)
        back = read_proxy(uid)
        if (back.get("proxy_user") or "") == f"az1gw-session-{suffix}" and back.get("proxy_password"):
            ok = True
            break
    if not ok:
        raise RuntimeError("代理写了两次都没落库")
    return uid


def open_env(p, used, pw, actives):
    """给一个已有环境随机分后缀、写代理、读回校验、启动。返回一行结果文字。"""
    uid = str(p.get("user_id"))
    name = p.get("name") or uid
    if actives is not None and uid in actives:
        return f"[{name}] 已经开着，先关掉再开（开着的窗口改不了代理）"
    suffix = pick_suffix(used)
    node, ip = NODES[suffix]
    ok = False
    for _attempt in range(2):
        try:
            set_proxy(uid, suffix, pw)
        except Exception as e:
            return f"[{name}] 写代理失败：{e}"
        time.sleep(1.2)
        try:
            back = read_proxy(uid)
        except Exception:
            back = {}
        if (back.get("proxy_user") or "") == f"az1gw-session-{suffix}" and back.get("proxy_password"):
            ok = True
            break
    if not ok:
        return f"[{name}] 代理写了两次都没落库，跳过（AdsPower 这边偶尔写不进去）"
    try:
        req(f"/api/v1/browser/start?user_id={uid}", timeout=120)
    except Exception as e:
        return f"[{name}] 启动失败：{e}"
    return f"[{name}] 已打开 → {node}（出口 {ip}），窗口内全程固定；验证：开 api.ipify.org，刷新不变"


def cmd_list():
    profiles = list_profiles()
    actives = active_user_ids()
    for p in profiles:
        name = str(p.get("name") or p.get("user_id") or "").replace("|", "/").replace("\n", " ")
        uid = str(p.get("user_id") or "")
        suf = suffix_of(p.get("user_proxy_config") or {}) or ""
        run = "RUNNING" if (actives is not None and uid in actives) else ""
        print(f"{name}|{uid}|{suf}|{run}", flush=True)
    return 0


def cmd_open(uids):
    profiles = list_profiles()
    by_id = {str(p.get("user_id")): p for p in profiles}
    missing = [u for u in uids if u not in by_id]
    if missing:
        print("找不到环境：" + "、".join(missing), flush=True)
    picks = [by_id[u] for u in uids if u in by_id]
    if not picks:
        return 1
    actives = active_user_ids()
    used = used_nodes(profiles, actives)
    pw = resolve_gateway_password(picks)
    if pw and not load_saved_pass():
        save_pass(pw)
    if not pw:
        print(f"NEED_PASSWORD（环境 {len(profiles)} 个，没找到网关密码）", flush=True)
        return 2
    for p in picks:
        print(open_env(p, used, pw, actives), flush=True)
    return 0


def cmd_stop(uid):
    """关闭正在运行的环境（GET /api/v1/browser/stop?user_id=）。没在运行就直说。"""
    profiles = list_profiles()
    by_id = {str(p.get("user_id")): p for p in profiles}
    p = by_id.get(uid)
    if not p:
        print(f"找不到环境：{uid}", flush=True)
        return 1
    name = str(p.get("name") or uid)
    actives = active_user_ids()
    if actives is not None and uid not in actives:
        print(f"{name} 本来就没在运行", flush=True)
        return 0
    req(f"/api/v1/browser/stop?user_id={uid}", timeout=60)
    print(f"已关闭 {name}", flush=True)
    return 0


def cmd_delete(uid):
    """删除环境（POST /api/v1/user/delete，body {"user_ids": [uid]}）。
    只删已关闭的：正在运行的先拒绝，免得误删正在用的窗口。"""
    profiles = list_profiles()
    by_id = {str(p.get("user_id")): p for p in profiles}
    p = by_id.get(uid)
    if not p:
        print(f"找不到环境：{uid}", flush=True)
        return 1
    name = str(p.get("name") or uid)
    actives = active_user_ids()
    if actives is not None and uid in actives:
        print(f"{name} 正在运行，先关闭再删", flush=True)
        return 1
    req("/api/v1/user/delete", body={"user_ids": [uid]}, timeout=60)
    print(f"已删除 {name}", flush=True)
    return 0


def _panel_cookie_or_need():
    """拿面板 session；没密码打印 NEED_PANEL_PASSWORD 返回 None；
    登录失败打印原因返回 None。登录成功后把 GUI 刚给的密码存下来
    （首次保存，也能纠正之前存错的）。"""
    pw = panel_password()
    if not pw:
        print("NEED_PANEL_PASSWORD（没找到 AZ1 网关面板的登录密码）", flush=True)
        return None
    try:
        cookie = panel_login(pw)
    except Exception as e:
        print(f"面板登录失败：{e}", flush=True)
        return None
    if os.environ.get("ADS_PANEL_PASS", "").strip():
        save_panel_pass(pw)
    return cookie


def _save_node_ip(node_name, new_ip):
    """把换好的新 IP 写进 NODE_IPS_FILE（opener 和 GUI 下次启动都读它）。"""
    try:
        try:
            with open(NODE_IPS_FILE, encoding="utf-8") as f:
                over = json.load(f)
        except Exception:
            over = {}
        if not isinstance(over, dict):
            over = {}
        over[str(node_name)] = str(new_ip)
        with open(NODE_IPS_FILE, "w", encoding="utf-8") as f:
            json.dump(over, f, ensure_ascii=False)
        os.chmod(NODE_IPS_FILE, 0o600)
    except Exception as e:
        print(f"  （新 IP 没存下来：{e}，下次启动显示的还是旧 IP）")


def cmd_panel_rotate(node_name):
    """调面板 /api/rotate 给指定节点换 IP（面板上“换 IP”按钮调的同一个接口，
    同步等结果，OCI 操作要一两分钟；节点有连接在用会被面板拒绝）。
    成功先打印面板回的话，再打印 NEWIP|节点名|新IP，GUI 靠这行刷新显示。"""
    cookie = _panel_cookie_or_need()
    if cookie is None:
        return 2
    try:
        d = panel_req("/api/rotate", body={"name": node_name},
                      cookie=cookie, timeout=300)
    except Exception as e:
        print(f"换 IP 失败：{e}", flush=True)
        return 1
    new_ip = str(d.get("new_ip") or "")
    print(str(d.get("msg") or "换 IP 成功"), flush=True)
    if new_ip:
        print(f"NEWIP|{node_name}|{new_ip}", flush=True)
        _save_node_ip(node_name, new_ip)
    return 0


def cmd_panel_status():
    """调面板 /api/status，输出 节点名|当前IP，一行一个（GUI 刷新显示用）。"""
    cookie = _panel_cookie_or_need()
    if cookie is None:
        return 2
    try:
        d = panel_req("/api/status", cookie=cookie, timeout=30)
    except Exception as e:
        print(f"拉不到面板状态：{e}", flush=True)
        return 1
    for n in d.get("nodes") or []:
        name = str(n.get("name") or "")
        host = str(n.get("host") or "")
        if name:
            print(f"{name}|{host}", flush=True)
    return 0


def cmd_new(n, node="random", fp_opts=None):
    """新建 n 个环境并打开。node 固定时 N 个窗口共用这个 IP；random 时每个窗口
    随机分一个固定节点（避开已开窗口占用的）。指纹参数由 fp_opts 定。一次最多 10 个。"""
    fp_opts = fp_opts or {}
    if node != "random":
        print(f"已按选择固定用 {NODES[node][0]}（{NODES[node][1]}），{n} 个窗口共用这个 IP", flush=True)
    elif n > 4:
        print("一次建 5 个以上会撞节点（只有 4 台），多出来的窗口会跟前面的共用 IP", flush=True)
    profiles = list_profiles()
    actives = active_user_ids()
    used = used_nodes(profiles, actives)
    pw = resolve_gateway_password(profiles)
    if pw and not load_saved_pass():
        save_pass(pw)
    if not pw:
        print(f"NEED_PASSWORD（环境 {len(profiles)} 个，没找到网关密码）", flush=True)
        return 2
    stamp = datetime.now().strftime("%m%d%H%M%S")
    made = 0
    for i in range(1, n + 1):
        name = f"rand-{stamp}-{i}"
        suffix = node if node != "random" else pick_suffix(used)
        node_name, ip = NODES[suffix]
        try:
            uid = create_profile(name, suffix, pw, fp_opts)
        except Exception as e:
            if limit_hit(str(e)):
                print("环境数到套餐上限了，去 AdsPower 里删掉不用的旧环境再试", flush=True)
                break
            print(f"[{name}] 新建失败：{e}", flush=True)
            continue
        made += 1
        try:
            req(f"/api/v1/browser/start?user_id={uid}", timeout=120)
        except Exception as e:
            print(f"[{name}] 建好了但启动失败：{e}（环境已建好，在 AdsPower 里手动打开也行）", flush=True)
            continue
        print(f"[{name}] 已打开 → {node_name}（出口 {ip}），窗口内全程固定；验证：开 api.ipify.org，刷新不变", flush=True)
    total = len(list_profiles())
    print(f"本次新建 {made} 个，环境总数 {total} 个（套餐上限 15 个，满了要去 AdsPower 里删旧的）", flush=True)
    return 0


def _parse_new_opts(argv):
    """解析 --new 之后的可选项，返回 dict。"""
    opts = {"node": "random", "os": "random", "chrome": "random", "screen": "random",
            "kernel": "default", "lang": "random", "tz": "random",
            "hw": "random", "mem": "random"}
    i = 3
    while i < len(argv):
        key = argv[i]
        if key in ("--node", "--os", "--chrome", "--screen", "--kernel",
                   "--lang", "--tz", "--hw", "--mem") and i + 1 < len(argv):
            opts[key[2:]] = argv[i + 1]
            i += 2
        else:
            i += 1
    if opts["node"] not in list(NODES) + ["random"]:
        opts["node"] = "random"
    if opts["os"] not in ("mac", "pc", "random"):
        opts["os"] = "random"
    if opts["kernel"] not in KERNEL_POOL + ["random", "default"]:
        opts["kernel"] = "default"
    if opts["lang"] not in list(LANG_MAP) + ["random"]:
        opts["lang"] = "random"
    if opts["tz"] not in TZ_CHOICES + ["random"]:
        opts["tz"] = "random"
    if opts["hw"] not in HARDWARE_CONCURRENCY + ["random"]:
        opts["hw"] = "random"
    if opts["mem"] not in DEVICE_MEMORY + ["random"]:
        opts["mem"] = "random"
    return opts


def main(argv):
    if len(argv) >= 2 and argv[1] == "--list":
        try:
            return cmd_list()
        except Exception as e:
            print(f"连不上 AdsPower 本地接口：{e}", flush=True)
            return 1
    if len(argv) >= 3 and argv[1] == "--open":
        try:
            return cmd_open(argv[2:])
        except Exception as e:
            print(f"出错了：{e}", flush=True)
            return 1
    if len(argv) >= 3 and argv[1] == "--stop":
        try:
            return cmd_stop(argv[2])
        except Exception as e:
            print(f"出错了：{e}", flush=True)
            return 1
    if len(argv) >= 3 and argv[1] == "--delete":
        try:
            return cmd_delete(argv[2])
        except Exception as e:
            print(f"出错了：{e}", flush=True)
            return 1
    if len(argv) >= 3 and argv[1] == "--panel-rotate":
        try:
            return cmd_panel_rotate(argv[2])
        except Exception as e:
            print(f"出错了：{e}", flush=True)
            return 1
    if len(argv) >= 2 and argv[1] == "--panel-status":
        try:
            return cmd_panel_status()
        except Exception as e:
            print(f"出错了：{e}", flush=True)
            return 1
    if len(argv) >= 3 and argv[1] == "--new":
        try:
            n = int(argv[2])
        except ValueError:
            print("--new 后面要跟数字，比如 --new 2", flush=True)
            return 1
        if n < 1 or n > 10:
            print("一次建 1 到 10 个", flush=True)
            return 1
        try:
            opts = _parse_new_opts(argv)
            return cmd_new(n, node=opts["node"], fp_opts=opts)
        except Exception as e:
            print(f"出错了：{e}", flush=True)
            return 1
    print("== AdsPower窗口管理器 ==")
    try:
        profiles = list_profiles()
    except Exception as e:
        print(f"连不上 AdsPower 本地接口：{e}")
        print("检查：AdsPower 客户端开着、API 设置里接口状态是成功（http://127.0.0.1:50325）")
        return 1
    if not profiles:
        print("没拉到环境")
        return 1
    actives = active_user_ids()
    print(f"共 {len(profiles)} 个环境：")
    for i, p in enumerate(profiles, 1):
        uid = str(p.get("user_id") or "")
        name = p.get("name") or uid
        suf = suffix_of(p.get("user_proxy_config") or {})
        cur = f"当前代理 {suf}" if suf else ""
        run = "【已打开】" if (actives is not None and uid in actives) else ""
        print(f"  {i}. {name}  ({uid})  {cur} {run}".rstrip())
    used = used_nodes(profiles, actives)
    if used:
        print("已开窗口占用的节点：" + "、".join(
            f"{s}（{NODES[s][0]}）" for s in sorted(used)) + "，这次会避开")
    sel = input("输入要打开的环境编号（多个用空格隔开，如 1 2 3 4；q 退出）：").strip()
    if sel.lower() in ("q", "quit", "exit", ""):
        return 0
    picks = []
    for tok in sel.split():
        try:
            n = int(tok)
            if 1 <= n <= len(profiles):
                picks.append(profiles[n - 1])
        except ValueError:
            pass
    if not picks:
        print("没选到环境")
        return 1
    pw = ""
    for p in picks:
        pw = gateway_password(p)
        if pw:
            break
    if not pw:
        print("没拿到网关密码")
        return 1
    for p in picks:
        print(open_env(p, used, pw, actives), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
