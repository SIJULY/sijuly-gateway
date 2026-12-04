#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AdsPower窗口管理器 - 单窗口图形界面（tkinter）

双击 ~/Desktop/AdsPower窗口管理器.app 打开：所有参数在一个窗口里选好，点【打开浏览器】
就新建并打开窗口。调同目录的 adspower-random-open.py（--new）干活。
AdsPower 没开时 opener 会自己把它拉起来（等接口通了再继续），不用先手动开。
窗口打开时居中显示。

两页：
  * 开新窗口：窗口数、出口 IP、操作系统、Chrome 版本、浏览器内核、分辨率、
    语言、时区、硬件并发、设备内存，默认全随机/跟随。
  * 环境管理：列出 AdsPower 里的全部环境，可以打开、关闭、删除
    （只删已关闭的，正在运行的先关闭；删除不可恢复）。
下面的「日志」框记录所有操作（开窗口、换 IP、刷新 IP、环境管理、密码保存），带时间。

出口 IP 右边有“更换 IP”：选中一个节点就调 AZ1 网关面板换它的出口 IP
（面板上“换 IP”按钮调的同一个接口，换完显示自动刷新成新 IP；换的
时候网关会重启一下，正在用的窗口会卡一下；该节点有窗口在用时面板
会拒绝，先关掉那个窗口再换）。面板登录密码第一次问一次，存家里。

两种运行形态：
  * 脚本形态：python3 random_window_gui.py，opener 就在同目录。
  * 打包形态：PyInstaller 打成的 AdsPower窗口管理器.app（见 打包成App.command），
    opener 以数据文件打进包里，运行时从 sys._MEIPASS 取；调 opener 用
    系统 python3（打包后 sys.executable 是 App 本身，不能拿它跑脚本）。

参数说明：
  窗口数：默认 1，一次最多 10 个。
  出口 IP：直接列出全部 4 个节点点选，不用下拉；不选就是随机
  （每个窗口各分一个固定节点）；选定后几个窗口共用这个 IP。
  再点已选中的行就取消选择，回到随机。
  操作系统 / Chrome 版本 / 浏览器内核 / 屏幕分辨率 / 语言 / 时区 /
  硬件并发 / 设备内存：默认随机或跟随；分辨率手动指定时不限操作系统
  （Mac 下也能选任意分辨率）。
  浏览器内核是 AdsPower 的 browser_kernel_config（官方 Local API 文档有
  这个字段），须是客户端里已下载的版本，否则新建失败，改回默认即可；
  内核与 UA 的 Chrome 大版本默认保持一致（opener 里先定内核、UA 跟着走）。

Mac 注意：从 AppleScript 里启动的 tkinter 窗口有时只出框、不画内容
（没抢到前台，系统不给它绘图）——打包成真正的 App 就是根治办法。
启动和报错记到 /tmp/random-window-gui.log。
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, simpledialog, ttk


def _base_dir():
    """opener 所在目录：打包后在 sys._MEIPASS 里，脚本形态在文件同目录。"""
    if getattr(sys, "frozen", False):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))


def _python():
    """跑 opener 用的 python：打包后 sys.executable 是 App 本身，
    不能拿它跑脚本，改用系统 python3。"""
    if getattr(sys, "frozen", False):
        return shutil.which("python3") or "/usr/bin/python3"
    return sys.executable


HERE = _base_dir()
OPENER = os.path.join(HERE, "adspower-random-open.py")
LOG_FILE = "/tmp/random-window-gui.log"

# 节点名 -> 出口 IP（示例地址，203.0.113.x 是文档保留段，改成你自己的）；
# 面板上换过 IP 后新 IP 存在 ~/.adspower-random-nodes.json 里，下次启动读出来覆盖这里。
_BASE_NODE_IPS = {"伦敦3-ARM-1": "203.0.113.11", "伦敦3-ARM-2": "203.0.113.12",
                  "伦敦3-ARM-3": "203.0.113.13", "伦敦3-ARM-4": "203.0.113.14"}


def _node_ips():
    ips = dict(_BASE_NODE_IPS)
    try:
        with open(os.path.expanduser("~/.adspower-random-nodes.json"),
                  encoding="utf-8") as f:
            over = json.load(f)
        if isinstance(over, dict):
            for k, v in over.items():
                if k in ips and v:
                    ips[k] = str(v)
    except Exception:
        pass
    return ips


IP_CHOICES = ["随机"] + [f"{name} ({ip})" for name, ip in _node_ips().items()]
IP_TO_NODE = {"伦敦3-ARM-1": "br2", "伦敦3-ARM-2": "br1",
              "伦敦3-ARM-3": "br3", "伦敦3-ARM-4": "br4"}
NODE_NAMES = {"br1": "伦敦3-ARM-2", "br2": "伦敦3-ARM-1",
              "br3": "伦敦3-ARM-3", "br4": "伦敦3-ARM-4"}
OS_CHOICES = ["随机", "macOS", "Windows"]
CHROME_CHOICES = ["随机", "158.0.8127.108"] + [f"{v}.0.0.0" for v in range(157, 142, -1)]
KERNEL_CHOICES = ["默认（跟随客户端）", "随机", "158", "138", "136", "134",
                  "132", "130", "126", "120", "116"]
SCREEN_CHOICES = ["随机", "1920x1080", "2560x1440", "2880x1800", "1440x900",
                  "1366x768", "1536x864", "1680x1050", "1512x982", "1728x1117", "1280x800"]
LANG_CHOICES = ["随机（跟随 IP）", "en-GB", "en-US", "zh-CN"]
TZ_CHOICES = ["跟随 IP", "Europe/London", "Asia/Shanghai", "America/New_York", "America/Los_Angeles"]
HW_CHOICES = ["随机", "4", "6", "8", "12", "16"]
MEM_CHOICES = ["随机", "4", "8", "16", "32"]


def _log(msg):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}\n")
    except Exception:
        pass


def parse_ip(text):
    """"伦敦3-ARM-3 (203.0.113.13)" -> br3；"随机" -> random。"""
    if not text or text == "随机":
        return "random"
    for name, node in IP_TO_NODE.items():
        if text.startswith(name):
            return node
    return "random"


def parse_os(text):
    return {"macOS": "mac", "Windows": "pc"}.get(text, "random")


def parse_chrome(text):
    return "random" if not text or text == "随机" else text


def parse_kernel(text):
    if not text or text == "默认（跟随客户端）":
        return "default"
    return "random" if text == "随机" else text


def parse_screen(text):
    """"1920x1080" -> "1920_1080"；"随机" -> random。"""
    if not text or text == "随机":
        return "random"
    return text.replace("x", "_", 1)


def parse_lang(text):
    if not text or text == "随机（跟随 IP）":
        return "random"
    return text


def parse_tz(text):
    if not text or text == "跟随 IP":
        return "random"
    return text


def parse_num_choice(text):
    return "random" if not text or text == "随机" else text


def build_argv(values):
    """界面取值 -> 调 adspower-random-open.py 的命令行参数。
    values: dict，键为 count/ip/os/chrome/kernel/screen/lang/tz/hw/mem，
    值为界面上的显示文字（ip 取自出口列表的选中行）。"""
    try:
        n = int(values.get("count", "1"))
    except ValueError:
        n = 1
    n = max(1, min(10, n))
    return [_python(), OPENER, "--new", str(n),
            "--node", parse_ip(values.get("ip", "随机")),
            "--os", parse_os(values.get("os", "随机")),
            "--chrome", parse_chrome(values.get("chrome", "随机")),
            "--kernel", parse_kernel(values.get("kernel", "默认（跟随客户端）")),
            "--screen", parse_screen(values.get("screen", "随机")),
            "--lang", parse_lang(values.get("lang", "随机（跟随 IP）")),
            "--tz", parse_tz(values.get("tz", "跟随 IP")),
            "--hw", parse_num_choice(values.get("hw", "随机")),
            "--mem", parse_num_choice(values.get("mem", "随机"))]


def run_opener(argv, gw_pass="", extra_env=None):
    """跑一次 opener，返回 (returncode, 输出文字)。
    gw_pass 经 ADS_GW_PASS 传网关密码；extra_env 额外补环境变量
    （面板密码经 ADS_PANEL_PASS 传）。"""
    env = dict(os.environ)
    if gw_pass:
        env["ADS_GW_PASS"] = gw_pass
    if extra_env:
        env.update(extra_env)
    p = subprocess.run(argv, capture_output=True, text=True, timeout=600, env=env)
    out = (p.stdout or "") + (p.stderr or "")
    return p.returncode, out.strip()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AdsPower窗口管理器")
        self.resizable(False, False)
        self._style()
        self.managed = []
        self._mg_loading = False
        self._mg_last_action = ""  # 上一次管理操作的结果，刷新完列表后在状态栏留一句

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        self.nb = nb
        nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        # ================= 开新窗口 =================
        tab_new = ttk.Frame(nb, padding=(20, 12, 20, 12))
        nb.add(tab_new, text="开新窗口")

        # ---- 标题（居中） ----
        ttk.Label(tab_new, text="AdsPower窗口管理器", style="Title.TLabel").pack(anchor="center")
        ttk.Label(tab_new, text="AdsPower 节点窗口 · 打开时随机，打开后全程固定",
                  style="Subtitle.TLabel").pack(anchor="center", pady=(2, 0))
        ttk.Separator(tab_new, orient="horizontal").pack(fill="x", pady=(8, 10))

        # ---- 出口 IP（左列表 + 右更换） ----
        ip_head = ttk.Frame(tab_new)
        ip_head.pack(fill="x")
        ttk.Label(ip_head, text="出口 IP", style="Section.TLabel").pack(side="left")
        ttk.Label(ip_head, text="点选一个，不选 = 随机", style="Hint.TLabel").pack(side="right")
        ip_body = ttk.Frame(tab_new)
        ip_body.pack(fill="x", pady=(6, 0))
        self.ip_list = tk.Listbox(ip_body, height=5, selectmode="single",
                                  exportselection=False, activestyle="none",
                                  font=("", 13))
        self.ip_list.pack(side="left", fill="both", expand=True)
        for item in IP_CHOICES:
            self.ip_list.insert("end", item)
        self.ip_list.bind("<Button-1>", self._on_ip_click)
        ip_side = ttk.Frame(ip_body)
        ip_side.pack(side="right", fill="y", padx=(12, 0))
        self.rotate_btn = ttk.Button(ip_side, text="更换 IP",
                                     command=self.on_rotate_ip)
        self.rotate_btn.pack(fill="x", ipady=4)
        ttk.Button(ip_side, text="刷新 IP",
                   command=self.on_refresh_ips).pack(fill="x", pady=(8, 0), ipady=2)
        self.ip_status = ttk.Label(ip_side, text="选中一个节点再点更换 IP",
                                   style="Hint.TLabel", wraplength=150, justify="left")
        self.ip_status.pack(fill="x", pady=(8, 0))
        ttk.Label(tab_new, text="IP 是上次实测，换后可能变；选节点本身按后缀分流，不受影响",
                  style="Hint.TLabel").pack(anchor="w", pady=(4, 0))
        ttk.Separator(tab_new, orient="horizontal").pack(fill="x", pady=(10, 8))

        # ---- 窗口与指纹（三列） ----
        ttk.Label(tab_new, text="窗口与指纹", style="Section.TLabel").pack(anchor="w")
        grid = ttk.Frame(tab_new)
        grid.pack(fill="x", pady=(8, 0))
        self.vars = {}
        self.count_var = tk.StringVar(value="1")
        columns = [
            [("count", "窗口数", None),
             ("os", "操作系统", OS_CHOICES),
             ("chrome", "Chrome 版本 (UA)", CHROME_CHOICES)],
            [("kernel", "浏览器内核", KERNEL_CHOICES),
             ("screen", "屏幕分辨率", SCREEN_CHOICES),
             ("lang", "语言", LANG_CHOICES)],
            [("tz", "时区", TZ_CHOICES),
             ("hw", "硬件并发（核数）", HW_CHOICES),
             ("mem", "设备内存 (GB)", MEM_CHOICES)],
        ]
        for col, fields in enumerate(columns):
            cell = ttk.Frame(grid)
            cell.grid(row=0, column=col, sticky="nsew",
                      padx=(0, 18) if col < 2 else (0, 0))
            for key, label, choices in fields:
                ttk.Label(cell, text=label, style="Field.TLabel").pack(anchor="w", pady=(0, 2))
                if key == "count":
                    ttk.Spinbox(cell, from_=1, to=10, width=20,
                                textvariable=self.count_var).pack(anchor="w", pady=(0, 6))
                else:
                    var = tk.StringVar(value=choices[0])
                    self.vars[key] = var
                    ttk.Combobox(cell, textvariable=var, values=choices,
                                 state="readonly", width=20).pack(anchor="w", pady=(0, 6))
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)
        grid.columnconfigure(2, weight=1)
        ttk.Separator(tab_new, orient="horizontal").pack(fill="x", pady=(4, 8))

        # ---- 操作 ----
        btns = ttk.Frame(tab_new)
        btns.pack()
        self.open_btn = ttk.Button(btns, text="打开浏览器", style="Accent.TButton",
                                   command=self.on_open)
        self.open_btn.pack(side="left", padx=6, ipadx=12, ipady=4)
        ttk.Button(btns, text="关闭", command=self.destroy).pack(side="left", padx=6,
                                                                  ipadx=12, ipady=4)

        self.status = ttk.Label(tab_new, text="", style="Hint.TLabel")
        self.status.pack(anchor="w", pady=(8, 0))

        result_frame = ttk.LabelFrame(tab_new, text="日志", padding=(8, 6, 8, 8))
        result_frame.pack(fill="both", expand=True, pady=(4, 0))
        self.result = tk.Text(result_frame, height=8, width=72, state="disabled",
                              font=("", 12))
        self.result.pack(fill="both", expand=True)

        # ================= 环境管理 =================
        tab_mg = ttk.Frame(nb, padding=(20, 14, 20, 14))
        nb.add(tab_mg, text="环境管理")
        ttk.Label(tab_mg, text="AdsPower 里的全部环境：运行中的可以关闭，已关闭的可以删除",
                  style="Subtitle.TLabel").pack(anchor="w")
        mg_list_frame = ttk.Frame(tab_mg)
        mg_list_frame.pack(fill="both", expand=True, pady=(10, 0))
        self.mg_list = tk.Listbox(mg_list_frame, height=14, selectmode="single",
                                  exportselection=False, activestyle="none",
                                  font=("", 13))
        mg_scroll = ttk.Scrollbar(mg_list_frame, orient="vertical",
                                  command=self.mg_list.yview)
        self.mg_list.config(yscrollcommand=mg_scroll.set)
        self.mg_list.pack(side="left", fill="both", expand=True)
        mg_scroll.pack(side="right", fill="y")
        mg_btns = ttk.Frame(tab_mg)
        mg_btns.pack(pady=(12, 0))
        ttk.Button(mg_btns, text="刷新", command=self.refresh_manage).pack(side="left", padx=6, ipadx=8)
        ttk.Button(mg_btns, text="打开", command=self.on_manage_open).pack(side="left", padx=6, ipadx=8)
        ttk.Button(mg_btns, text="关闭", command=self.on_manage_stop).pack(side="left", padx=6, ipadx=8)
        ttk.Button(mg_btns, text="删除", command=self.on_manage_delete).pack(side="left", padx=6, ipadx=8)
        ttk.Label(tab_mg, text="删除只能删已关闭的环境，删了找不回来；正在运行的先点关闭。",
                  style="Hint.TLabel").pack(anchor="w", pady=(10, 0))
        self.mg_status = ttk.Label(tab_mg, text="", style="Hint.TLabel", wraplength=720)
        self.mg_status.pack(anchor="w", pady=(4, 0))

        # 居中显示
        self.update_idletasks()
        w, h = self.winfo_reqwidth(), self.winfo_reqheight()
        x = (self.winfo_screenwidth() - w) // 2
        y = (self.winfo_screenheight() - h) // 2
        self.geometry(f"{w}x{h}+{x}+{y}")

        # 从 AppleScript 启动时窗口有时只出框、不画内容：强制提到前台并重绘
        self.update_idletasks()
        self.lift()
        self.attributes("-topmost", True)
        self.after(1000, lambda: self.attributes("-topmost", False))
        self.after(200, self.update_idletasks)
        try:
            self.focus_force()
        except Exception:
            pass
        _log("UI built")
        self.log("AdsPower窗口管理器已启动")

    def _style(self):
        style = ttk.Style()
        style.configure("Title.TLabel", font=("", 18, "bold"))
        style.configure("Subtitle.TLabel", font=("", 12), foreground="gray")
        style.configure("Section.TLabel", font=("", 13, "bold"))
        style.configure("Hint.TLabel", font=("", 11), foreground="gray")
        style.configure("Field.TLabel", font=("", 12))
        style.configure("Accent.TButton", font=("", 14, "bold"))

    def _on_ip_click(self, event):
        """再点已选中的行就取消选择（回到随机）。"""
        idx = self.ip_list.nearest(event.y)
        if idx in self.ip_list.curselection():
            self.ip_list.after_idle(self.ip_list.selection_clear, 0, "end")

    def values(self):
        v = {k: var.get() for k, var in self.vars.items()}
        v["count"] = self.count_var.get()
        sel = self.ip_list.curselection()
        v["ip"] = self.ip_list.get(sel[0]) if sel else "随机"
        return v

    def log(self, text):
        """往日志框追加（带时间），并滚到底。所有操作的结果都走这里。
        只在主线程调（后台线程经 after(0, ...) 转发）。"""
        if not text:
            return
        stamp = datetime.now().strftime("%H:%M:%S")
        lines = [f"[{stamp}] {line}" for line in str(text).splitlines() if line]
        if not lines:
            return
        self.result.config(state="normal")
        self.result.insert("end", "\n".join(lines) + "\n")
        self.result.config(state="disabled")
        self.result.see("end")

    def show_result(self, text):
        self.log(text)
        self.status.config(text="")
        self.open_btn.config(state="normal")

    def on_open(self):
        argv = build_argv(self.values())
        self.open_btn.config(state="disabled")
        self.status.config(text="正在打开…")
        threading.Thread(target=self._work, args=(argv,), daemon=True).start()

    def _work(self, argv):
        try:
            _rc, out = run_opener(argv)
        except Exception as e:
            _log(f"opener failed: {e}")
            self.after(0, self.show_result, f"出错了：{e}")
            return
        if "NEED_PASSWORD" in out:
            _log("first run: NEED_PASSWORD")
            pw = self._ask_password()
            _log(f"password entered, len={len(pw)}")
            if not pw:
                self.after(0, self.show_result, "没拿到网关密码，没打开。")
                return
            try:
                _rc, out = run_opener(argv, gw_pass=pw)
                _log(f"second run rc={_rc} need_password={'NEED_PASSWORD' in out}")
            except Exception as e:
                _log(f"second run failed: {e}")
                self.after(0, self.show_result, f"出错了：{e}")
                return
            if "NEED_PASSWORD" not in out:
                self.after(0, self.log, "网关密码已保存，以后不用再输")
        self.after(0, self.show_result, out or "（没有输出）")

    def _ask_password(self):
        holder = {}

        def ask():
            holder["pw"] = simpledialog.askstring(
                "AdsPower窗口管理器", "网关密码读不到（环境里没存），输一次，以后不用再输：",
                show="*", parent=self)
        self.after(0, ask)
        # 等对话框关掉（主线程跑对话框，后台线程等结果）
        import time
        while "pw" not in holder:
            time.sleep(0.2)
        return holder["pw"] or ""

    # ---- 更换 IP（调 AZ1 网关面板） ----
    def selected_node_name(self):
        """出口列表选中行的节点名；没选或选了“随机”返回 None。"""
        sel = self.ip_list.curselection()
        if not sel:
            return None
        text = self.ip_list.get(sel[0])
        if not text or text == "随机":
            return None
        return text.split(" (")[0]

    def _set_ip_status(self, text):
        self.ip_status.config(text=text)

    def _set_ip_row(self, name, new_ip):
        """把出口列表里该节点的 IP 改成新的（行位置不变）。返回是否改动了。"""
        for i in range(self.ip_list.size()):
            text = self.ip_list.get(i)
            if text.startswith(name + " ("):
                new_text = f"{name} ({new_ip})"
                if text == new_text:
                    return False
                self.ip_list.delete(i)
                self.ip_list.insert(i, new_text)
                return True
        return False

    def on_rotate_ip(self):
        name = self.selected_node_name()
        if not name:
            self._set_ip_status("先在左边选一个节点，再点更换 IP")
            return
        if not messagebox.askyesno("更换 IP", f"给 {name} 换一个新出口 IP？\n换的时候网关会重启一下，正在用的窗口会卡一下。", parent=self):
            return
        self.rotate_btn.config(state="disabled")
        self._set_ip_status(f"正在给 {name} 换 IP（要一两分钟，别关窗口）…")
        threading.Thread(target=self._work_rotate, args=(name,), daemon=True).start()

    def _work_rotate(self, name):
        rc, out, saved = self._run_panel(["--panel-rotate", name])
        self.after(0, self._rotate_done, name, rc, out, saved)

    def _rotate_done(self, name, rc, out, saved=False):
        self.rotate_btn.config(state="normal")
        if saved:
            self.log("面板密码已保存，以后不用再输")
        if rc is None:
            self._set_ip_status("没拿到面板密码，没换。")
            self.log("没拿到面板密码，没换。")
            return
        human = ((out or "").splitlines() or ["换 IP 没成功"])[0]
        self.log(human)
        new_ip = ""
        for line in (out or "").splitlines():
            if line.startswith("NEWIP|"):
                parts = line.split("|")
                if len(parts) == 3 and parts[1] == name:
                    new_ip = parts[2]
        if new_ip:
            self._set_ip_row(name, new_ip)
            self._set_ip_status(f"{name} 已换成 {new_ip}")
        else:
            self._set_ip_status(human[:120])

    def on_refresh_ips(self):
        self._set_ip_status("正在拉面板上的 IP…")
        threading.Thread(target=self._work_refresh_ips, daemon=True).start()

    def _work_refresh_ips(self):
        rc, out, saved = self._run_panel(["--panel-status"])
        self.after(0, self._refresh_ips_done, rc, out, saved)

    def _refresh_ips_done(self, rc, out, saved=False):
        if saved:
            self.log("面板密码已保存，以后不用再输")
        if rc is None:
            self._set_ip_status("没拿到面板密码，没刷新。")
            self.log("没拿到面板密码，没刷新。")
            return
        if rc != 0:
            first = ((out or "").splitlines() or ["拉不到面板状态"])[0]
            self._set_ip_status(first[:120])
            self.log(f"刷新 IP：{first}")
            return
        changed = 0
        for line in (out or "").splitlines():
            parts = line.split("|")
            if len(parts) == 2 and parts[1]:
                if self._set_ip_row(parts[0], parts[1]):
                    changed += 1
        msg = f"已按面板刷新，变了 {changed} 个节点的 IP" if changed else "已按面板刷新，IP 都没变"
        self._set_ip_status(msg)
        self.log(f"刷新 IP：{msg}")

    def _run_panel(self, args):
        """跑一次面板命令（--panel-rotate/--panel-status）；密码缺失或不对时问一次再跑一次。
        返回 (rc, out, saved)：saved 表示这次问到的密码已存下来（登录成功了）。
        用户取消问密码时返回 (None, '', False)。"""
        try:
            rc, out = run_opener([_python(), OPENER] + args)
        except Exception as e:
            return 1, f"出错了：{e}", False
        if "NEED_PANEL_PASSWORD" in out or "面板登录失败" in out:
            pw = self._ask_panel_password()
            if not pw:
                return None, "", False
            try:
                rc, out = run_opener([_python(), OPENER] + args,
                                     extra_env={"ADS_PANEL_PASS": pw})
            except Exception as e:
                return 1, f"出错了：{e}", False
            saved = ("面板登录失败" not in out and "NEED_PANEL_PASSWORD" not in out)
            return rc, out, saved
        return rc, out, False

    def _ask_panel_password(self):
        holder = {}

        def ask():
            holder["pw"] = simpledialog.askstring(
                "AdsPower窗口管理器", "AZ1 网关面板的登录密码，输一次，以后不用再输：",
                show="*", parent=self)
        self.after(0, ask)
        # 等对话框关掉（主线程跑对话框，后台线程等结果）
        import time
        while "pw" not in holder:
            time.sleep(0.2)
        return holder["pw"] or ""

    # ---- 环境管理 ----
    def _on_tab_changed(self, event):
        """切到环境管理页时自动刷新一次。"""
        try:
            if self.nb.index("current") == 1 and not self._mg_loading:
                self.refresh_manage()
        except Exception:
            pass

    def refresh_manage(self):
        if self._mg_loading:
            return
        self._mg_loading = True
        self.mg_status.config(text="正在刷新…")
        threading.Thread(target=self._work_manage_list, daemon=True).start()

    def _work_manage_list(self):
        rc, out = run_opener([_python(), OPENER, "--list"])
        self.after(0, self._fill_manage, rc, out)

    def _fill_manage(self, rc, out):
        self._mg_loading = False
        self.managed = []
        self.mg_list.delete(0, "end")
        if rc != 0:
            self.mg_status.config(text=out or "拉不到环境列表（AdsPower 没开？）")
            return
        for line in out.splitlines():
            parts = line.split("|")
            if len(parts) < 2:
                continue
            name, uid = parts[0], parts[1]
            suf = parts[2] if len(parts) > 2 else ""
            running = len(parts) > 3 and parts[3] == "RUNNING"
            self.managed.append((name, uid, suf, running))
            node = NODE_NAMES.get(suf, "其他代理") if suf else "—"
            self.mg_list.insert("end", f"{name}  ·  {node}  ·  {'运行中' if running else '已关闭'}")
        msg = f"共 {len(self.managed)} 个环境"
        if self._mg_last_action:
            msg = self._mg_last_action + " · " + msg
            self._mg_last_action = ""
        self.mg_status.config(text=msg)

    def manage_selected(self):
        sel = self.mg_list.curselection()
        if not sel:
            self.mg_status.config(text="先在列表里选一个环境")
            return None
        return self.managed[sel[0]]

    def on_manage_open(self):
        ent = self.manage_selected()
        if not ent:
            return
        name, uid, _suf, _run = ent
        self.mg_status.config(text=f"正在打开 {name}…")
        threading.Thread(target=self._work_manage_act,
                         args=(["--open", uid], f"打开 {name} 已完成"), daemon=True).start()

    def on_manage_stop(self):
        ent = self.manage_selected()
        if not ent:
            return
        name, uid, _suf, running = ent
        if not running:
            self.mg_status.config(text=f"{name} 本来就没在运行")
            return
        self.mg_status.config(text=f"正在关闭 {name}…")
        threading.Thread(target=self._work_manage_act,
                         args=(["--stop", uid], f"关闭 {name} 已完成"), daemon=True).start()

    def on_manage_delete(self):
        ent = self.manage_selected()
        if not ent:
            return
        name, uid, _suf, running = ent
        if running:
            self.mg_status.config(text=f"{name} 正在运行，先关闭再删")
            return
        if not messagebox.askyesno("删除环境", f"确定删除 {name} 吗？\n删了就找不回来了。", parent=self):
            return
        self.mg_status.config(text=f"正在删除 {name}…")
        threading.Thread(target=self._work_manage_act,
                         args=(["--delete", uid], f"删除 {name} 已完成"), daemon=True).start()

    def _work_manage_act(self, args, what):
        rc, out = run_opener([_python(), OPENER] + args)
        self.after(0, self._after_manage_act, rc, out, what)

    def _after_manage_act(self, rc, out, what):
        if "NEED_PASSWORD" in out:
            self.mg_status.config(text="网关密码没存下来：先去「开新窗口」开一次（会问一次密码），之后这里就能直接打开了。")
            self.log("环境管理：网关密码没存下来，先去「开新窗口」开一次。")
            return
        self._mg_last_action = out or what  # 刷新完列表后状态栏留一句结果
        self.log(out or what)
        self.refresh_manage()


def main():
    _log("GUI started")
    try:
        App().mainloop()
    except Exception:
        import traceback
        _log("GUI crashed:\n" + traceback.format_exc())
        raise
    _log("GUI exited")


if __name__ == "__main__":
    main()
