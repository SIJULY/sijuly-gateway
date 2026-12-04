# AdsPower 窗口管理器（Mac）

Mac 端工具：通过 AZ1 网关开 AdsPower 浏览器窗口。每个窗口走网关
上的一个固定节点（打开后出口 IP 不变），也可以选随机节点；另能
管理 AdsPower 环境、调网关面板换 IP。

## 这是什么

- `random_window_gui.py` — 图形界面（tkinter）：开新窗口、环境
管理两个页签。所有参数一个窗口选完点确认。
- `adspower-random-open.py` — 命令行 opener：GUI 调它干活，也能
直接在终端用（交互、`--list`、`--open`、`--new`、`--stop`、
`--delete`、`--panel-rotate`、`--panel-status`）。
- `打包成App.command` — 用 PyInstaller 打成 Mac App
（`AdsPower窗口管理器.app`），双击即用。

工作原理：新建 AdsPower 环境时把代理写成网关地址 + 用户名
`az1gw-session-brX`，网关按后缀哈希把这个环境固定到一台节点。
选节点就是选后缀（br1–br4），不是改代理地址。随机口
`az1gw-rand` 是每条连接随机，不能用来“打开后固定”，所以不用它。

## 安装

要求：macOS、装好 AdsPower 客户端（本机）、Python 3
（python.org 版自带 tkinter；用系统自带 Python 3 也可以，
只要有 tkinter）。

直接跑：

```bash
cd adspower-app
python3 random_window_gui.py
```

打成 App：双击 `打包成App.command`（会建 `.venv-build`、装
PyInstaller、打出 `dist/AdsPower窗口管理器.app`，拖到桌面用）。
改了 opener/GUI 后重跑它重新打包。

首次使用会问一次网关密码（存在 `~/.adspower-random-gwpass`，
600 权限）和面板密码（存在 `~/.adspower-random-panelpass`，
600 权限），之后不用再输。

## 用法

**开新窗口**页签：出口 IP 列表点选（不选=随机）、窗口数、
操作系统、Chrome 版本、浏览器内核、屏幕分辨率、语言、时区、
硬件并发、设备内存，点。窗口打开时居中。

**环境管理**页签：列出全部环境（名称·节点·运行中/已关闭），
能打开、关闭、删除。删除只删已关闭的（运行中先拒，删前弹窗
确认）。

**换 IP**：出口 IP 栏右侧调网关面板的换 IP 接口，
选中节点→确认→换完该行自动刷新成新 IP；从面板
重新拉一遍。换 IP 时网关会重启，正在用的窗口会卡一下；节点
有窗口在用时面板会拒绝。新 IP 会写进
`~/.adspower-random-nodes.json`，下次启动自动沿用。

**自动拉起 AdsPower**：AdsPower 客户端没开时，opener 会自己把
`/Applications/AdsPower Global.app` 拉起来，等接口通了再继续
（最多等 90 秒），不用先手动开客户端。

## 配置

环境变量（都不设就用默认值）：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `AZ1_GW_HOST` / `AZ1_GW_PORT` | 网关 IP / `15971` | 网关地址 |
| `AZ1_PANEL_URL` | `http://<网关IP>:15973` | 网关面板地址 |
| `ADS_API_KEY` | 空 | AdsPower 本地接口密钥（安全校验关着时不用） |
| `ADS_GW_PASS` | 空 | 网关密码（设了就不问；不设则读已存文件/问一次） |
| `ADS_PANEL_PASS` | 空 | 面板密码（同上） |

节点表在 `adspower-random-open.py` 的 `NODES` 里
（br 后缀 → 节点名 + 当前 IP）和 `random_window_gui.py` 的
`_BASE_NODE_IPS` / `IP_TO_NODE` 里：换了自己的网关、节点改名
或加节点时改这两处。IP 只作显示用——面板换 IP 或刷新后会自动
更新（写进 `~/.adspower-random-nodes.json`）；选节点本身按 br
后缀分流，不受 IP 标签影响。

指纹：操作系统、Chrome 版本、浏览器内核、分辨率、语言、时区、
硬件并发、设备内存。内核与 UA 是耦合的——先定内核再让 UA 跟着
走，默认两者都是客户端最新版；内核须是客户端已下载的版本，
否则新建失败。

## 命令行

```bash
python3 adspower-random-open.py # 交互：列环境、输编号打开
python3 adspower-random-open.py --list # 名|user_id|后缀|RUNNING
python3 adspower-random-open.py --new 2 --node br1 --os random
python3 adspower-random-open.py --open <user_id>...
python3 adspower-random-open.py --stop <user_id>
python3 adspower-random-open.py --delete <user_id>
python3 adspower-random-open.py --panel-rotate <节点名>
python3 adspower-random-open.py --panel-status
```

`--new` 选项：`--node br1|br2|br3|br4|random`、`--os mac|pc|random`、
`--chrome 版本|random`、`--screen 宽_高|random`、`--kernel 主版本|random|default`、
`--lang en-GB|en-US|zh-CN|random`、`--tz IANA|random`、
`--hw 4|6|8|12|16|random`、`--mem 4|8|16|32|random`。一次最多 10 个。

## 注意事项

- AdsPower 本地接口是 `http://127.0.0.1:50325`；接口有 1.05 秒
限速，opener 内部已排队。
- 环境数有套餐上限（免费版 15 个），撞上限时 opener 会提示去
AdsPower 里删旧环境。
- 随机口每条连接随机：同一个窗口每次刷新都可能换 IP。想固定
出口必须用 br 后缀的固定节点。
- 网关密码是网关账号 `az1gw` 的共用密码，所有节点/br 后缀共用
同一个，不是某一个节点的密码。
