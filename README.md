# AZ1 网关 + AdsPower 窗口管理器

一套配套工具：服务器上一台 SOCKS5 网关 + 节点管理面板，Mac 上一个
AdsPower 窗口管理器。解决的是“多台固定 IP 的自建节点，怎么让每个
浏览器窗口走固定出口、并且能在窗口里换 IP”。

```
┌─────────────────────────────┐      SOCKS5 (br 后缀分流)      ┌──────────────────────┐
│ Mac：AdsPower 窗口管理器      │ ───────────────────────────▶ │ 服务器：AZ1 网关      │
│ adspower-app/               │      面板 API（换 IP/查状态）  │ gateway/             │
│  - 开窗口（选节点、配指纹）   │ ───────────────────────────▶ │  - SOCKS5 网关 15971  │
│  - 管环境（开/关/删）        │                              │  - 管理面板 15973     │
│  - 换 IP（调面板接口）       │                              │  - OCI 换 IP         │
└─────────────────────────────┘                              └──────┬───────────────┘
                                                                  │
                                                     SOCKS5 上游节点（OCI 等）
```

## 两部分

- **`gateway/`** — 跑在服务器上（实测环境是 Oracle ARM 机）。
  `az1_gateway.py` 是纯 Python 标准库的 SOCKS5 转发器：按用户名里的
  `-session-<后缀>`（或 `-sid-<后缀>`）把流量分到不同上游节点，同一
  后缀永远落同一台；`az1gw-rand` 是随机口（每条连接随机挑一台）。
  `panel.py` 是节点管理面板：增删改节点、测出口 IP、session 预览、
  改密码、用后换 IP。`oci_client.py` 是 OCI 换 IP 的客户端
  （裸 OCI REST 签名，不用 oci SDK）。详见 [gateway/README.md](gateway/README.md)。
- **`adspower-app/`** — 跑在 Mac 上。
  `random_window_gui.py` 是图形界面（tkinter），`adspower-random-open.py`
  是命令行 opener：新建 AdsPower 环境并打开窗口，出口 IP 可选固定
  节点或随机，打开后固定不变；另有环境管理（打开/关闭/删除）和
  面板换 IP（调面板 `/api/rotate`）。详见 [adspower-app/README.md](adspower-app/README.md)。

## 快速开始

服务器（root）：

```bash
git clone <repo> /tmp/az1-suite
bash /tmp/az1-suite/gateway/install.sh
```

装完会打印面板地址、面板密码和 AZ1 填法（密码只显示这一次）。
然后在面板里加节点，点“应用”重启网关。

Mac：

```bash
git clone <repo> ~/Downloads/az1-suite
cd ~/Downloads/az1-suite/adspower-app
python3 random_window_gui.py
```

或双击 `打包成App.command` 打成 `AdsPower窗口管理器.app` 再用。
首次使用会问一次网关密码和面板密码，之后存在家目录（600 权限）。

## 安全说明

- 凭据（网关密码、面板密码、OCI 私钥）**只存在服务器和你自己的
  机器上，绝不进仓库**。装机脚本现场生成随机密码；面板密码、
  网关密码在代码里是运行时从配置文件现取的，不写死。
- 面板是**明文 HTTP**（登录密码在网络上传输可见），只在可信网络
  访问，或自己在前面加反代 + TLS。5 次输错密码会封该 IP 5 分钟。
- 网关只做 SOCKS5 CONNECT，不做 UDP/HTTP 代理；不做故障转移——
  某个上游挂了，对应 session 直接报错，不会悄悄换出口。
- 日志里不记密码。
