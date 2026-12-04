# AZ1 代理网关（SOCKS5 session 分流）+ 节点管理面板

## 这是什么

一个小 SOCKS5 转发器（`az1_gateway.py`，纯 Python 标准库），解决
“多台固定 IP 的自建节点，一条线背后没有 IP 池，换 session 后缀也
换不出新 IP”的问题：网关按用户名里的 `-session-xxxx`（或 `-sid-xxxx`）
后缀把流量分到不同上游节点，同一个后缀永远落同一台；不带后缀落
第一台；用户名 `az1gw-rand` 是随机口——每条连接随机挑一台。
网关只路由 `enabled` 的上游（缺字段默认启用）。

节点管理面板 `panel.py`（同样纯标准库，单文件 + 内联 HTML）：
节点增删改 + 启用/停用、单个节点测出口 IP、session 预览、改密码、
用后换 IP。面板只改 `upstreams.json` 里的 `upstreams` 一段，
`listen` 和 `users` 不动；点“应用”才重启网关。

## 安装

在目标服务器上用 root 跑：

```bash
git clone <repo> /tmp/az1-suite
bash /tmp/az1-suite/gateway/install.sh
```

脚本会：装文件到 `/opt/az1-gateway`、生成随机网关密码和面板密码
（写进 `upstreams.json` / `panel.json`，600 权限，终端只显示一次）、
探测本机公网 IP 填进 `panel.py`、装 systemd 服务并启动。
装完先是空池子，在面板里加节点。

依赖：Python 3（标准库即可），systemd，`curl`（装机时探测 IP 用）。
OCI 换 IP 额外需要 `cryptography`（pip）或 `openssl` 命令，二选一；
都没有也能装，只是换 IP 功能不可用。

手动装也行：把 `az1_gateway.py`、`panel.py`、`oci_client.py` 拷到
`/opt/az1-gateway`，照 `upstreams.example.json` 写 `upstreams.json`
（`az1gw` 与 `az1gw-rand` 用同一个密码），写 `panel.json`
（`{"password": "..."}`，600 权限），把两个 `.service` 文件拷到
`/etc/systemd/system/`，`systemctl daemon-reload && systemctl enable --now az1-gateway az1-panel`。
面板启动时缺 `panel.json` 或 `upstreams.json` 会直接退出（exit 2）。

## 面板

地址：`http://<服务器公网IP>:15973`，单密码登录。密码只存在
服务器 `/opt/az1-gateway/panel.json` 里（600 权限），不在仓库里。
登录 5 次失败会封该 IP 5 分钟。

面板功能：状态（网关 active 与否、监听端口、节点数、AZ1 填法）、
节点增删改 + 启用/停用（协议固定 socks5）、单个节点测出口 IP
（经该节点 SOCKS5 连 api.ipify.org）、表单值不保存直接测、
session 预览（和网关同一规则 sha256 % 启用节点数）、改密码。
改密码后所有登录态失效。页面每 30 秒自动刷新一次状态、节点
表和换 IP 记录（App 或别处改了配置也能同步显示，状态卡里有
“刷新 HH:MM:SS”）；刷新只重绘表格和状态，不动正在填的表单。

状态卡另有三行复制：AZ1 填法（`host:port:az1gw:密码`）、通用
SOCKS5（`socks5://az1gw-rand:密码@host:port`，随机口）、HY2 随机
（配了 HY2 前端时才显示，密码实时读 sing-box 配置）。

## AZ1 里怎么填

AZ1 的 socks5 那行填面板状态卡给的 AZ1 填法，形如
`<服务器IP>:15971:az1gw:<密码>`。设置页把“一号一 IP”勾打上：
不开它，所有浏览器共用一个用户名（没有 session 后缀），全落到
第一个上游。

分流规则：`int.from_bytes(sha256(后缀)[:8], 'big') % 启用节点数`。
池子变了（增删节点、改顺序、停用）会重新哈希，后缀到出口的
对应关系会变，只在没跑单的时候改池子。

## 用后换 IP（OCI）

面板把 CloudManager 的 CHANGEIP 步骤搬了过来（`oci_client.py`，
OCI REST 签名，不用 oci SDK）：实例须 RUNNING → 找主私有 IP →
删临时公网 IP（保留 IP 拒绝）→ 建新临时 IP → 节点主机改成新 IP →
重启网关 → 测通。节点里填了“域名”且面板配了 Cloudflare Token
的，换完还会自动把该域名的 A 记录改成新 IP（见下面）。

- **OCI 账号**：面板里“OCI 账号”卡手动录入（别名、区域、租户
  OCID、用户 OCID、指纹、私钥 PEM），只存本机
  `oci_accounts.json`（600 权限），私钥保存后不再回显。不用就
  空着，网关照常跑。
- **导入账号文件**：OCI 账号卡里“导入账号文件”，选 CloudManager
  桌面版导出的 `oci_profiles_backup.json`：同别名跳过不覆盖，
  缺字段或私钥不是 PEM 的跳过，超过 5 MB 拒绝；只接受用户亲手
  选的这一个文件，私钥不回显、不写日志。未登录调接口会被拦。
- **节点绑定**：节点行选 OCI 账号、填实例 OCID（可“拉取该账号
  的实例”选），再勾“用完自动换 IP”。
- **手动换 IP**：节点行“换 IP”按钮，点一次换一次（也是 Mac 端
  AdsPower 窗口管理器调的同一个接口 `POST /api/rotate`）。
- **自动触发**：网关把每节点的使用情况写 `usage.json`（在用连接
  数、最后一次连接结束时间），面板每 30 秒检查：用过、无在用
  连接、空闲满 10 分钟（面板里可改 0–120，0 = 不按空闲自动换）
  才换。精确触发是 `POST /api/account_finished`（token 在面板里
  显示，跑完一个号后带 suffix 或 node 调）。失败后 10 分钟内不
  自动重试；换 IP 记录留在面板里。
- **保护**：换之前先读实例和当前公网 IP，保留 IP 和网关本机那台
  直接拒绝；有连接在用时不换；每节点一把锁。
- **Cloudflare 域名（可选）**：节点里填“域名”（如
  `node1.example.com`），面板“Cloudflare”卡里填 API Token
  （权限 `Zone:DNS:Edit` + `Zone:Zone:Read`，“Edit zone DNS”
  模板就带这两个），Token 只存本机 `cloudflare.json`（600
  权限），保存后不再回显，卡里有“验证”按钮。换 IP 成功后自动
  把该域名的 A 记录改成新 IP（没有就新建一条；代理状态和 TTL
  保持原样；已经是新 IP 就不动）。没填域名或没配 Token 的节点
  不受影响；DNS 更新失败不影响换 IP 本身，结果写在换 IP 的返回
  信息和换 IP 记录里。实现在 `cloudflare.py`（纯标准库），
  测试见 `test_cloudflare.py`（mock API，7 项）。

## 加节点

首选面板里加。手动加也行：改服务器
`/opt/az1-gateway/upstreams.json` 的 `upstreams`（每行
`{"name": ..., "host": ..., "port": ..., "user": ..., "pass": ...,
"enabled": true}`，无账号密码写 null；换 IP 后要自动改域名的
再加 `"domain": "node1.example.com"`），然后
`systemctl restart az1-gateway`。

## HY2 前端（可选）

网关本身是 SOCKS5；HY2 前端是另一层（sing-box 的 hysteria2
inbound 转 SOCKS5 上游），给不支持 SOCKS5 的客户端用。
sing-box 的 hysteria2 inbound 认用户只认**密码串**，不拆
`user:pass`，所以“用户名分流”走不通，做法是一口一个端口：
每个 inbound 一个端口、对应一个上游（另加一个随机口）。
端口须是安全列表放行的段；面板的 HY2 随机行读
`/opt/hy2-gateway/config.json` 里第一个 inbound 的密码，配不到
时该行隐藏。随机口是每条连接随机，不是按会话固定——要“打开时
随机、打开后固定”，须每个环境用自己的固定后缀。

## 测试

```bash
cd gateway && python3 test_gateway.py
cd gateway && python3 test_cloudflare.py  # Cloudflare DNS（mock API）
```

本地起两个 forwarder + 一个网关，验证：同后缀落同一上游、
不同后缀分流、域名/IPv4 目标通、不带后缀走第一个上游、密码错
拒绝、上游挂了快速报错不卡住。应为 6/6 通过。

## 注意事项

- 网关**不做故障转移**：某个上游挂了，对应 session 直接报错，
  不会悄悄换到另一个出口（换了就等于账号中途换 IP）。
- 只支持 SOCKS5 CONNECT，不支持 UDP/HTTP 代理。
- 日志：`journalctl -u az1-gateway -f` / `journalctl -u az1-panel -f`。
  日志里不记密码。
- 凭据只存在服务器的配置文件里（`/opt/az1-gateway/*.json`），
  不要发到别处；`panel.py` 里的 `GATEWAY_PUBLIC_IP` 是本机公网
  IP（装机脚本自动填），`HY2_HOST` 是 HY2 随机口的域名，按需改。
