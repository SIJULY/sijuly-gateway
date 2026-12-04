#!/usr/bin/env bash
# AZ1 网关 + 面板一键装机（在目标服务器上用 root 跑）。
#
#   git clone <repo> /tmp/az1-suite
#   bash /tmp/az1-suite/gateway/install.sh
#
# 做完的事：
#   - 把 az1_gateway.py / panel.py / oci_client.py 装到 /opt/az1-gateway
#   - 生成随机网关密码（az1gw 与 az1gw-rand 共用）和面板密码，写进
#     upstreams.json / panel.json（600 权限）；密码只在终端显示一次
#   - 探测本机公网 IP，填进 panel.py 的 GATEWAY_PUBLIC_IP
#     （换 IP 安全闸用它判断“网关本机”那台节点）
#   - 装 systemd 服务并启动。节点在面板里加，装完先是空池子。
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_DIR=/opt/az1-gateway

command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemctl not found" >&2; exit 1; }
[ "$(id -u)" = "0" ] || { echo "请用 root 跑这个脚本" >&2; exit 1; }

rand_hex() { python3 -c "import secrets; print(secrets.token_hex(8))"; }

# --- 探测本机公网 IP -------------------------------------------------------
PUBLIC_IP=""
if command -v curl >/dev/null; then
    PUBLIC_IP="$(curl -s --max-time 10 https://api.ipify.org || true)"
    if [ -z "$PUBLIC_IP" ]; then
        # OCI 元数据（实例上一般能拿到）
        PUBLIC_IP="$(curl -s --max-time 5 -H "Authorization: Bearer Oracle" \
            http://169.254.169.254/opc/v1/instance/ 2>/dev/null \
            | python3 -c "import sys,json; print(json.load(sys.stdin).get('publicIp') or '')" 2>/dev/null || true)"
    fi
fi
if [ -z "$PUBLIC_IP" ]; then
    echo "警告：没探测到公网 IP，panel.py 里的 GATEWAY_PUBLIC_IP 保持默认值，" >&2
    echo "      装完请手动改成这台服务器的公网 IP，否则“换 IP”保护会失效。" >&2
fi

GW_PASS="$(rand_hex)"
PANEL_PASS="$(rand_hex)"

# --- 装文件 -----------------------------------------------------------------
mkdir -p "$INSTALL_DIR"
cp "$DIR/az1_gateway.py" "$DIR/panel.py" "$DIR/oci_client.py" "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR/az1_gateway.py" "$INSTALL_DIR/panel.py" "$INSTALL_DIR/oci_client.py"
cp "$DIR/az1-gateway.service" "$DIR/az1-panel.service" /etc/systemd/system/

# upstreams.json：照模板生成，只填两个共用密码
python3 - "$DIR/upstreams.example.json" "$INSTALL_DIR/upstreams.json" "$GW_PASS" <<'PYEOF'
import json, sys
src, dst, pw = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, encoding="utf-8") as fh:
    cfg = json.load(fh)
cfg.setdefault("users", {})["az1gw"] = pw
cfg["users"]["az1gw-rand"] = pw
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
PYEOF
chmod 600 "$INSTALL_DIR/upstreams.json"

# panel.json：面板登录密码
python3 - "$INSTALL_DIR/panel.json" "$PANEL_PASS" <<'PYEOF'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump({"password": sys.argv[2]}, fh)
    fh.write("\n")
PYEOF
chmod 600 "$INSTALL_DIR/panel.json"

# 公网 IP 填进 panel.py
if [ -n "$PUBLIC_IP" ]; then
    sed -i "s|^GATEWAY_PUBLIC_IP = .*|GATEWAY_PUBLIC_IP = \"$PUBLIC_IP\"  # the box this panel/gateway runs on|" \
        "$INSTALL_DIR/panel.py"
fi

# OCI 换 IP 需要 cryptography 或 openssl 二选一；都没有只警告（网关/面板照常跑）
if ! python3 -c "import cryptography" 2>/dev/null && ! command -v openssl >/dev/null; then
    echo "警告：没找到 cryptography（pip）也没有 openssl 命令，OCI 换 IP 功能不可用；" >&2
    echo "      需要的话装一个：pip install cryptography，或 apt install openssl。" >&2
fi

# --- 起服务 -----------------------------------------------------------------
systemctl daemon-reload
systemctl enable --now az1-gateway az1-panel
sleep 2
for svc in az1-gateway az1-panel; do
    if [ "$(systemctl is-active "$svc")" != "active" ]; then
        echo "$svc 启动失败：journalctl -u $svc -n 50" >&2
        exit 1
    fi
done

# 面板登录页应返回 200
if command -v curl >/dev/null; then
    code="$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 http://127.0.0.1:15973/ || echo 000)"
    [ "$code" = "200" ] || { echo "面板没起来（本机 15973 返回 $code）" >&2; exit 1; }
fi

echo
echo "装好了。密码只显示这一次，请记好："
echo "  面板地址：http://${PUBLIC_IP:-<服务器公网IP>}:15973"
echo "  面板密码：$PANEL_PASS"
echo "  AZ1 填法：${PUBLIC_IP:-<服务器公网IP>}:15971:az1gw:$GW_PASS"
echo "  通用 SOCKS5：socks5://az1gw-rand:$GW_PASS@${PUBLIC_IP:-<服务器公网IP>}:15971"
echo
echo "下一步：在面板里加节点（SOCKS5 上游），点“应用”重启网关。"
echo "节点加好后，Mac 端用 adspower-app/ 里的 AdsPower 窗口管理器开窗口。"
