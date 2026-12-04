#!/bin/bash
# 把「AdsPower窗口管理器」打包成真正的 Mac App（PyInstaller，--windowed 单文件）
#
# 为什么要打包：AppleScript 套壳启动 tkinter 窗口，在这台 Mac 上只出框、
# 不画内容；打成真正的 .app 后它是正经的图形程序，不会再空白。
#
# 用法：先 chmod +x 打包成App.command，再双击它，等 1-3 分钟，
# dist/AdsPower窗口管理器.app 就是成品，拖到桌面就能用。
# 第一次打开如果提示无法验证开发者：右键点它 -> 打开，点一次就行。
set -e
cd "$(dirname "$0")"
echo "== AdsPower窗口管理器打包 =="

# 找一个能用的 python3
PY=""
for c in python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if "$c" --version >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then echo "找不到 python3"; read -p "按回车关闭"; exit 1; fi
echo "用 $PY（$($PY --version)）"

# 建打包专用 venv（已有就复用），装 PyInstaller
if [ ! -x ".venv-build/bin/python" ]; then
  echo "新建打包环境 .venv-build ..."
  "$PY" -m venv .venv-build || { echo "建 venv 失败"; read -p "按回车关闭"; exit 1; }
fi
.venv-build/bin/python -m pip install --quiet --upgrade pip pyinstaller || { echo "装 PyInstaller 失败（检查网络）"; read -p "按回车关闭"; exit 1; }

echo "开始打包（1-3 分钟）..."
.venv-build/bin/pyinstaller --noconfirm --clean --windowed --onefile \
  --name "AdsPower窗口管理器" \
  --add-data "adspower-random-open.py:." \
  random_window_gui.py

echo ""
echo "打包完成：dist/AdsPower窗口管理器.app"
echo "把它拖到桌面就可以用了。"
echo "第一次打开如果提示无法验证开发者：右键点它 -> 打开，点一次就行。"
read -p "按回车关闭"
