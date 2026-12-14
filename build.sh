#!/usr/bin/env bash
# =================================================================================================
# 一键构建：前端 → 多平台交叉编译 → 每个平台生成发布包（含 new.sh 与安装脚本）→ SHA256 校验
#
# 用法:
#   ./build.sh                  # 构建全部平台
#   ./build.sh linux/amd64      # 只构建指定平台（可写多个）
#   PLATFORMS="linux/amd64 windows/amd64" ./build.sh
#   VERSION=1.2.3 ./build.sh    # 指定版本号
#
# 产物: dist/
#   firewall-ui-<version>-linux-amd64/
#       firewall-ui
#       new.sh                 # 默认配置渲染出的防火墙脚本（可直接手工执行）
#       firewall.json          # 默认配置
#       install.sh             # 一键安装 systemd 服务
#       README.md
#       SHA256SUMS
#   firewall-ui-<version>-<os>-<arch>.tar.gz   (Windows 为 .zip)
#   SHA256SUMS                                  (全部发布包的校验和)
# =================================================================================================
set -euo pipefail

cd "$(dirname "$0")"

VERSION="${VERSION:-$(date +%Y%m%d)}"
OUT="dist"
APP="firewall-ui"

# 默认平台列表。Linux 为主要目标；arm 适配树莓派/ARM 服务器；Windows 仅前端可用（无 iptables）。
DEFAULT_PLATFORMS="
linux/amd64
linux/arm64
linux/arm
linux/386
freebsd/amd64
windows/amd64
windows/386
darwin/amd64
darwin/arm64
"

if [ "$#" -gt 0 ]; then
  PLATFORMS="$*"
elif [ -n "${PLATFORMS:-}" ]; then
  PLATFORMS="$PLATFORMS"
else
  PLATFORMS="$DEFAULT_PLATFORMS"
fi

# ---- 依赖检查 ---------------------------------------------------------------------------------
need() { command -v "$1" >/dev/null 2>&1 || { echo "缺少依赖: $1" >&2; exit 1; }; }
need go
need node
need npm
need sha256sum

# 打包 zip：优先 zip，其次 PowerShell，最后 Windows 自带 bsdtar。
make_zip() {
  local src="$1"    # 待压缩目录的父目录
  local name="$2"   # 目录名（压缩包内根目录）
  local dest="$3"   # 输出 zip 完整路径
  if command -v zip >/dev/null 2>&1; then
    (cd "$src" && zip -qr "$dest" "$name")
  elif command -v powershell.exe >/dev/null 2>&1; then
    local win_src win_dest
    win_src="$(cygpath -w "$src/$name" 2>/dev/null || echo "$src/$name")"
    win_dest="$(cygpath -w "$dest" 2>/dev/null || echo "$dest")"
    powershell.exe -NoProfile -Command \
      "Compress-Archive -Path '$win_src' -DestinationPath '$win_dest' -Force" >/dev/null
  elif command -v tar.exe >/dev/null 2>&1; then
    (cd "$src" && tar.exe -a -c -f "$dest" "$name")
  else
    echo "无法创建 zip（缺少 zip/PowerShell/bsdtar）" >&2
    return 1
  fi
}

echo ">>> 版本: $VERSION"

# ---- 1. 构建前端 ------------------------------------------------------------------------------
echo ">>> 构建前端 (Vue/Vite)…"
if [ ! -d web/node_modules ]; then
  (cd web && npm install --no-audit --no-fund)
fi
(cd web && npm run build)

# 前端必须真实存在，否则 go:embed 会打包进占位内容。
if [ ! -f web/dist/index.html ]; then
  echo "前端构建失败: web/dist/index.html 不存在" >&2
  exit 1
fi

# ---- 2. 预生成脚本与默认配置 ------------------------------------------------------------------
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo ">>> 编译宿主机工具以导出默认脚本…"
HOST_GOOS="$(go env GOOS)"
HOST_GOARCH="$(go env GOARCH)"
BIN_SUFFIX=""
[ "$HOST_GOOS" = "windows" ] && BIN_SUFFIX=".exe"
go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$TMP/$APP-host$BIN_SUFFIX" .

# 先让程序生成默认配置（不存在时自动创建），再由它渲染出 new.sh。
"$TMP/$APP-host$BIN_SUFFIX" -config "$TMP/firewall.json" -script "$TMP/tmp-new.sh" \
  -backup "$TMP/tmp-backups" -addr 127.0.0.1:0 &
HOST_PID=$!
for _ in $(seq 1 50); do
  [ -f "$TMP/firewall.json" ] && break
  sleep 0.1
done
kill "$HOST_PID" 2>/dev/null || true
wait "$HOST_PID" 2>/dev/null || true

if [ ! -f "$TMP/firewall.json" ]; then
  echo "生成默认配置失败" >&2
  exit 1
fi
"$TMP/$APP-host$BIN_SUFFIX" -print-script -config "$TMP/firewall.json" > "$TMP/new.sh"

mkdir -p "$OUT"
rm -f "$OUT"/SHA256SUMS

# ---- 3. 逐平台编译 + 打包 ---------------------------------------------------------------------
echo ">>> 开始多平台构建…"
for PLAT in $PLATFORMS; do
  GOOS="${PLAT%%/*}"
  GOARCH="${PLAT##*/}"
  [ -z "$GOOS" ] && continue
  [ -z "$GOARCH" ] && GOARCH=amd64

  BIN_NAME="$APP"
  [ "$GOOS" = "windows" ] && BIN_NAME="$APP.exe"

  PKG_NAME="$APP-$VERSION-$GOOS-$GOARCH"
  PKG_DIR="$TMP/$PKG_NAME"

  echo "  - $PKG_NAME"
  mkdir -p "$PKG_DIR"

  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$PKG_DIR/$BIN_NAME" .

  cp "$TMP/new.sh" "$PKG_DIR/new.sh"
  cp "$TMP/firewall.json" "$PKG_DIR/firewall.json"
  cp README.md "$PKG_DIR/README.md"
  chmod +x "$PKG_DIR/new.sh" 2>/dev/null || true
  chmod +x "$PKG_DIR/$BIN_NAME" 2>/dev/null || true

  # 安装脚本：Linux 平台附带（其他平台放一个说明）
  if [ "$GOOS" = "linux" ]; then
    cp deploy/install.sh "$PKG_DIR/install.sh"
    chmod +x "$PKG_DIR/install.sh"
  else
    cat > "$PKG_DIR/install.txt" <<EOF
该平台 ($GOOS/$GOARCH) 无 iptables/ipset，仅可运行 Web 界面（配置编辑/脚本预览/备份）。
在 Linux 上部署请使用 linux/amd64 或 linux/arm64 包。
EOF
  fi

  # 包内校验和
  ( cd "$PKG_DIR" && sha256sum ./* 2>/dev/null | sed 's# \./# #' > SHA256SUMS )

  # 归档
  if [ "$GOOS" = "windows" ]; then
    make_zip "$TMP" "$PKG_NAME" "$TMP/$PKG_NAME.zip"
    cp "$TMP/$PKG_NAME.zip" "$OUT/"
    ART="$OUT/$PKG_NAME.zip"
  else
    (cd "$TMP" && tar -czf "$PKG_NAME.tar.gz" "$PKG_NAME")
    cp "$TMP/$PKG_NAME.tar.gz" "$OUT/"
    ART="$OUT/$PKG_NAME.tar.gz"
  fi

  ( cd "$OUT" && sha256sum "$(basename "$ART")" >> SHA256SUMS )
done

# ---- 4. 汇总 ----------------------------------------------------------------------------------
echo
echo ">>> 构建完成，产物位于 $OUT/:"
ls -lh "$OUT" | sed 's/^/    /'
echo
echo ">>> 校验和:"
cat "$OUT/SHA256SUMS" | sed 's/^/    /'
