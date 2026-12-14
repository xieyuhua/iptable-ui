#!/usr/bin/env bash
# =================================================================================================
# firewall-ui 一键安装脚本 (Linux, systemd)
#
# 用法（在发布包目录内，root 执行）:
#   sudo ./install.sh                       # 自动生成随机登录密码
#   sudo USER_NAME=admin PASS='自定义密码' ./install.sh
#   sudo PORT=8004 PREFIX=/opt/fwui ./install.sh
#
# 安装后: systemctl status firewall-ui
#         journalctl -u firewall-ui -f
# =================================================================================================
set -euo pipefail

PREFIX="${PREFIX:-/usr/local/bin}"
DATA_DIR="${DATA_DIR:-/www/firewall}"
SCRIPT_PATH="${SCRIPT_PATH:-/www/go/new.sh}"
PORT="${PORT:-8004}"
USER_NAME="${USER_NAME:-admin}"
PASS="${PASS:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "请用 root 运行: sudo ./install.sh" >&2
  exit 1
fi

if [ ! -f ./firewall-ui ]; then
  echo "未找到 ./firewall-ui，请在发布包目录内执行本脚本" >&2
  exit 1
fi

echo ">>> 安装二进制到 $PREFIX/firewall-ui"
install -m 0755 ./firewall-ui "$PREFIX/firewall-ui"

echo ">>> 准备数据目录 $DATA_DIR"
mkdir -p "$DATA_DIR" "$DATA_DIR/backups" "$(dirname "$SCRIPT_PATH")"

if [ ! -f "$DATA_DIR/firewall.json" ] && [ -f ./firewall.json ]; then
  echo ">>> 写入默认配置 $DATA_DIR/firewall.json"
  install -m 0644 ./firewall.json "$DATA_DIR/firewall.json"
fi

if [ ! -f "$SCRIPT_PATH" ] && [ -f ./new.sh ]; then
  echo ">>> 写入默认脚本 $SCRIPT_PATH (仅供参考，正式应用请用界面/服务)"
  install -m 0755 ./new.sh "$SCRIPT_PATH"
fi

SERVICE_FILE="/etc/systemd/system/firewall-ui.service"
ACCOUNT_FILE="$DATA_DIR/account.json"

# 首次部署时初始化账号：指定 PASS 就用指定的，否则启动时随机生成并打印到 journal。
# 密码写入权限 0600 的 EnvironmentFile，避免明文出现在全局可读的 unit 文件里。
ENV_FILE=""
ENV_LINES=""
if [ ! -f "$ACCOUNT_FILE" ]; then
  if [ -n "$PASS" ]; then
    echo ">>> 使用指定账号初始化: $USER_NAME"
    ENV_FILE="$DATA_DIR/firewall-ui.env"
    umask 077
    printf 'FW_UI_USER=%s
FW_UI_PASSWORD=%s
' "$USER_NAME" "$PASS" > "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    umask 022
    ENV_LINES="EnvironmentFile=$ENV_FILE"
    echo ">>> 初始密码已写入 $ENV_FILE (权限 600)，首次启动后建议删除该文件"
  else
    echo ">>> 未指定密码，首次启动将随机生成并打印到日志："
    echo "    journalctl -u firewall-ui -n 40 | grep -A3 密码"
  fi
fi

echo ">>> 写入 systemd 服务 $SERVICE_FILE"
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Firewall UI
After=network.target

[Service]
$ENV_LINES
ExecStart=$PREFIX/firewall-ui -addr :$PORT -config $DATA_DIR/firewall.json -script $SCRIPT_PATH -backup $DATA_DIR/backups -account $ACCOUNT_FILE
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable firewall-ui.service
systemctl restart firewall-ui.service

sleep 1
echo
echo ">>> 安装完成"
systemctl --no-pager --lines=0 status firewall-ui.service || true
echo
echo "    访问地址: http://<服务器IP>:$PORT"
echo "    用户名:   $USER_NAME"
if [ -n "$PASS" ]; then
  echo "    密码:     $PASS"
else
  echo "    密码:     首次启动随机生成，查看: journalctl -u firewall-ui -n 40 | grep -A3 密码"
fi
echo "    账号文件: $ACCOUNT_FILE"
echo "    配置文件: $DATA_DIR/firewall.json"
echo "    备份目录: $DATA_DIR/backups"
echo "    查看日志: journalctl -u firewall-ui -f"
echo
echo "!! 提示: 当前管理端口 $PORT 需要在界面的「开放端口」或「白名单」中，"
echo "   否则应用规则后会把自己锁在外面。安装脚本不会自动修改防火墙。"
