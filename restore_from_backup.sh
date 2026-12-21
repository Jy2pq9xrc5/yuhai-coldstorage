#!/bin/bash
# ============================================================
# 一键还原脚本 —— 从 coldstorage_backup_20260811.tar.gz 恢复
# 使用方法: bash /opt/coldstorage/restore_from_backup.sh
# ============================================================
set -e

BACKUP=/root/coldstorage_backup_20260811.tar.gz
APP_DIR=/opt/coldstorage

if [ ! -f "" ]; then
    echo "[ERROR] 备份文件不存在: "
    exit 1
fi

echo "========================================"
echo "开始还原冷库管理系统..."
echo "备份来源: "
echo "目标目录: "
echo "========================================"

cd ""

# 1. 停止服务避免写入
echo "[1/5] 停止 gunicorn..."
supervisorctl stop coldstorage 2>/dev/null || true

# 2. 备份当前状态（二次保险）
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_NOW="coldstorage_before_restore_.tar.gz"
echo "[2/5] 二次备份当前状态为 ..."
tar czf "/root/" cold_storage templates config static data/cold_storage.db run.py manage.py check_db.py diagnose_system.py 2>/dev/null || true

# 3. 解压还原
echo "[3/5] 解压备份到 ..."
tar xzf "" --absolute-names 2>/dev/null || tar xzf "" -C / 2>/dev/null || tar xzf "" -C /opt/ 2>/dev/null

# 4. 修复权限
echo "[4/5] 修复文件权限..."
chown -R root:root "" 2>/dev/null || true
chmod -R u+rwX "" 2>/dev/null || true
if [ -f "/data/cold_storage.db" ]; then
    chmod 664 "/data/cold_storage.db"
fi

# 5. 重启服务
echo "[5/5] 重启 gunicorn..."
sleep 1
supervisorctl start coldstorage 2>/dev/null || supervisorctl restart coldstorage 2>/dev/null || nohup /venv/bin/gunicorn config.wsgi:application --bind 127.0.0.1:8000 --workers 2 --access-logfile /var/log/coldstorage/access.log --error-logfile /var/log/coldstorage/error.log > /dev/null 2>&1 &

echo "========================================"
echo "还原完成！备份文件保留在:"
echo "   (原始备份)"
echo "  /root/ (当前状态二次备份)"
echo "如果出现问题，再次运行此脚本即可恢复。"
echo "========================================"

# sleep 2 && curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/
