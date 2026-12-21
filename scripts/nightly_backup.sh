#!/usr/bin/env bash
# 冷库系统每日自动备份：WAL-safe 调用应用内 create_backup；保留最近 14 份自动备份
set -euo pipefail
cd /opt/coldstorage
LOG=/var/log/coldstorage/auto_backup.log
exec >> "$LOG" 2>&1
echo "=== nightly backup start $(date -u) ==="
/opt/coldstorage/venv/bin/python /opt/coldstorage/scripts/_do_backup.py
echo "=== prune: 保留最近 14 份自动备份 ==="
cd data/backup
# 创建时间倒序，第 15 名及以后删除
for pre in nightly_ auto_ backup_nightly_; do
  ls -1t "${pre}"* 2>/dev/null | tail -n +15 | xargs -r rm -rf --
done
echo "=== disk ==="; df -h / | tail -1
echo "=== nightly backup end $(date -u) ==="
