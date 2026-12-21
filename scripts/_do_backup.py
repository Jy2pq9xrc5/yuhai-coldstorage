#!/usr/bin/env python3
"""在 Django 应用内做一致性备份（WAL-safe），由 scripts/nightly_backup.sh 调用。"""
import os, sys
os.chdir('/opt/coldstorage')
sys.path.insert(0, '/opt/coldstorage')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
import django
django.setup()
from cold_storage.system_manager import create_backup

result = create_backup('nightly', '每日自动备份')
print('create_backup ->', result)
assert result.get('success'), '备份失败: %s' % result
print('BACKUP_OK')
