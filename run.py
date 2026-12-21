#!/usr/bin/env python3
import os
import sys

# 设置路径
os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.getcwd())

# 设置 Django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

# 启动 Django 服务器
if __name__ == '__main__':
    from django.core.management import execute_from_command_line
    execute_from_command_line(['manage.py', 'runserver', '0.0.0.0:8000'])