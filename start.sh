#!/bin/bash
cd "$(dirname "$0")"
set -a
source /opt/coldstorage/.env
set +a
exec /opt/coldstorage/venv/bin/python /opt/coldstorage/manage.py runserver 0.0.0.0:8000
