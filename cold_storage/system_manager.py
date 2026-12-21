"""
冷库系统 - 系统管理模块
包含：数据归档、操作日志、自动备份功能
"""

import json
import os
import re
import shutil
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
import gzip

# 数据目录
DATA_DIR = Path(__file__).parent.parent / 'data'
DB_PATH = DATA_DIR / 'cold_storage.db'
ARCHIVE_DIR = DATA_DIR / 'archive'
BACKUP_DIR = DATA_DIR / 'backup'
LOGS_DIR = DATA_DIR / 'logs'

# 确保目录存在
ARCHIVE_DIR.mkdir(exist_ok=True)
BACKUP_DIR.mkdir(exist_ok=True)
LOGS_DIR.mkdir(exist_ok=True)

# 配置
ARCHIVE_AGE_DAYS = 365  # 超过365天的数据归档
BACKUP_RETENTION_DAYS = 30  # 备份保留30天
LOG_RETENTION_DAYS = 90  # 日志保留90天
MAX_JSON_SIZE_MB = 10  # JSON文件超过10MB时提醒

# 2026-10-11 P1-2 安全加固：备份名白名单（防路径穿越）
# 覆盖现有全部命名：backup_{manual,auto,safety,nightly,upgrade,f1f2f3,...}_{YYYYMMDD}_{HHMMSS}
# 及 .db 后缀的旧备份。拒绝 ../、绝对路径、空字节等一切注入。
BACKUP_NAME_RE = re.compile(r'^[A-Za-z0-9_\-\.]{1,128}$')
# 导出/导入目标目录白名单根：只允许落在数据目录下（含其一级子目录，如 data/exports）
EXPORT_ROOT = DATA_DIR


def _safe_backup_path(backup_name):
    """校验备份名并返回 BACKUP_DIR 内的完整路径；非法返回 (None, 错误信息)"""
    if not backup_name or not isinstance(backup_name, str):
        return None, '备份名不能为空'
    if not BACKUP_NAME_RE.match(backup_name) or '..' in backup_name or backup_name.startswith('.'):
        return None, '备份名包含非法字符'
    p = (BACKUP_DIR / backup_name).resolve()
    if not str(p).startswith(str(BACKUP_DIR.resolve())):
        return None, '备份路径非法'
    return p, None


def _safe_export_dir(export_path):
    """校验导出目录：只允许在数据目录内；空值默认 data/exports。
    返回 (Path, 错误信息)"""
    if export_path is None or (isinstance(export_path, str) and not export_path.strip()):
        export_path = 'exports'
    if not isinstance(export_path, str) or len(export_path) > 512:
        return None, '导出路径非法'
    if '\x00' in export_path:
        return None, '导出路径非法'
    p = Path(os.path.expanduser(export_path))
    if not p.is_absolute():
        p = DATA_DIR / p
    p = p.resolve()
    root = EXPORT_ROOT.resolve()
    if p != root and root not in p.parents:
        return None, '导出路径必须在数据目录内'
    return p, None


def _safe_import_file(import_file):
    """校验导入的zip文件路径：只允许在数据目录内；返回 (Path, 错误信息)"""
    if not import_file or not isinstance(import_file, str) or len(import_file) > 512:
        return None, '导入路径非法'
    if '\x00' in import_file:
        return None, '导入路径非法'
    p = Path(os.path.expanduser(import_file))
    if not p.is_absolute():
        p = DATA_DIR / p
    p = p.resolve()
    root = EXPORT_ROOT.resolve()
    if p == root or root not in p.parents:
        return None, '导入文件必须在数据目录内'
    return p, None


def load_json_file(filename):
    """加载JSON文件"""
    filepath = DATA_DIR / filename
    if not filepath.exists():
        return []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)
    except:
        return []


def save_json_file(filename, data):
    """保存JSON文件"""
    filepath = DATA_DIR / filename
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def get_file_size_mb(filepath):
    """获取文件大小(MB)"""
    if not filepath.exists():
        return 0
    return filepath.stat().st_size / (1024 * 1024)


# ==================== 操作日志 ====================

def _sanitize_ip(ip_address: str) -> str:
    """过滤非法IP值，防止日志伪造"""
    if not ip_address:
        return ''
    import re
    # 只允许合法IPv4/IPv6格式
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ipv4_pattern, ip_address):
        parts = ip_address.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            return ip_address
    # 合法的IPv6简写
    if ':' in ip_address:
        return '0.0.0.0'  # 代理场景，记录为不可信地址
    return ''


def log_operation(operator_id, operator_name, action, details, ip_address=''):
    """记录操作日志
    
    Args:
        operator_id: 操作员ID
        operator_name: 操作员姓名
        action: 操作类型 (如: '入库', '出库', '删除客户', '编辑入库单')
        details: 操作详情字典
        ip_address: IP地址（会自动过滤非法格式）
    """
    try:
        log_file = LOGS_DIR / f"operations_{datetime.now().strftime('%Y%m')}.json"
        
        # 加载现有日志
        logs = []
        if log_file.exists():
            try:
                with open(log_file, 'r', encoding='utf-8') as f:
                    logs = json.load(f)
            except:
                logs = []
        
        # 添加新日志（IP 已过滤）
        log_entry = {
            'id': len(logs) + 1,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'operator_id': operator_id,
            'operator_name': operator_name,
            'action': action,
            'details': details,
            'ip_address': _sanitize_ip(ip_address)
        }
        logs.append(log_entry)
        
        # 保存日志
        with open(log_file, 'w', encoding='utf-8') as f:
            json.dump(logs, f, ensure_ascii=False, indent=2)
            
        return True
    except Exception as e:
        print(f"记录日志失败: {e}")
        return False


def get_operation_logs(start_date=None, end_date=None, operator_id=None, action=None, limit=100, offset=0):
    """获取操作日志
    
    Args:
        start_date: 开始日期 (YYYY-MM-DD)
        end_date: 结束日期 (YYYY-MM-DD)
        operator_id: 操作员ID筛选
        action: 操作类型筛选
        limit: 返回条数限制
        offset: 偏移量（用于分页）
    """
    import datetime
    
    logs = []
    
    # 默认显示最近1天
    today = datetime.date.today()
    if not start_date and not end_date:
        start_date = (today - datetime.timedelta(days=1)).strftime('%Y-%m-%d')
        end_date = today.strftime('%Y-%m-%d')
    
    # 获取所有日志文件
    log_files = sorted(LOGS_DIR.glob('operations_*.json'), reverse=True)
    
    for log_file in log_files:
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                file_logs = json.load(f)
                logs.extend(file_logs)
        except:
            continue
    
    # 筛选
    filtered_logs = []
    for log in logs:
        log_time = log.get('timestamp', '')
        
        # 日期筛选
        if start_date and log_time < start_date:
            continue
        if end_date and log_time > end_date + ' 23:59:59':
            continue
        
        # 操作员筛选
        if operator_id and str(log.get('operator_id')) != str(operator_id):
            continue
        
        # 操作类型筛选
        if action and action not in log.get('action', ''):
            continue
        
        filtered_logs.append(log)
    
    # 按时间倒序
    filtered_logs.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    
    # 返回总数和分页数据
    total = len(filtered_logs)
    paged = filtered_logs[offset:offset + limit]
    
    return {'logs': paged, 'total': total, 'limit': limit, 'offset': offset}


def cleanup_old_logs():
    """清理过期日志"""
    try:
        cutoff_date = datetime.now() - timedelta(days=LOG_RETENTION_DAYS)
        deleted_count = 0
        
        for log_file in LOGS_DIR.glob('operations_*.json'):
            # 从文件名提取年月
            try:
                file_ym = log_file.stem.replace('operations_', '')
                file_date = datetime.strptime(file_ym, '%Y%m')
                if file_date < cutoff_date:
                    log_file.unlink()
                    deleted_count += 1
            except:
                continue
        
        return {'success': True, 'deleted': deleted_count}
    except Exception as e:
        return {'success': False, 'error': str(e)}


# ==================== 数据备份 ====================

def create_backup(backup_type='manual', description=''):
    """创建数据备份
    
    Args:
        backup_type: 备份类型 (manual/auto/upgrade)
        description: 备份描述
    """
    try:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_name = f"backup_{backup_type}_{timestamp}"
        backup_path = BACKUP_DIR / backup_name
        backup_path.mkdir(exist_ok=True)
        
        # 备份SQLite数据库文件
        backed_up_files = []
        if DB_PATH.exists():
            # WAL checkpoint确保所有写入落盘
            try:
                conn = sqlite3.connect(str(DB_PATH), timeout=10)
                conn.execute('PRAGMA wal_checkpoint(FULL)')
                conn.close()
            except Exception:
                pass
            db_backup = backup_path / 'cold_storage.db'
            shutil.copy2(str(DB_PATH), str(db_backup))
            # 附带WAL文件（如果有）
            wal_path = Path(str(DB_PATH) + '-wal')
            if wal_path.exists():
                shutil.copy2(str(wal_path), str(backup_path / 'cold_storage.db-wal'))
            backed_up_files = ['cold_storage.db']
        
        # 保存备份信息
        backup_info = {
            'name': backup_name,
            'type': backup_type,
            'description': description,
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'files': backed_up_files,
            'path': str(backup_path)
        }
        
        info_file = backup_path / 'backup_info.json'
        with open(info_file, 'w', encoding='utf-8') as f:
            json.dump(backup_info, f, ensure_ascii=False, indent=2)
        
        return {'success': True, 'backup': backup_info}
    except Exception as e:
        return {'success': False, 'error': str(e)}


def restore_backup(backup_name):
    """恢复数据备份
    
    Args:
        backup_name: 备份名称
    """
    try:
        backup_path, err = _safe_backup_path(backup_name)
        if err:
            return {'success': False, 'error': err}
        if not backup_path.exists():
            return {'success': False, 'error': '备份不存在'}
        
        # 先创建当前数据的备份（防止恢复失败）
        safety_backup = create_backup('safety', '恢复前自动备份')
        if not safety_backup['success']:
            return {'success': False, 'error': '创建安全备份失败'}
        
        # 恢复SQLite数据库
        src_db = backup_path / 'cold_storage.db'
        if not src_db.exists():
            return {'success': False, 'error': f'备份文件中找不到 cold_storage.db'}
        
        # 关闭当前连接（通过删除WAL文件强制断开）
        wal_path = Path(str(DB_PATH) + '-wal')
        shm_path = Path(str(DB_PATH) + '-shm')
        for p in [wal_path, shm_path]:
            if p.exists():
                p.unlink()
        
        shutil.copy2(str(src_db), str(DB_PATH))
        
        return {'success': True, 'message': '恢复成功，请刷新页面', 'safety_backup': safety_backup['backup']['name']}
    except Exception as e:
        return {'success': False, 'error': str(e)}


def get_backup_list():
    """获取备份列表（兼容子目录和文件两种格式）"""
    # 确保备份目录存在
    BACKUP_DIR.mkdir(exist_ok=True)
    
    backups = []
    seen = set()  # 去重
    
    for entry in BACKUP_DIR.iterdir():
        info = None
        # 格式1: 子目录（backup_info.json）
        if entry.is_dir():
            info_file = entry / 'backup_info.json'
            if info_file.exists():
                try:
                    with open(info_file, 'r', encoding='utf-8') as f:
                        info = json.load(f)
                except:
                    continue
        # 格式2: 文件直接存储（backup_ts_name.json 或 name_ts.json）
        elif entry.is_file() and entry.suffix == '.json':
            # 尝试两种格式: 20260410_020301_name.json 或 name_20260410_020301.json
            m = re.match(r'^(\d{8}_\d{6})_(.+)\.json$', entry.name)
            if m:
                ts, original_name = m.groups()
                ts_dt = datetime.strptime(ts, "%Y%m%d_%H%M%S")
                info = {
                    "name": entry.stem,  # 不含扩展名
                    "type": "manual",
                    "description": f"备份文件（{original_name}）",
                    "created_at": ts_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "files": [entry.name]
                }
            else:
                # 兼容格式: name_20260410_020301.json
                m2 = re.match(r'^(.+)_(\d{8}_\d{6})\.json$', entry.name)
                if m2:
                    original_name, ts = m2.groups()
                    ts_dt = datetime.strptime(ts, "%Y%m%d_%H%M%S")
                    info = {
                        "name": entry.stem,
                        "type": "manual",
                        "description": f"备份文件（{original_name}）",
                        "created_at": ts_dt.strftime("%Y-%m-%d %H:%M:%S"),
                        "files": [entry.name]
                    }
        
        if info and info["name"] not in seen:
            backups.append(info)
            seen.add(info["name"])
    
    # 按时间倒序
    backups.sort(key=lambda x: x.get('created_at', ''), reverse=True)
    return backups


def delete_backup(backup_name):
    """删除备份"""
    try:
        backup_path, err = _safe_backup_path(backup_name)
        if err:
            return {'success': False, 'error': err}
        if not backup_path.exists():
            return {'success': False, 'error': '备份不存在'}
        
        shutil.rmtree(backup_path)
        return {'success': True}
    except Exception as e:
        return {'success': False, 'error': str(e)}


def cleanup_old_backups():
    """清理过期备份"""
    try:
        cutoff_date = datetime.now() - timedelta(days=BACKUP_RETENTION_DAYS)
        deleted_count = 0
        
        for backup_dir in BACKUP_DIR.iterdir():
            if backup_dir.is_dir():
                info_file = backup_dir / 'backup_info.json'
                if info_file.exists():
                    try:
                        with open(info_file, 'r', encoding='utf-8') as f:
                            info = json.load(f)
                            created = datetime.strptime(info['created_at'], '%Y-%m-%d %H:%M:%S')
                            if created < cutoff_date and info.get('type') == 'auto':
                                shutil.rmtree(backup_dir)
                                deleted_count += 1
                    except:
                        continue
        
        return {'success': True, 'deleted': deleted_count}
    except Exception as e:
        return {'success': False, 'error': str(e)}


def auto_backup():
    """自动备份（每天执行）"""
    return create_backup('auto', '系统自动备份')


# ==================== 数据归档 ====================

def archive_old_data(archive_date=None):
    """归档旧数据
    
    Args:
        archive_date: 归档截止日期，默认365天前
    """
    try:
        if archive_date is None:
            archive_date = datetime.now() - timedelta(days=ARCHIVE_AGE_DAYS)
        else:
            archive_date = datetime.strptime(archive_date, '%Y-%m-%d')
        
        archive_timestamp = archive_date.strftime('%Y%m%d')
        archived_records = {'stock_in': 0, 'stock_out': 0}
        
        # 归档入库记录
        stock_in = load_json_file('stock_in.json')
        active_records = []
        archive_records = []
        
        for record in stock_in:
            record_date = record.get('created_at', '')[:10]
            try:
                if record_date and datetime.strptime(record_date, '%Y-%m-%d') < archive_date:
                    archive_records.append(record)
                else:
                    active_records.append(record)
            except:
                active_records.append(record)
        
        if archive_records:
            archive_file = ARCHIVE_DIR / f"stock_in_archive_{archive_timestamp}.json.gz"
            with gzip.open(archive_file, 'wt', encoding='utf-8') as f:
                json.dump(archive_records, f, ensure_ascii=False)
            save_json_file('stock_in.json', active_records)
            archived_records['stock_in'] = len(archive_records)
        
        # 归档出库记录
        stock_out = load_json_file('stock_out.json')
        active_records = []
        archive_records = []
        
        for record in stock_out:
            record_date = record.get('created_at', '')[:10]
            try:
                if record_date and datetime.strptime(record_date, '%Y-%m-%d') < archive_date:
                    archive_records.append(record)
                else:
                    active_records.append(record)
            except:
                active_records.append(record)
        
        if archive_records:
            archive_file = ARCHIVE_DIR / f"stock_out_archive_{archive_timestamp}.json.gz"
            with gzip.open(archive_file, 'wt', encoding='utf-8') as f:
                json.dump(archive_records, f, ensure_ascii=False)
            save_json_file('stock_out.json', active_records)
            archived_records['stock_out'] = len(archive_records)
        
        return {
            'success': True, 
            'archived': archived_records,
            'archive_date': archive_date.strftime('%Y-%m-%d')
        }
    except Exception as e:
        return {'success': False, 'error': str(e)}


def get_archive_list():
    """获取归档列表"""
    archives = []
    
    for archive_file in ARCHIVE_DIR.glob('*_archive_*.json.gz'):
        try:
            parts = archive_file.stem.split('_')
            record_type = parts[0]
            archive_date = parts[2]
            
            # 获取记录数
            with gzip.open(archive_file, 'rt', encoding='utf-8') as f:
                records = json.load(f)
                record_count = len(records)
            
            archives.append({
                'filename': archive_file.name,
                'type': record_type,
                'date': archive_date,
                'count': record_count,
                'size_mb': round(get_file_size_mb(archive_file), 2)
            })
        except:
            continue
    
    # 按日期倒序
    archives.sort(key=lambda x: x.get('date', ''), reverse=True)
    return archives


def restore_archive(archive_filename):
    """恢复归档数据到主库"""
    try:
        # 2026-10-11 P1-2: 归档文件名白名单（原实现直接拼 URL 参数，可路径穿越）
        if not archive_filename or not re.match(r'^[A-Za-z0-9_\-\.]+_archive_\d{8}\.json\.gz$', archive_filename):
            return {'success': False, 'error': '归档文件名非法'}
        
        archive_file = ARCHIVE_DIR / archive_filename
        if not archive_file.exists():
            return {'success': False, 'error': '归档文件不存在'}
        
        # 读取归档数据
        with gzip.open(archive_file, 'rt', encoding='utf-8') as f:
            archived_records = json.load(f)
        
        # 确定数据类型
        if 'stock_in' in archive_filename:
            current_data = load_json_file('stock_in.json')
            current_data.extend(archived_records)
            # 去重（根据ID）
            seen_ids = set()
            unique_records = []
            for r in sorted(current_data, key=lambda x: x.get('id', 0)):
                rid = r.get('id')
                if rid not in seen_ids:
                    seen_ids.add(rid)
                    unique_records.append(r)
            save_json_file('stock_in.json', unique_records)
            
        elif 'stock_out' in archive_filename:
            current_data = load_json_file('stock_out.json')
            current_data.extend(archived_records)
            seen_ids = set()
            unique_records = []
            for r in sorted(current_data, key=lambda x: x.get('id', 0)):
                rid = r.get('id')
                if rid not in seen_ids:
                    seen_ids.add(rid)
                    unique_records.append(r)
            save_json_file('stock_out.json', unique_records)
        
        return {'success': True, 'restored_count': len(archived_records)}
    except Exception as e:
        return {'success': False, 'error': str(e)}


# ==================== 系统状态监控 ====================

def get_system_status():
    """获取系统状态（基于SQLite）"""
    try:
        status = {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'data_files': {},
            'backups': {
                'total': len(get_backup_list()),
                'list': get_backup_list()[:5]
            },
            'archives': {
                'total': len(list(ARCHIVE_DIR.glob('*.json.gz'))),
                'list': get_archive_list()[:5]
            },
            'logs': {
                'total_files': len(list(LOGS_DIR.glob('*.json'))),
                'current_month_size_mb': 0
            },
            'warnings': []
        }

        # 从SQLite获取各表记录数和大小
        db_size_mb = get_file_size_mb(DB_PATH)
        total_size = db_size_mb

        if DB_PATH.exists():
            try:
                conn = sqlite3.connect(str(DB_PATH))
                cursor = conn.cursor()
                tables = ['customers', 'operators', 'stock_in', 'stock_out',
                          'inventory', 'fee_rules', 'operation_logs']
                table_info = {}
                for tbl in tables:
                    try:
                        cnt = cursor.execute(f'SELECT COUNT(*) FROM {tbl}').fetchone()[0]
                        table_info[tbl] = cnt
                    except:
                        table_info[tbl] = 0

                customers_count = table_info.get('customers', 0)
                stock_in_count  = table_info.get('stock_in', 0)
                stock_out_count = table_info.get('stock_out', 0)
                inventory_count = table_info.get('inventory', 0)
                conn.close()

                status['data_files']['cold_storage.db'] = {
                    'size_mb':   round(db_size_mb, 2),
                    'records':   stock_in_count + stock_out_count,
                    'details': {
                        'customers': customers_count,
                        'stock_in':  stock_in_count,
                        'stock_out': stock_out_count,
                        'inventory': inventory_count,
                    }
                }
            except Exception as e:
                status['data_files']['cold_storage.db'] = {
                    'size_mb': round(db_size_mb, 2),
                    'records': 0,
                    'error': str(e)
                }
        else:
            status['warnings'].append('数据库文件不存在！')

        status['total_size_mb'] = round(total_size, 2)

        # WAL文件大小（仅在 >1MB 时才警告）
        wal_path = Path(str(DB_PATH) + '-wal')
        if wal_path.exists():
            wal_size_mb = round(get_file_size_mb(wal_path), 2)
            status['data_files']['cold_storage.db-wal'] = {
                'size_mb': wal_size_mb,
                'records': '-',
                'details': {'note': 'WAL预写日志，可定期checkpoint清理'}
            }
            if wal_size_mb > 1.0:
                status['warnings'].append(
                    f'WAL文件较大 ({wal_size_mb}MB)，'
                    '建议运行维护清理'
                )

        # 本月日志大小
        current_month_log = LOGS_DIR / f"operations_{datetime.now().strftime('%Y%m')}.json"
        if current_month_log.exists():
            status['logs']['current_month_size_mb'] = round(get_file_size_mb(current_month_log), 2)

        return status
    except Exception as e:
        return {'error': str(e)}


def run_maintenance():
    """运行系统维护任务"""
    results = {
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'tasks': {}
    }
    
    # 自动备份
    results['tasks']['auto_backup'] = auto_backup()
    
    # 清理旧备份
    results['tasks']['cleanup_backups'] = cleanup_old_backups()
    
    # 清理旧日志
    results['tasks']['cleanup_logs'] = cleanup_old_logs()
    
    # 数据归档（可选，默认不自动归档，需要手动触发）
    # results['tasks']['archive_data'] = archive_old_data()
    
    return results


# ==================== 备份导出/导入 ====================

def export_backup(backup_name, export_path):
    """导出备份到指定位置
    
    Args:
        backup_name: 备份名称
        export_path: 导出目标路径（文件夹路径）
    
    Returns:
        {'success': True/False, 'message': ..., 'export_file': ...}
    """
    try:
        backup_path, err = _safe_backup_path(backup_name)
        if err:
            return {'success': False, 'error': err}
        if not backup_path.exists():
            return {'success': False, 'error': '备份不存在'}
        
        # 导出目录限定在数据目录内（2026-10-11 P1-2：原实现接受任意服务器路径）
        export_dir, err = _safe_export_dir(export_path)
        if err:
            return {'success': False, 'error': err}
        if not export_dir.exists():
            export_dir.mkdir(parents=True, exist_ok=True)
        
        # 创建导出文件名（带时间戳）
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        export_filename = f"{backup_name}_export_{timestamp}.zip"
        export_file = export_dir / export_filename
        
        # 打包备份为zip
        import zipfile
        with zipfile.ZipFile(export_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            for file in backup_path.iterdir():
                if file.is_file():
                    zf.write(file, file.name)
        
        # 获取文件大小
        size_mb = get_file_size_mb(export_file)
        
        return {
            'success': True,
            'message': f'导出成功',
            'export_file': str(export_file),
            'size_mb': round(size_mb, 2),
            'backup_name': backup_name
        }
    except Exception as e:
        return {'success': False, 'error': str(e)}


def export_all_backups(export_path):
    """导出所有备份到指定位置
    
    Args:
        export_path: 导出目标路径
    
    Returns:
        {'success': True/False, 'exports': [...], 'total_size_mb': ...}
    """
    try:
        # 导出目录限定在数据目录内（2026-10-11 P1-2：原实现接受任意服务器路径）
        export_dir, err = _safe_export_dir(export_path)
        if err:
            return {'success': False, 'error': err}
        if not export_dir.exists():
            export_dir.mkdir(parents=True, exist_ok=True)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        exports = []
        total_size = 0
        
        for backup_dir in BACKUP_DIR.iterdir():
            if backup_dir.is_dir():
                # 创建单个备份的导出文件
                export_filename = f"{backup_dir.name}_export_{timestamp}.zip"
                export_file = export_dir / export_filename
                
                import zipfile
                with zipfile.ZipFile(export_file, 'w', zipfile.ZIP_DEFLATED) as zf:
                    for file in backup_dir.iterdir():
                        if file.is_file():
                            zf.write(file, f"{backup_dir.name}/{file.name}")
                
                size_mb = get_file_size_mb(export_file)
                total_size += size_mb
                exports.append({
                    'backup_name': backup_dir.name,
                    'export_file': str(export_file),
                    'size_mb': round(size_mb, 2)
                })
        
        return {
            'success': True,
            'exports': exports,
            'total_size_mb': round(total_size, 2),
            'export_dir': str(export_dir)
        }
    except Exception as e:
        return {'success': False, 'error': str(e)}


def import_backup(import_file):
    """从外部文件导入备份（安全版本）
    
    Args:
        import_file: 导入的zip文件路径
    
    Returns:
        {'success': True/False, 'backup_name': ...}
    """
    MAX_IMPORT_SIZE_MB = 100  # 最大允许导入文件 100MB
    
    try:
        # 2026-10-11 P1-2: 导入文件路径限定在数据目录内（原实现接受任意服务器路径）
        import_file, err = _safe_import_file(import_file)
        if err:
            return {'success': False, 'error': err}
        if not import_file.exists():
            return {'success': False, 'error': '文件不存在'}
        
        if not import_file.suffix == '.zip':
            return {'success': False, 'error': '只支持zip格式'}
        
        # 检查文件大小
        file_size_mb = get_file_size_mb(import_file)
        if file_size_mb > MAX_IMPORT_SIZE_MB:
            return {'success': False, 'error': f'文件过大，超过{MAX_IMPORT_SIZE_MB}MB限制'}
        
        # 解压到临时目录
        import zipfile
        temp_dir = BACKUP_DIR / f"temp_import_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        temp_dir.mkdir(exist_ok=True)
        
        # 安全解压：防止 Zip Slip 攻击（路径穿越）
        with zipfile.ZipFile(import_file, 'r') as zf:
            for member in zf.infolist():
                member_path = (temp_dir / member.filename).resolve()
                # 确保文件在临时目录内
                if not str(member_path).startswith(str(temp_dir.resolve())):
                    shutil.rmtree(temp_dir, ignore_errors=True)
                    return {'success': False, 'error': '压缩包内包含非法路径，拒绝解压'}
                zf.extract(member, temp_dir)
        
        # 检查是否包含backup_info.json
        info_file = temp_dir / 'backup_info.json'
        if info_file.exists():
            # 标准备份格式
            with open(info_file, 'r', encoding='utf-8') as f:
                info = json.load(f)
            backup_name = info.get('name', temp_dir.name)
        else:
            # 从文件名推断
            backup_name = import_file.stem.replace('_export', '')
        
        # 重命名临时目录为正式备份
        final_dir = BACKUP_DIR / backup_name
        if final_dir.exists():
            shutil.rmtree(final_dir)
        
        # 如果解压后有子目录，取子目录内容
        subdirs = [d for d in temp_dir.iterdir() if d.is_dir()]
        if subdirs and len(subdirs) == 1:
            shutil.move(str(subdirs[0]), str(final_dir))
            shutil.rmtree(temp_dir, ignore_errors=True)
        else:
            shutil.move(str(temp_dir), str(final_dir))
        
        # 更新backup_info
        if not (final_dir / 'backup_info.json').exists():
            backup_info = {
                'name': backup_name,
                'type': 'imported',
                'description': f'从 {import_file.name} 导入',
                'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'files': [f.name for f in final_dir.iterdir() if f.is_file()],
                'path': str(final_dir)
            }
            with open(final_dir / 'backup_info.json', 'w', encoding='utf-8') as f:
                json.dump(backup_info, f, ensure_ascii=False, indent=2)
        
        return {
            'success': True,
            'backup_name': backup_name,
            'message': f'导入成功'
        }
    except Exception as e:
        # 清理临时目录（temp_dir可能未定义，要做安全判断）
        try:
            if 'temp_dir' in dir() and temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)
        except Exception:
            pass
        return {'success': False, 'error': str(e)}


def get_export_history():
    """获取导出历史（最近导出的文件）"""
    # 这个可以扩展为记录导出历史到单独的文件
    # 目前返回空列表
    return []
