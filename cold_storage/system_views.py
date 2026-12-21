"""
系统管理视图 - 数据归档、操作日志、自动备份
"""

from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
# SQLite 版日志函数（从 models.py 导入）
from .models import (
    log_operation, get_operation_logs, delete_operation_logs
)
from .system_manager import (
    create_backup, restore_backup, get_backup_list, delete_backup, auto_backup, cleanup_old_backups,
    archive_old_data, get_archive_list, restore_archive,
    get_system_status, run_maintenance,
    export_backup, export_all_backups, import_backup, get_export_history
)
from .views import login_required, admin_required
from datetime import datetime


@login_required
def system_status(request):
    """系统状态页面"""
    status = get_system_status()
    return render(request, 'system_status.html', {'status': status})


@login_required
def operation_logs(request):
    """操作日志页面"""
    import datetime
    
    # 获取筛选参数
    start_date = request.GET.get('start_date', '')
    end_date = request.GET.get('end_date', '')
    operator_id = request.GET.get('operator_id', '')
    action = request.GET.get('action', '')
    page = int(request.GET.get('page', 1))
    page_size = 50  # 每页50条
    
    # 默认显示最近1天
    today = datetime.date.today()
    default_start = (today - datetime.timedelta(days=1)).strftime('%Y-%m-%d')
    default_end = today.strftime('%Y-%m-%d')
    
    # 如果没有指定日期，使用默认的最近1天
    if not start_date:
        start_date = default_start
    if not end_date:
        end_date = default_end
    
    result = get_operation_logs(
        start_date=start_date if start_date else None,
        end_date=end_date if end_date else None,
        operator_id=operator_id or None,
        action=action or None,
        limit=page_size,
        offset=(page - 1) * page_size
    )
    
    logs = result['logs']
    total = result['total']
    total_pages = (total + page_size - 1) // page_size
    
    # 获取操作员列表（用于筛选）
    from .models import get_operators
    operators = get_operators()
    
    # 获取操作类型列表（从所有日志中获取）
    all_logs_result = get_operation_logs(
        start_date=start_date if start_date else None,
        end_date=end_date if end_date else None,
        operator_id=operator_id or None,
        action=action or None,
        limit=1000, offset=0
    )
    action_types = sorted(set(log.get('action', '') for log in all_logs_result['logs'] if log.get('action')))
    
    return render(request, 'operation_logs.html', {
        'logs': logs,
        'operators': operators,
        'action_types': action_types,
        'filters': {
            'start_date': start_date,
            'end_date': end_date,
            'operator_id': operator_id,
            'action': action
        },
        'pagination': {
            'page': page,
            'page_size': page_size,
            'total': total,
            'total_pages': total_pages
        }
    })


@csrf_exempt
@login_required
def api_operation_logs(request):
    """API: 获取操作日志（JSON）"""
    import datetime
    
    start_date = request.GET.get('start_date')
    end_date = request.GET.get('end_date')
    operator_id = request.GET.get('operator_id')
    action = request.GET.get('action')
    page = int(request.GET.get('page', 1))
    page_size = int(request.GET.get('page_size', 50))
    
    # 默认显示最近1天
    today = datetime.date.today()
    if not start_date:
        start_date = (today - datetime.timedelta(days=1)).strftime('%Y-%m-%d')
    if not end_date:
        end_date = today.strftime('%Y-%m-%d')
    
    result = get_operation_logs(start_date, end_date, operator_id, action, page_size, (page - 1) * page_size)
    return JsonResponse({'status': 'success', **result})


@csrf_exempt
@login_required
@admin_required
def api_delete_logs(request):
    """API: 按日期删除日志记录（SQLite 版本）"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    import json
    from datetime import datetime
    
    data = json.loads(request.body) if request.body else {}
    cutoff_date_str = data.get('cutoff_date')
    
    if not cutoff_date_str:
        return JsonResponse({'status': 'error', 'message': '请指定截止日期'})
    
    try:
        datetime.strptime(cutoff_date_str, '%Y-%m-%d')
    except ValueError:
        return JsonResponse({'status': 'error', 'message': '日期格式错误，应为 YYYY-MM-DD'})
    
    # 使用 SQLite 删除日志
    result = delete_operation_logs(cutoff_date_str)
    deleted_count = result.get('deleted', 0)
    errors = result.get('errors', [])
    
    # 记录操作日志
    operator_id = request.session.get('operator_id', 0)
    operator_name = request.session.get('operator_username', '未知')
    log_operation(
        operator_id, operator_name,
        '删除日志',
        {'cutoff_date': cutoff_date_str, 'deleted_count': deleted_count},
        request.META.get('REMOTE_ADDR', '')
    )
    
    return JsonResponse({
        'success': True,
        'deleted': deleted_count,
        'errors': errors if errors else None
    })


@login_required
def backup_list(request):
    """备份列表页面"""
    backups = get_backup_list()
    return render(request, 'backup_list.html', {'backups': backups})


@login_required
@admin_required
def api_create_backup(request):
    """API: 创建备份"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    import json
    data = json.loads(request.body) if request.body else {}
    backup_type = data.get('type', 'manual')
    description = data.get('description', '')
    
    result = create_backup(backup_type, description)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '创建备份',
            {'backup_name': result['backup']['name'], 'type': backup_type},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
@admin_required
def api_restore_backup(request, backup_name):
    """API: 恢复备份（仅管理员）"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    result = restore_backup(backup_name)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '恢复备份',
            {'backup_name': backup_name, 'safety_backup': result.get('safety_backup', '')},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
@admin_required
def api_delete_backup(request, backup_name):
    """API: 删除备份（仅管理员）"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    result = delete_backup(backup_name)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '删除备份',
            {'backup_name': backup_name},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
def archive_list(request):
    """归档列表页面"""
    archives = get_archive_list()
    return render(request, 'archive_list.html', {'archives': archives})


@login_required
@admin_required
def api_archive_data(request):
    """API: 归档旧数据（仅管理员）"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    import json
    data = json.loads(request.body) if request.body else {}
    archive_date = data.get('archive_date')
    
    result = archive_old_data(archive_date)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '数据归档',
            {
                'archive_date': result.get('archive_date'),
                'archived_in': result['archived'].get('stock_in', 0),
                'archived_out': result['archived'].get('stock_out', 0)
            },
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
@admin_required
def api_restore_archive(request, archive_filename):
    """API: 恢复归档（仅管理员）"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    result = restore_archive(archive_filename)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '恢复归档',
            {'archive_filename': archive_filename, 'restored_count': result.get('restored_count', 0)},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
@admin_required
def api_run_maintenance(request):
    """API: 运行系统维护"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    result = run_maintenance()
    
    # 记录操作日志
    operator_id = request.session.get('operator_id', 0)
    operator_name = request.session.get('operator_username', '未知')
    log_operation(
        operator_id, operator_name,
        '系统维护',
        {'tasks': list(result['tasks'].keys())},
        request.META.get('REMOTE_ADDR', '')
    )
    
    return JsonResponse(result)


@login_required
def api_system_status(request):
    """API: 获取系统状态"""
    status = get_system_status()
    return JsonResponse({'status': 'success', 'data': status})


@login_required
@admin_required
def api_export_backup(request):
    """API: 导出单个备份"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    import json
    data = json.loads(request.body) if request.body else {}
    backup_name = data.get('backup_name')
    export_path = data.get('export_path')
    
    if not backup_name or not export_path:
        return JsonResponse({'status': 'error', 'message': '缺少参数'})
    
    result = export_backup(backup_name, export_path)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '导出备份',
            {'backup_name': backup_name, 'export_file': result.get('export_file')},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
@admin_required
def api_export_all_backups(request):
    """API: 导出所有备份"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    import json
    data = json.loads(request.body) if request.body else {}
    export_path = data.get('export_path')
    
    if not export_path:
        return JsonResponse({'status': 'error', 'message': '缺少导出路径'})
    
    result = export_all_backups(export_path)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '导出所有备份',
            {'export_dir': result.get('export_dir'), 'count': len(result.get('exports', []))},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)


@login_required
@admin_required
def api_import_backup(request):
    """API: 导入备份（仅管理员）"""
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': '仅支持POST请求'})
    
    import json
    data = json.loads(request.body) if request.body else {}
    import_file = data.get('import_file')
    
    if not import_file:
        return JsonResponse({'status': 'error', 'message': '缺少文件路径'})
    
    result = import_backup(import_file)
    
    # 记录操作日志
    if result['success']:
        operator_id = request.session.get('operator_id', 0)
        operator_name = request.session.get('operator_username', '未知')
        log_operation(
            operator_id, operator_name,
            '导入备份',
            {'import_file': import_file, 'backup_name': result.get('backup_name')},
            request.META.get('REMOTE_ADDR', '')
        )
    
    return JsonResponse(result)
