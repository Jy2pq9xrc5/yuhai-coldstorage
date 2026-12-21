from django.shortcuts import render
from django.http import JsonResponse, HttpResponse, HttpResponseRedirect, FileResponse
from django.views.decorators.csrf import csrf_exempt
from functools import wraps
from datetime import datetime, timedelta
import json
import os
import shutil
from io import BytesIO

# ============================================================
# 数据访问层：使用 SQLite（models.py）
# ============================================================
from .models import (
    get_customers, get_customer_by_id, save_customer, update_customer,
    delete_customer, delete_customer_cascade,
    get_products, save_product,
    get_stock_in_records, save_stock_in, update_stock_in, delete_stock_in_record,
    void_stock_in_record,
    _validate_stock_in_core,
    get_stock_out_records, save_stock_out, update_stock_out, delete_stock_out_record,
    void_stock_out_record,
    get_inventory,
    get_batch_dropdown_payload,
    get_fee_rules, get_fee_rule_by_id, save_fee_rule, update_fee_rule, delete_fee_rule,
    get_warehouse_areas, get_warehouse_rooms,
    FEE_TYPES, FEE_PERIODS,
    init_data,
    generate_statement as _build_statement, storage_fee_for_period,
    _per_day_rate,
    get_operators, get_operator_by_id, save_operator, update_operator,
    delete_operator, verify_operator, verify_customer_password,
    check_login_rate_limit, record_login_failure, clear_login_failures,
 real_client_ip,
    is_legacy_hash,
    hash_password,)
from .models import log_operation


# ==================== 装饰器 ====================
def login_required_json(view_func):
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if not request.session.get('operator_id'):
            return JsonResponse({'status': 'error', 'message': '请先登录', 'redirect': '/login/'})
        return view_func(request, *args, **kwargs)
    return wrapper


def login_required(view_func):
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if not request.session.get('operator_id'):
            return HttpResponseRedirect('/')
        return view_func(request, *args, **kwargs)
    return wrapper


def customer_login_required(view_func):
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if not request.session.get('portal_customer_id'):
            return HttpResponseRedirect('/')
        return view_func(request, *args, **kwargs)
    return wrapper


def admin_required(view_func):
    """仅限管理员（role=admin）访问"""
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if request.session.get('operator_role') != 'admin':
            return JsonResponse({'status': 'error', 'message': '权限不足，仅管理员可操作'}, status=403)
        return view_func(request, *args, **kwargs)
    return wrapper


def _price_options_map():
    """计费单价档位 → {计费方式: [单价,...]} (2026-09-16)

    取代原先写死在 stock_in_form.html / stock_in_edit.html 里的
    for (let p=0.0010; p<=0.0030; p+=0.0001) 与 for (let p=1.0; p<=3.0; p+=0.1)。
    档位可在「计费规则」页维护; 表为空时模板会回退到内置范围。
    """
    out = {}
    try:
        from cold_storage.models import get_fee_price_options
        for r in get_fee_price_options(active_only=True):
            out.setdefault(r['fee_type'], []).append(float(r['price']))
    except Exception:
        out = {}
    return out


# ==================== 公共工具函数 ====================
def paginate(items, page, per_page=20):
    """通用分页"""
    total = len(items)
    total_pages = (total + per_page - 1) // per_page if total > 0 else 1
    page = max(1, min(page, total_pages)) if total_pages > 0 else 1
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    paginated = items[start_idx:end_idx]
    page_range = []
    if total_pages <= 10:
        page_range = list(range(1, total_pages + 1))
    elif page <= 5:
        page_range = list(range(1, 8)) + ['...', total_pages]
    elif page >= total_pages - 4:
        page_range = [1, '...'] + list(range(total_pages - 6, total_pages + 1))
    else:
        page_range = [1, '...'] + list(range(page - 2, page + 3)) + ['...', total_pages]
    return {
        'items': paginated,
        'total': total,
        'total_pages': total_pages,
        'current_page': page,
        'page_range': page_range,
        'has_prev': page > 1,
        'has_next': page < total_pages,
    }


def parse_date_range(request, default_days=7):
    """解析 GET 参数中的日期范围，无参数时默认最近 N 天"""
    start_date = request.GET.get('start_date', '')
    end_date = request.GET.get('end_date', '')
    if not start_date and not end_date:
        end_date = datetime.now().strftime('%Y-%m-%d')
        start_date = (datetime.now() - timedelta(days=default_days)).strftime('%Y-%m-%d')
    return start_date, end_date


def filter_by_date(items, start_date, end_date, field='created_at'):
    """按日期范围过滤列表"""
    if not start_date and not end_date:
        return items
    result = []
    for item in items:
        raw_date = item.get(field)
        if raw_date is None or raw_date == '':
            # 缺少日期字段的记录：若设定了日期过滤则跳过，否则保留
            if start_date or end_date:
                continue
            record_date = ''
        else:
            record_date = str(raw_date)[:10]
        if start_date and record_date < start_date:
            continue
        if end_date and record_date > end_date:
            continue
        result.append(item)
    return result


def find_record(records, record_id):
    """按 ID 查找记录，返回 (record, index) 或 (None, -1)"""
    for i, r in enumerate(records):
        if str(r.get('id')) == str(record_id):
            return r, i
    return None, -1


def json_ok(**kwargs):
    return JsonResponse({'status': 'success', **kwargs})


def json_err(msg, status=400):
    return JsonResponse({'status': 'error', 'message': msg}, status=status)


def is_editable(created_at_str, hours=48):
    """检查记录是否在可编辑时间窗口内"""
    if not created_at_str:
        return True, None
    try:
        created_time = datetime.strptime(created_at_str, '%Y-%m-%d %H:%M:%S')
        if datetime.now() - created_time > timedelta(hours=hours):
            return False, f"超过{hours}小时，无法编辑"
    except Exception:
        pass
    return True, None


# ==================== 首页 ====================
@login_required
def index(request):
    init_data()
    customers = get_customers()
    inventory = get_inventory()
    stock_in = get_stock_in_records()
    stock_out = get_stock_out_records()
    context = {
        'customer_count': len(customers),
        'inventory_count': len(inventory),
        'stock_in_count': len(stock_in),
        'stock_out_count': len(stock_out),
    }
    return render(request, 'index.html', context)


# ==================== 客户管理 ====================
@login_required
def customer_list(request):
    customers = get_customers()
    return render(request, 'customer_list.html', {
        'customers': customers,
        'operator_role': request.session.get('operator_role'),
    })


@csrf_exempt
@login_required
def customer_add(request):
    if request.method == 'POST':
        name = str(request.POST.get('name', ''))[:30].replace('<', '&lt;').replace('>', '&gt;').strip()
        if not name:
            return json_err('客户姓名不能为空')
        
        # 检查登录账号是否已被使用（大小写不敏感）
        login_account = str(request.POST.get('login_account', ''))[:30].strip()
        if login_account:
            customers = get_customers()
            if any(c.get('login_account', '').lower() == login_account.lower() for c in customers):
                return json_err('该登录账号已被使用，请换一个')
        
        data = {
            'name': name,
            'phone': str(request.POST.get('phone', ''))[:20],
            'address': str(request.POST.get('address', ''))[:100].replace('<', '&lt;'),
            'remark': str(request.POST.get('remark', ''))[:200].replace('<', '&lt;'),
            'fee_rule_id': request.POST.get('fee_rule_id', ''),
            'login_account': login_account,
            'login_password': str(request.POST.get('login_password', ''))[:30],
        }
        customer = save_customer(data)
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '新增客户',
            {'customer_id': customer['id'], 'name': name, 'phone': data['phone']},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok(id=customer['id'])
    fee_rules = get_fee_rules()
    return render(request, 'customer_form.html', {'fee_rules': fee_rules})


@csrf_exempt
@login_required
def customer_edit(request, customer_id):
    customer = get_customer_by_id(customer_id)
    if not customer:
        return HttpResponse('客户不存在', status=404)
    if request.method == 'POST':
        try:
            # XSS 防护：所有用户输入必须转义后再存储
            def safe(s, length=200):
                return str(s)[:length].replace('<', '&lt;').replace('>', '&gt;')

            data = {
                'name': safe(request.POST.get('name', ''), 30),
                'phone': safe(request.POST.get('phone', ''), 20),
                'address': safe(request.POST.get('address', ''), 100),
                'remark': safe(request.POST.get('remark', ''), 200),
                'fee_rule_id': request.POST.get('fee_rule_id', ''),
                'login_account': safe(request.POST.get('login_account', ''), 30),
                'login_password': request.POST.get('login_password', ''),  # 密码单独处理
            }
            update_customer(customer_id, data)
            log_operation(
                request.session.get('operator_id', 0),
                request.session.get('operator_username', ''),
                '编辑客户',
                {'customer_id': customer_id, 'name': data['name'], 'updates': data},
                request.META.get('REMOTE_ADDR', '')
            )
            return json_ok()
        except Exception as e:
            return json_err(f'保存失败: {e}')
    fee_rules = get_fee_rules()
    return render(request, 'customer_form.html', {'customer': customer, 'fee_rules': fee_rules})


@csrf_exempt
@login_required
def customer_delete(request, customer_id):
    if request.method != 'POST':
        return json_err('仅支持POST请求', 405)
    try:
        # 先获取客户信息用于日志
        customer = get_customer_by_id(customer_id)
        customer_name = customer.get('name', '') if customer else ''
        delete_customer_cascade(customer_id)
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '删除客户',
            {'customer_id': customer_id, 'name': customer_name},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok()
    except Exception as e:
        return json_err(str(e))


# ==================== 入库管理 ====================
@login_required
def stock_in_list(request):
    show_void = str(request.GET.get('show_void', '')).strip() in ('1', 'true', 'yes', 'on')
    _all_in = get_stock_in_records(include_void=True)
    void_count = len([r for r in _all_in if int(r.get('is_void') or 0) == 1])
    # 2026-09-18: show_void=1 只显示已作废单据(按钮"查看已作废"语义), 默认只显示有效单据
    records = ([r for r in _all_in if int(r.get('is_void') or 0) == 1] if show_void
               else [r for r in _all_in if int(r.get('is_void') or 0) == 0])
    start_date, end_date = parse_date_range(request)
    records = filter_by_date(records, start_date, end_date)
    total_weight = sum(float(r.get('quantity', 0) or 0) for r in records)
    records.sort(key=lambda x: x.get('created_at', ''), reverse=True)
    p = paginate(records, int(request.GET.get('page', 1)))
    return render(request, 'stock_in_list.html', {
        'records': p['items'],
        'total_records': p['total'],
        'total_weight': round(total_weight, 2),
        'show_void': show_void,
        'void_count': void_count,
        'total_pages': p['total_pages'],
        'current_page': p['current_page'],
        'page_range': p['page_range'],
        'has_prev': p['has_prev'],
        'has_next': p['has_next'],
        'start_date': start_date,
        'end_date': end_date,
        'operator_role': request.session.get('operator_role'),
        # 2026-10-10: 打印等 window.open 新标签页无 Cookie 时靠它恢复会话(iOS ITP 同款机制)
        'itp_sid': request.session.session_key,
    })


@csrf_exempt
@login_required
def stock_in_add(request):
    import logging
    logger = logging.getLogger(__name__)
    logger.warning(f"DEBUG stock_in_add called, method={request.method}")
    if request.method == 'POST':
        customers = get_customers()
        customer_id_raw = str(request.POST.get('customer_id', '') or '').strip()
        customer_name_post = str(request.POST.get('customer_name', '') or '').strip()
        # resolve: 数字 id / 客户名
        if customer_id_raw.isdigit() and int(customer_id_raw) > 0:
            customer_id = int(customer_id_raw)
            cust = get_customer_by_id(customer_id)
            if cust:
                customer_name_resolved = cust.get('name', '') or customer_name_post
            else:
                customer_name_resolved = customer_name_post
        else:
            cust_id, _kind = resolve_customer(customer_id_raw or customer_name_post, customers)
            if not cust_id:
                # 找不到既有客户：允许以 "新客户" 身份入库，id=0 + 名称
                if not (customer_id_raw or customer_name_post):
                    return json_err('请选择客户')
                customer_id = 0
                customer_name_resolved = customer_id_raw or customer_name_post
            else:
                customer_id = cust_id
                cust = get_customer_by_id(cust_id)
                customer_name_resolved = (cust.get('name') if cust else '') or customer_name_post
        fee_type = request.POST.get('fee_type', '')
        is_pallet = '托盘' in fee_type
        try:
            quantity = float(request.POST.get('quantity', '').strip() or 0)
            if not is_pallet and quantity <= 0:
                return json_err('数量必须大于0')
        except ValueError:
            return json_err('数量格式错误')
        if is_pallet:
            try:
                pallet_count = float(request.POST.get('pallet_count', '').strip() or 0)
                if pallet_count <= 0:
                    return json_err('托盘数量必须大于0')
            except ValueError:
                return json_err('托盘数量格式错误')
        if not request.POST.get('product_name', '').strip():
            return json_err('请填写货品名称')
        product_name = str(request.POST.get('product_name', ''))[:50].replace('<', '&lt;').replace('>', '&gt;')
        _v = {
            'customer_id': str(customer_id) if customer_id else '',
            'customer_name': customer_name_resolved or '',
            'product_name': product_name,
            'product_spec': str(request.POST.get('product_spec', ''))[:30],
            'product_unit': str(request.POST.get('product_unit', ''))[:10],
            'warehouse_area': str(request.POST.get('warehouse_area', ''))[:5],
            'warehouse_room': str(request.POST.get('warehouse_room', ''))[:5],
            'in_date': request.POST.get('in_date', '') or datetime.now().strftime('%Y-%m-%d'),
            'quantity': request.POST.get('quantity', ''),
            'pallet_count': request.POST.get('pallet_count', ''),
            'weight': request.POST.get('weight', ''),
            'fee_type': request.POST.get('fee_type', ''),
            'fee_price': request.POST.get('fee_price', ''),
        }
        _errs, _auto_spec = _validate_stock_in_core(_v, is_edit=False)
        if _errs:
            return json_err('请补全以下项：' + '；'.join(_errs))
        _final_spec = _v['product_spec'] or _auto_spec or ''
        data = {
            'customer_id': int(customer_id),
            'customer_name': (customer_name_resolved or '')[:50].replace('<', '&lt;').replace('>', '&gt;'),
            'product_name': product_name,
            'product_spec': _final_spec[:30],
            'product_unit': _v['product_unit'],
            'warehouse_area': str(request.POST.get('warehouse_area', ''))[:5],
            'warehouse_room': str(request.POST.get('warehouse_room', ''))[:5],
            'batch': str(request.POST.get('batch', ''))[:20],
            'in_date': request.POST.get('in_date', '') or datetime.now().strftime('%Y-%m-%d'),
            'production_date': request.POST.get('production_date', ''),
            'expiry_date': request.POST.get('expiry_date', ''),
            'quantity': quantity,
            'weight': request.POST.get('weight', ''),
            'pallet_count': request.POST.get('pallet_count', ''),
            'fee_type': request.POST.get('fee_type', ''),
            'fee_price': request.POST.get('fee_price', ''),
            'remark': str(request.POST.get('remark', ''))[:200],
        }
        record = save_stock_in(data)
        # 记录操作日志
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '新建入库单',
            {'record_id': record['id'], 'product_name': record['product_name'], 'quantity': record['quantity']},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok(id=record['id'])
    customers = get_customers()
    products = get_products()
    areas = get_warehouse_areas()
    return render(request, 'stock_in_form.html', {
        'customers': customers, 'products': products, 'areas': areas, 'fee_types': FEE_TYPES,
        'today': datetime.now().strftime('%Y-%m-%d'),
        'price_options': _price_options_map(),
        'price_options_json': json.dumps(_price_options_map(), ensure_ascii=False),
    })


# ==================== 出库管理 ====================
def _norm_pname_match(s):
    """出库侧品名归一化(F3 用, 与 models._batch_key 同款): 全角kg→半角, 去尾部制表符段, 折空白, 小写。"""
    import re
    s = (s or '')
    for k_, v_ in {'\u338f': 'kg', '\uff3b': 'kg', '\uff4b': 'L', '\uff4c': 'l'}.items():
        s = s.replace(k_, v_)
    s = re.sub(r'\t.*$', '', s)
    return re.sub(r'[\s]+', '', s).lower()


def _calc_stock_out_fee(record, all_records=None, attr_map=None):
    """本笔出库单的【仓储费贡献额】—— C1 (2026-09-16 重写, 与对账单/费用统计同源)。

    旧实现(已废弃)把"整段在库窗口 × 单笔数量 × 占比"压到单笔出库上, 与对账单的
    逐日阶梯算法对不上(实测同客户差 -80% ~ +215%)。

    新口径: 见 models.batch_fee_attribution 的 docstring ——
      本笔出库使该批次持货量下降, 从此少占用的仓储费(逐日累加)。
      同一批次各笔之和 = 该批次"已出库货品"贡献的仓储费, 与费用统计页/对账单的
      时间线阶梯算法完全一致。

    attr_map: 调用方预算好的 {出库单id: 金额}(避免逐行重算); 缺省时按本记录客户现算。
    all_records: 保留兼容签名(旧调用方传入), 新实现不再需要。
    """
    if attr_map is not None:
        try:
            return round(float(attr_map.get(record.get('id'), 0.0) or 0.0), 2)
        except (TypeError, ValueError):
            return 0.0
    cid = record.get('customer_id')
    if cid in (None, ''):
        return 0.0
    try:
        import cold_storage.models as _M
        amap = _M.batch_fee_attribution(int(cid))
    except Exception:
        return 0.0
    try:
        return round(float(amap.get(record.get('id'), 0.0) or 0.0), 2)
    except (TypeError, ValueError):
        return 0.0



@login_required
def stock_out_list(request):
    from cold_storage.models import get_stock_in_records
    show_void = str(request.GET.get('show_void', '')).strip() in ('1', 'true', 'yes', 'on')
    stock_in = get_stock_in_records()
    _all_out = get_stock_out_records(include_void=True)
    void_count = len([r for r in _all_out if int(r.get('is_void') or 0) == 1])
    # 2026-09-18: show_void=1 只显示已作废单据(按钮"查看已作废"语义), 默认只显示有效单据
    records = ([r for r in _all_out if int(r.get('is_void') or 0) == 1] if show_void
               else [r for r in _all_out if int(r.get('is_void') or 0) == 0])
    start_date, end_date = parse_date_range(request)
    records = filter_by_date(records, start_date, end_date)
    
    # C1 (2026-09-16): 库费 = 本笔出库的【仓储费贡献额】, 按批次时间线阶梯归属, 与对账单/费用统计同源。
    # 归属先按客户算一次(避免逐行重算同一条时间线)。
    from cold_storage.models import batch_fee_attribution
    _attr_cache = {}
    for _cid in {r.get('customer_id') for r in records}:
        if _cid in (None, ''):
            continue
        try:
            _attr_cache[_cid] = batch_fee_attribution(int(_cid))
        except Exception:
            _attr_cache[_cid] = {}

    # 为每条出库记录补充展示字段（始终尝试从入库记录溯源，确保 in_date/weight/fee_info/pallet_count 完整）
    for r in records:
        # 无论 fee_price 是否存在，只要缺少关键字段就从入库记录溯源
        needs_source = (
            not r.get('in_date') or
            not r.get('weight') or r.get('weight') == 0 or
            not r.get('fee_price') or r.get('fee_price') == 0 or
            not r.get('fee_type')
        )
        if needs_source:
            matching_in = [
                i for i in stock_in
                if str(i.get('customer_id','')) == str(r.get('customer_id',''))
                and i.get('product_name','') == r.get('product_name','')
                and (i.get('batch','') or '') == (r.get('batch','') or '')
            ]
            if matching_in:
                src = matching_in[0]
                if not r.get('in_date'):
                    r['in_date'] = src.get('in_date', '')
                if not r.get('weight') or r.get('weight') == 0:
                    r['weight'] = src.get('weight', 0)
                if not r.get('fee_type'):
                    r['fee_type'] = src.get('fee_type', '')
                if not r.get('fee_price') or r.get('fee_price') == 0:
                    r['fee_price'] = src.get('fee_price', 0)
                if not r.get('pallet_count') or r.get('pallet_count') == 0:
                    r['pallet_count'] = src.get('pallet_count', 0)
        r['storage_fee'] = _calc_stock_out_fee(r, attr_map=_attr_cache.get(r.get('customer_id'), {}))
    
    records.sort(key=lambda x: x.get('created_at', ''), reverse=True)
    p = paginate(records, int(request.GET.get('page', 1)))
    return render(request, 'stock_out_list.html', {
        'records': p['items'],
        'total_records': p['total'],
        'show_void': show_void,
        'void_count': void_count,
        'total_pages': p['total_pages'],
        'current_page': p['current_page'],
        'page_range': p['page_range'],
        'has_prev': p['has_prev'],
        'has_next': p['has_next'],
        'start_date': start_date,
        'end_date': end_date,
        'operator_role': request.session.get('operator_role'),
        # 2026-10-10: 打印等 window.open 新标签页无 Cookie 时靠它恢复会话(iOS ITP 同款机制)
        'itp_sid': request.session.session_key,
    })


@csrf_exempt
@login_required
def stock_out_add(request):
    if request.method == 'POST':
        customers = get_customers()
        customer_id_raw = str(request.POST.get('customer_id', '') or '').strip()
        customer_name_post = str(request.POST.get('customer_name', '') or '').strip()
        # 解析：数字 id / 客户名
        if customer_id_raw.isdigit() and int(customer_id_raw) > 0:
            customer_id = int(customer_id_raw)
            cust = get_customer_by_id(customer_id)
            customer_name_resolved = (cust.get('name') if cust else '') or customer_name_post
        else:
            cust_id, _kind = resolve_customer(customer_id_raw or customer_name_post, customers)
            if not cust_id:
                return json_err('请选择客户')
            customer_id = cust_id
            cust = get_customer_by_id(cust_id)
            customer_name_resolved = (cust.get('name') if cust else '') or customer_name_post
        try:
            quantity = float(request.POST.get('quantity', 0))
            if quantity <= 0:
                return json_err('数量必须大于0')
        except ValueError:
            return json_err('数量格式错误')
        if not request.POST.get('product_name', '').strip():
            return json_err('请填写货品名称')
        # 检查库存是否充足（按托盘计费看托盘数，按件数/重量计费看数量）
        inventory = get_inventory()
        batch = request.POST.get('batch_info', '') or request.POST.get('batch', '')
        product_name = request.POST.get('product_name', '')
        warehouse_area = request.POST.get('warehouse_area', '')
        warehouse_room = request.POST.get('warehouse_room', '')
        # F3-3 (2026-09-15): 出库品名带变体/制表符时, 先做归一化匹配兜底
        # (同客户 + 归一化品名唯一 + 同批次), 防"查无库存"静默漏计
        nname = _norm_pname_match(product_name)

        def _mk_matchers(i):
            if (str(i.get('customer_id', '')) == str(customer_id)
                    and i.get('warehouse_area', '') == warehouse_area
                    and i.get('warehouse_room', '') == warehouse_room
                    and (i.get('batch') or '') == (batch or '')):
                return True
            return False

        matching = [i for i in inventory
                    if i.get('product_name') == product_name and _mk_matchers(i)]
        if not matching:
            cands = [i for i in inventory
                     if _norm_pname_match(i.get('product_name')) == nname and _mk_matchers(i)]
            if len(cands) == 1:
                matching = cands
            elif len(cands) > 1:
                names = '、'.join(sorted({c.get('product_name', '') for c in cands}))
                return json_err(f'该批次存在多条相近品名记录, 请核对后再出库(候选: {names})')
        # 库存充足性检查(原有保护, 保留)
        is_pallet = any('托盘' in i.get('fee_type', '') for i in matching)
        if is_pallet:
            available_qty = sum(float(i.get('pallet_count', 0) or 0) for i in matching)
            if quantity > available_qty:
                return json_err(f'托盘数量不足，当前剩余 {available_qty} 托盘')
        else:
            available_qty = sum(float(i.get('quantity', 0)) for i in matching)
            if quantity > available_qty:
                return json_err(f'库存不足，当前库存 {available_qty}')
        if not matching or available_qty <= 0:
            return json_err('该批次在库存中不存在或已全部出库')
        # F3-1 (2026-09-15): 出库单继承入库单的 weight/费价/入库日(缺失时), 防 0 元计费
        src_stock_in = None
        for si in get_stock_in_records():
            if str(si.get('customer_id', '')) != str(customer_id):
                continue
            if (si.get('batch') or '') != (batch or ''):
                continue
            if si.get('product_name') == product_name or \
                    _norm_pname_match(si.get('product_name')) == nname:
                src_stock_in = si
                break
        post_weight = float(request.POST.get('weight', 0) or 0)
        post_fee = request.POST.get('fee_price', '') or 0
        post_fee = float(post_fee or 0) or 0
        if src_stock_in:
            if post_weight <= 0 and float(src_stock_in.get('weight') or 0) > 0:
                data_weight = float(src_stock_in['weight'])
            else:
                data_weight = post_weight
            if post_fee <= 0 and float(src_stock_in.get('fee_price') or 0) > 0:
                data_fee = float(src_stock_in['fee_price'])
            else:
                data_fee = post_fee
            data_in_date = request.POST.get('in_date', '') or src_stock_in.get('in_date', '') or ''
            data_fee_type = request.POST.get('fee_type', '') or src_stock_in.get('fee_type', '') or ''
        else:
            data_weight = post_weight
            data_fee = post_fee
            data_in_date = request.POST.get('in_date', '') or ''
            data_fee_type = request.POST.get('fee_type', '') or ''
        data = {
            'customer_id': int(customer_id),
            'customer_name': (customer_name_resolved or '')[:50].replace('<', '&lt;'),
            'product_name': str(request.POST.get('product_name', ''))[:50].replace('<', '&lt;'),
            'product_spec': request.POST.get('product_spec', ''),
            'product_unit': request.POST.get('product_unit', ''),
            'warehouse_area': warehouse_area,
            'warehouse_room': warehouse_room,
            'batch': request.POST.get('batch', ''),
            'quantity': quantity,
            'fee_type': data_fee_type,
            'fee_price': data_fee,
            'pallet_count': float(request.POST.get('pallet_count', 0) or 0),
            'weight': data_weight,
            'in_date': data_in_date,
            'remark': str(request.POST.get('remark', ''))[:200],
        }
        try:
            record = save_stock_out(data)
        except ValueError as ve:
            return json_err(str(ve))
        # 记录操作日志
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '新建出库单',
            {'record_id': record['id'], 'product_name': record['product_name'], 'quantity': record['quantity']},
            request.META.get('REMOTE_ADDR', '')
        )
        # F3-3 (2026-09-15): 无对应入库单 → 显式警告 + 操作日志筛查项(不再静默不计费)
        warning = ''
        if not src_stock_in:
            warning = ('⚠ 未找到该批次的入库单, 此批将不计仓储费! '
                       '请核对批次/品名, 若属漏录请补开入库单')
            log_operation(
                request.session.get('operator_id', 0),
                request.session.get('operator_username', ''),
                '出库无入库单预警',
                {'out_id': record.get('id'), 'batch': batch,
                 'product_name': record.get('product_name'),
                 'quantity': record.get('quantity')},
                request.META.get('REMOTE_ADDR', '')
            )
        elif float(record.get('weight') or 0) <= 0 or float(record.get('fee_price') or 0) <= 0:
            warning = '⚠ 该批次缺少 每件重量/费率, 仓储费将为 0 元, 请在库存或入库单中补录'
        return json_ok(id=record['id'], warning=warning)
    customers = get_customers()
    inventory = get_inventory()
    areas = get_warehouse_areas()
    # 2026-09-16 智能三层批次下拉: 已出清批次(置灰) + 全部历史(客户+货品)用于"已全出清"提示
    _bp = get_batch_dropdown_payload()
    return render(request, 'stock_out_form.html', {
        'customers': customers, 'inventory': inventory, 'areas': areas,
        'inventory_json': json.dumps(inventory, ensure_ascii=False),
        'cleared_batches_json': json.dumps(_bp['cleared'], ensure_ascii=False),
        'hist_products_json': json.dumps(_bp['hist'], ensure_ascii=False),
    })


# ==================== 库存管理 ====================
def resolve_customer(customer_id_raw, customers):
    """把用户输入的客户标识解析成 customer_id。

    接受：
      - 纯数字（= customer.id）→ 直接 int
      - 客户名称（完整/前缀/包含匹配）→ 唯一命中则返回 id；多个命中时
        优先精确>前缀>包含，取最靠前那个（保证稳定行为）
      - 空字符串 → 返回 (None, 'empty')

    返回 (customer_id or None, kind)，kind ∈ {'id','name','empty'}
      kind='id'    → 用户给了合法数字 id 或唯一命中的名称
      kind='name'  → 用户给了名称但多个/零个命中（按名称做模糊过滤）
      kind='empty' → 用户未筛选
    """
    customer_id_raw = (customer_id_raw or '').strip()
    if not customer_id_raw:
        return None, 'empty'
    # 1) 纯数字 id
    if customer_id_raw.isdigit():
        return int(customer_id_raw), 'id'
    lower = customer_id_raw.lower()
    exact, prefix, contains = [], [], []
    for c in customers:
        nm = (c.get('name') or '').strip()
        if not nm:
            continue
        nl = nm.lower()
        if nl == lower:
            exact.append(c)
        elif nl.startswith(lower):
            prefix.append(c)
        elif lower in nl:
            contains.append(c)
    if exact:
        return exact[0].get('id'), 'id'
    if prefix:
        return prefix[0].get('id'), 'id'
    if contains:
        return contains[0].get('id'), 'id'
    return None, 'name'


def resolve_customer_ids(customer_id_raw, customers):
    """名称版：把用户输入解析成【所有匹配的客户 id】（用于费用页汇总）。
    纯数字 → [int(数字)]；名称 → 精确>前缀>包含 全部命中；空 → []。
    """
    customer_id_raw = (customer_id_raw or '').strip()
    if not customer_id_raw:
        return []
    if customer_id_raw.isdigit():
        return [int(customer_id_raw)]
    lower = customer_id_raw.lower()
    exact, prefix, contains = [], [], []
    for c in customers:
        nm = (c.get('name') or '').strip()
        if not nm:
            continue
        nl = nm.lower()
        if nl == lower:
            exact.append(c)
        elif nl.startswith(lower):
            prefix.append(c)
        else:
            contains.append(c)
    pool = exact or prefix or contains
    return [c.get('id') for c in pool if c.get('id')]


@login_required
def inventory_list(request):
    inventory = get_inventory()
    customers = get_customers()
    areas = get_warehouse_areas()
    products = get_products()
    # 预加载全部出入库记录（用于计算历史库存量）
    stock_in_all = get_stock_in_records()
    stock_out_all = get_stock_out_records()
    # 合并 products 表 + 库存记录中的货品名称（去重+排序）
    all_product_names = set()
    for p in products:
        if p.get('name'):
            all_product_names.add(p['name'])
    for i in inventory:
        if i.get('product_name'):
            all_product_names.add(i['product_name'])
    inv_product_names = sorted(all_product_names)

    period = request.GET.get('period', '')
    start_date = request.GET.get('start_date', '')
    end_date = request.GET.get('end_date', '')

    # 周期预设：当月 / 上月 / 当季
    today = datetime.now()
    def _preset_dates(p):
        if p == '本月' or p == 'current':
            s = today.replace(day=1, hour=0, minute=0, second=0)
            # 末月日
            if today.month == 12:
                e = today.replace(year=today.year, month=1, day=1) - timedelta(days=1)
            else:
                e = today.replace(month=today.month + 1, day=1) - timedelta(days=1)
            return s.strftime('%Y-%m-%d'), e.strftime('%Y-%m-%d')
        if p == '上月' or p == 'previous':
            if today.month == 1:
                s = today.replace(year=today.year - 1, month=12, day=1)
            else:
                s = today.replace(month=today.month - 1, day=1)
            # 取该月的最后一天 (2026-09-19 删除上面无效死代码行)
            if s.month == 12:
                e = s.replace(year=s.year, month=12, day=31)
            else:
                e = s.replace(month=s.month + 1, day=1) - timedelta(days=1)
            return s.strftime('%Y-%m-%d'), e.strftime('%Y-%m-%d')
        if p == '当季' or p == '本季度' or p == 'quarter':
            q = (today.month - 1) // 3
            s = today.replace(month=q * 3 + 1, day=1)
            if q == 3:
                e = s.replace(year=s.year, month=12, day=31)
            else:
                # 2026-09-19 修复: 原公式 (q+1)*3 少算一个月(Q3 算成止于 8/31)
                e = s.replace(month=(q + 1) * 3 + 1, day=1) - timedelta(days=1)
            return s.strftime('%Y-%m-%d'), e.strftime('%Y-%m-%d')
        return '', ''

    if period and not (start_date and end_date):
        start_date, end_date = _preset_dates(period)

    customer_id_raw = request.GET.get('customer_id', '')
    area = request.GET.get('area', '')
    room = request.GET.get('room', '')
    product_name = request.GET.get('product_name', '')
    warning_days = int(request.GET.get('warning_days', 7))
    today_str = today.strftime('%Y-%m-%d')

    # 客户解析：支持数字 id、客户名称（模糊/前缀匹配）
    # 返回值：(resolved_customer_id, customer_filter_kind)
    #   customer_filter_kind ∈ {'id','name','both','empty'}
    customer_id_int, customer_filter_kind = resolve_customer(customer_id_raw, customers)
    if customer_id_int is None and customer_id_raw:
        # 名称模式下：用名称做过滤
        customer_filter_kind = 'name'
    elif customer_id_int:
        customer_filter_kind = 'id'
    else:
        customer_filter_kind = 'empty'

    def _matches_filter(item):
        """检查一条记录是否匹配客户/库区/库房/货品筛选条件（支持按 id 或按名称）"""
        if customer_filter_kind == 'id' and customer_id_int:
            if str(item.get('customer_id')) != str(customer_id_int):
                return False
        elif customer_filter_kind == 'name' and customer_id_raw:
            target = customer_id_raw.strip()
            # 名称完全匹配或前缀匹配
            item_name = (item.get('customer_name') or '').strip()
            if not item_name or not (target == item_name or item_name.startswith(target) or target.startswith(item_name)):
                return False
        if area and item.get('warehouse_area') != area:
            return False
        if room and item.get('warehouse_room') != room:
            return False
        if product_name and product_name not in (item.get('product_name', '') or ''):
            return False
        return True

    # 有日期范围：从入库记录重建历史库存（不局限于当前库存表）
    if end_date or start_date:
        # 从入库记录提取匹配筛选条件的唯一（客户+货品+库区+库房+批次）组合
        seen_keys = set()
        combined = []
        # 先从当前库存表取匹配的记录
        for i in inventory:
            if not _matches_filter(i):
                continue
            key = (i.get('customer_id'), i.get('product_name',''),
                   i.get('warehouse_area',''), i.get('warehouse_room',''), i.get('batch',''))
            if key not in seen_keys:
                seen_keys.add(key)
                combined.append(dict(i))
        # 再从入库记录补充已出清货品的匹配记录
        for sin in stock_in_all:
            if not _matches_filter(sin):
                continue
            key = (sin.get('customer_id'), sin.get('product_name',''),
                   sin.get('warehouse_area',''), sin.get('warehouse_room',''), sin.get('batch',''))
            if key not in seen_keys:
                seen_keys.add(key)
                combined.append(dict(sin))

        def _in_range(item_date):
            d = str(item_date or '')[:10]
            if not d:
                return False
            if start_date and d < start_date:
                return False
            if end_date and d > end_date:
                return False
            return True

        filtered = []
        for item in combined:
            if not _in_range(item.get('in_date')):
                continue
            cid = item.get('customer_id')
            pname = item.get('product_name', '')
            iarea = item.get('warehouse_area', '')
            iroom = item.get('warehouse_room', '')
            batch = item.get('batch', '')
            # 累计入库量（按范围）
            in_sum = 0.0
            for sin in stock_in_all:
                if (str(sin.get('customer_id')) == str(cid) and
                    sin.get('product_name') == pname and
                    sin.get('warehouse_area') == iarea and
                    sin.get('warehouse_room') == iroom and
                    sin.get('batch') == batch and
                    _in_range(sin.get('in_date'))):
                    in_sum += float(sin.get('quantity', 0) or 0)
            # 累计截至 end_date 的出库量（仅按 end_date，无下限——历史出库都算）
            out_sum = 0.0
            for sout in stock_out_all:
                if (str(sout.get('customer_id')) == str(cid) and
                    sout.get('product_name') == pname and
                    sout.get('warehouse_area') == iarea and
                    sout.get('warehouse_room') == iroom and
                    sout.get('batch') == batch):
                    out_date = str(sout.get('out_date', '') or '')[:10]
                    if out_date and (not end_date or out_date <= end_date):
                        out_sum += float(sout.get('quantity', 0) or 0)
            hist_qty = in_sum - out_sum
            if hist_qty > 0:
                item['hist_quantity'] = hist_qty
                # 补全字段
                if item.get('quantity') is None:
                    item['quantity'] = 0
                filtered.append(item)
        inventory = filtered
    else:
        # 无日期筛选：只用当前库存表 + 基础筛选
        if customer_filter_kind == 'id' and customer_id_int:
            inventory = [i for i in inventory if str(i.get('customer_id')) == str(customer_id_int)]
        elif customer_filter_kind == 'name' and customer_id_raw:
            target = customer_id_raw.strip()
            def _name_match(name):
                n = (name or '').strip()
                return n and (target == n or n.startswith(target) or target.startswith(n))
            inventory = [i for i in inventory if _name_match(i.get('customer_name'))]
        if area:
            inventory = [i for i in inventory if i.get('warehouse_area') == area]
        if room:
            inventory = [i for i in inventory if i.get('warehouse_room') == room]
        if product_name:
            inventory = [i for i in inventory if product_name in i.get('product_name', '')]

    for item in inventory:
        expiry = item.get('expiry_date', '')
        if expiry:
            try:
                if expiry < today_str:
                    item['status'] = '已过期'
                    item['status_class'] = 'red'
                elif (datetime.strptime(expiry[:10], '%Y-%m-%d') - today).days <= warning_days:
                    item['status'] = '即将过期'
                    item['status_class'] = 'orange'
                else:
                    item['status'] = '正常'
                    item['status_class'] = 'green'
            except (ValueError, TypeError):
                pass

    inventory.sort(key=lambda x: x.get('in_date', x.get('created_at', '')), reverse=True)
    p = paginate(inventory, int(request.GET.get('page', 1)))
    return render(request, 'inventory_list.html', {
        'inventory': p['items'],
        'total_records': p['total'],
        'total_pages': p['total_pages'],
        'current_page': p['current_page'],
        'page_range': p['page_range'],
        'has_prev': p['has_prev'],
        'has_next': p['has_next'],
        'start_date': start_date,
        'end_date': end_date,
        'period': period,
        'customers': customers,
        'areas': areas,
        'products': products,
        'inv_product_names': inv_product_names,
        'warning_days': warning_days,
        'filter_customer_id': customer_id_raw if customer_filter_kind in ('name', 'empty') else (str(customer_id_int) if customer_id_int else ''),
        'filter_area': area or '',
        'filter_room': room or '',
        'filter_product_name': product_name or '',
    })


# ==================== 到期预警 ====================
@login_required
def expiry_warning(request):
    inventory = get_inventory()
    warning_days = int(request.GET.get('days', 7))
    today = datetime.now()
    warnings = []
    for item in inventory:
        expiry = item.get('expiry_date', '')
        if expiry:
            days_left = (datetime.strptime(expiry, '%Y-%m-%d') - today).days
            if days_left <= warning_days:
                item['days_left'] = days_left
                item['status'] = '已过期' if days_left < 0 else f'{days_left}天后到期'
                warnings.append(item)
    warnings.sort(key=lambda x: x.get('days_left', 999))
    return render(request, 'expiry_warning.html', {'warnings': warnings, 'warning_days': warning_days})


# ==================== 计费规则 ====================
@admin_required
def fee_rule_list(request):
    rules = get_fee_rules()
    # 2026-09-16: 单价档位(入库表单"单价"下拉的真实数据源)也在此页维护
    from cold_storage.models import get_fee_price_options
    try:
        options = get_fee_price_options(active_only=False)
    except Exception:
        options = []
    grouped = {}
    for o in options:
        grouped.setdefault(o['fee_type'], []).append(o)
    return render(request, 'fee_rule_list.html', {
        'rules': rules, 'options': options, 'options_by_type': grouped,
        'fee_types': FEE_TYPES,
    })


@csrf_exempt
@admin_required
def fee_price_option_add(request):
    """新增/启用一个计费单价档位 (入库表单下拉的可选值)。"""
    if request.method != 'POST':
        return json_err('仅支持POST请求', 405)
    from cold_storage.models import add_fee_price_option
    rec, err = add_fee_price_option(request.POST.get('fee_type', ''), request.POST.get('price', ''))
    if err:
        return json_err(str(err))
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '新增计费单价档位',
        {'id': rec['id'], 'fee_type': rec['fee_type'], 'price': rec['price']},
        request.META.get('REMOTE_ADDR', '')
    )
    return json_ok(id=rec['id'], price=rec['price'])


@csrf_exempt
@admin_required
def fee_price_option_toggle(request, option_id):
    """启用/停用计费单价档位 (停用后入库表单不再出现该价格)。"""
    if request.method != 'POST':
        return json_err('仅支持POST请求', 405)
    from cold_storage.models import toggle_fee_price_option
    rec, err = toggle_fee_price_option(option_id)
    if err:
        return json_err(str(err))
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '启用/停用计费单价档位',
        {'id': rec['id'], 'fee_type': rec['fee_type'], 'price': rec['price'], 'is_active': rec['is_active']},
        request.META.get('REMOTE_ADDR', '')
    )
    return json_ok(id=rec['id'], is_active=rec['is_active'])


@csrf_exempt
@admin_required
def fee_rule_add(request):
    if request.method == 'POST':
        # 模板字段名：storage_type, price_type, price_per_unit, min_charge
        # storage.py save_fee_rule 字段名：storage_type, fee_type, fee_period, unit_price, min_unit, free_days
        # 统一规范：模板字段名 → 存储字段名，字段名映射清晰
        import re

        def safe_float(s, default=0.0):
            """安全解析浮点数：支持 '5.5' 和 '5.5元/千克/天' 等混合格式"""
            s = str(s).strip()
            match = re.search(r'[\d.]+', s)
            if match:
                try:
                    return float(match.group())
                except (ValueError, TypeError):
                    pass
            return default

        def safe_int(s, default=0):
            s = str(s).strip()
            match = re.search(r'\d+', s)
            if match:
                try:
                    return int(match.group())
                except (ValueError, TypeError):
                    pass
            return default

        data = {
            'name': request.POST.get('name', ''),
            'storage_type': request.POST.get('storage_type', ''),
            'price_type': request.POST.get('price_type', ''),
            'fee_type': request.POST.get('fee_type', ''),          # 计费方式（按重量/托盘/件）
            'fee_period': request.POST.get('fee_period', ''),      # 计费周期
            'price_per_unit': safe_float(request.POST.get('price_per_unit', 0)),
            'unit_price': safe_float(request.POST.get('unit_price', 0)),  # 兼容两种字段名
            'min_charge': safe_float(request.POST.get('min_charge', 0)),
            'min_unit': request.POST.get('min_unit', ''),
            'free_days': safe_int(request.POST.get('free_days', 0)),
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        }
        # fee_type 取值顺序：price_type > fee_type > ''
        data['fee_type'] = data['fee_type'] or data['price_type']
        # unit_price 取值顺序：price_per_unit > unit_price
        data['unit_price'] = data['unit_price'] or data['price_per_unit']
        # 清除多余的临时字段
        data.pop('price_type', None)
        data.pop('price_per_unit', None)
        data.pop('min_charge', None)
        rule = save_fee_rule(data)
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '新增计费规则',
            {'rule_id': rule['id'], 'name': data['name'], 'fee_type': data['fee_type'], 'unit_price': data['unit_price']},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok(id=rule['id'])
    return render(request, 'fee_rule_form.html', {'fee_types': FEE_TYPES, 'fee_periods': FEE_PERIODS})


# ==================== 费用统计 ====================
@admin_required
def fee_statistics(request):
    customers = get_customers()
    customer_id_raw = (request.GET.get('customer_id') or '').strip()
    # 别名识别：转换器提交的是"显示文本"（📊 全部客户总计），统一映射成 all
    if customer_id_raw in ('all', '全部', '全部客户总计', '📊 全部客户总计', '📊全部客户总计'):
        customer_id_raw = 'all'
    period = request.GET.get('period', '本月')
    start_date = (request.GET.get('start_date') or '').strip()
    end_date   = (request.GET.get('end_date') or '').strip()
    per_page = 20

    if customer_id_raw == 'all':
        # 全部客户：汇总每个客户的出库费 + 在库费
        fee_data = {'total_fee': 0, 'total_storage_fee': 0, 'total_out_fee': 0, 'fee_details': [], 'out_fee_details': [], 'daily_fees': []}
        for customer in customers:
            cid = customer.get('id')
            if not cid:
                continue
            try:
                statement = _build_statement(int(cid), period, use_today_limit=False, start_date_custom=start_date, end_date_custom=end_date) if (start_date and end_date) else _build_statement(int(cid), period, use_today_limit=False)
                fee_data['total_out_fee'] += statement.get('total_out_fee', 0)
                fee_data['total_storage_fee'] += statement.get('total_storage_fee', 0)
                # 在库明细加上客户名
                for d in statement.get('fee_details', []):
                    d['customer_name'] = customer.get('name', '')
                    fee_data['fee_details'].append(d)
                # 出库明细加上客户名
                for d in statement.get('out_fee_details', []):
                    d['customer_name'] = customer.get('name', '')
                    fee_data['out_fee_details'].append(d)
                # 按日明细：给每行打上客户名，合并进 fee_data
                for d in statement.get('daily_fees', []):
                    for r in d.get('rows', []):
                        r['customer_name'] = customer.get('name', '')
                    fee_data['daily_fees'].append(d)
            except Exception:
                continue
        fee_data['total_fee'] = round(fee_data['total_out_fee'] + fee_data['total_storage_fee'], 2)
        fee_data['total_out_fee'] = round(fee_data['total_out_fee'], 2)
        fee_data['total_storage_fee'] = round(fee_data['total_storage_fee'], 2)
        # 合并所有客户的按日明细（按日期聚合，跨客户求和 day_fee）
        _dm = {}
        for _d in fee_data['daily_fees']:
            _dm.setdefault(_d['date'], {'date': _d['date'], 'rows': [], 'day_fee': 0.0})
            _dm[_d['date']]['rows'].extend(_d.get('rows', []))
            _dm[_d['date']]['day_fee'] += _d.get('day_fee', 0.0)
        fee_data['daily_fees'] = [_dm[k] for k in sorted(_dm.keys())]
        for _d in fee_data['daily_fees']:
            _d['day_fee'] = round(_d['day_fee'], 2)
        selected_for_template = 'all'
    elif customer_id_raw:
        # 解析：数字 id 或客户名称（名称可命中多个客户 → 汇总显示）
        id_list = resolve_customer_ids(customer_id_raw, customers)
        if not id_list:
            # 未命中 → 视为空
            fee_data = {'total_fee': 0, 'total_storage_fee': 0, 'total_out_fee': 0, 'fee_details': [], 'out_fee_details': [], 'daily_fees': []}
            selected_for_template = ''
        else:
            fee_data = {'total_fee': 0, 'total_storage_fee': 0, 'total_out_fee': 0, 'fee_details': [], 'out_fee_details': [], 'daily_fees': []}
            for cid in id_list:
                try:
                    statement = _build_statement(int(cid), period, use_today_limit=False, start_date_custom=start_date, end_date_custom=end_date) if (start_date and end_date) else _build_statement(int(cid), period, use_today_limit=False)
                except Exception:
                    continue
                fee_data['total_out_fee'] += statement.get('total_out_fee', 0)
                fee_data['total_storage_fee'] += statement.get('total_storage_fee', 0)
                for d in statement.get('fee_details', []):
                    d['customer_id'] = cid
                    d['customer_name'] = next((c.get('name') for c in customers if c.get('id') == cid), '')
                    fee_data['fee_details'].append(d)
                for d in statement.get('out_fee_details', []):
                    d['customer_id'] = cid
                    d['customer_name'] = next((c.get('name') for c in customers if c.get('id') == cid), '')
                    fee_data['out_fee_details'].append(d)
                # 按日明细：打上 customer_id/name
                for d in statement.get('daily_fees', []):
                    for r in d.get('rows', []):
                        r['customer_id'] = cid
                        r['customer_name'] = next((c.get('name') for c in customers if c.get('id') == cid), '')
                    fee_data['daily_fees'].append(d)
            # 合并按日明细（可能多客户）
            _dm = {}
            for _d in fee_data['daily_fees']:
                _dm.setdefault(_d['date'], {'date': _d['date'], 'rows': [], 'day_fee': 0.0})
                _dm[_d['date']]['rows'].extend(_d.get('rows', []))
                _dm[_d['date']]['day_fee'] += _d.get('day_fee', 0.0)
            fee_data['daily_fees'] = [_dm[k] for k in sorted(_dm.keys())]
            for _d in fee_data['daily_fees']:
                _d['day_fee'] = round(_d['day_fee'], 2)
            fee_data['total_out_fee'] = round(fee_data['total_out_fee'], 2)
            fee_data['total_storage_fee'] = round(fee_data['total_storage_fee'], 2)
            fee_data['total_fee'] = round(fee_data['total_out_fee'] + fee_data['total_storage_fee'], 2)
            # 模板里"生成对账单"按钮用第一个 id；名称输入保留在 filter 字段用于回显
            selected_for_template = str(id_list[0])
            fee_data['_selected_input'] = customer_id_raw
    else:
        fee_data = {'total_fee': 0, 'total_storage_fee': 0, 'total_out_fee': 0, 'fee_details': [], 'out_fee_details': [], 'daily_fees': []}
        selected_for_template = ''

    p = paginate(fee_data.get('fee_details', []), int(request.GET.get('page', 1)), per_page)
    fee_data['fee_details'] = p['items']
    return render(request, 'fee_statistics.html', {
        'customers': customers,
        'selected_customer': selected_for_template,
        'selected_customer_input': fee_data.pop('_selected_input', customer_id_raw),
        'fee_data': fee_data,
        'total_records': p['total'],
        'total_pages': p['total_pages'],
        'current_page': p['current_page'],
        'page_range': p['page_range'],
        'has_prev': p['has_prev'],
        'has_next': p['has_next'],
        # 2026-10-10: "生成对账单" target=_blank 新标签页无 Cookie 时靠它恢复会话
        'itp_sid': request.session.session_key,
    })


@login_required
def generate_statement(request, customer_id):
    period = request.GET.get('period', '本月')
    start_date = request.GET.get('start_date', '')
    end_date = request.GET.get('end_date', '')
    
    # 如果有自定义日期，使用自定义日期
    if start_date and end_date:
        statement = _build_statement(customer_id, period, use_today_limit=False, start_date_custom=start_date, end_date_custom=end_date)
    else:
        statement = _build_statement(customer_id, period, use_today_limit=False)
    
    if not statement.get('customer'):
        from django.http import HttpResponse
        return HttpResponse('<p>客户不存在，请先在客户管理中添加客户后再生成对账单。</p><a href="/customers/">返回客户管理</a>')
    return render(request, 'statement.html', {'statement': statement, 'period': period, 'start_date': start_date, 'end_date': end_date, 'itp_sid': request.session.session_key})

@login_required
def print_statement(request, customer_id):
    period = request.GET.get('period', '本月')
    start_date = request.GET.get('start_date', '')
    end_date = request.GET.get('end_date', '')
    
    # 如果有自定义日期，使用自定义日期
    if start_date and end_date:
        statement = _build_statement(customer_id, period, use_today_limit=False, start_date_custom=start_date, end_date_custom=end_date)
    else:
        statement = _build_statement(customer_id, period, use_today_limit=False)
    
    if not statement.get('customer'):
        from django.http import HttpResponse
        return HttpResponse('<p>客户不存在。</p><a href="/customers/">返回</a>')
    return render(request, 'print_statement.html', {'statement': statement, 'period': period})


# ==================== API ====================
@login_required_json
def api_get_rooms(request, area):
    rooms = get_warehouse_rooms(area)
    return JsonResponse({'rooms': rooms})


@login_required_json
def api_get_products(request):
    products = get_products()
    return JsonResponse({'products': products})
@login_required
def product_list(request):
    """货品管理列表"""
    products = api_get_products(request).content.decode('utf-8')
    import json
    try:
        products_list = json.loads(products).get('products', [])
    except:
        products_list = []
    
    # 分页
    page = int(request.GET.get('page', 1))
    per_page = 50
    total = len(products_list)
    total_pages = (total + per_page - 1) // per_page
    start = (page - 1) * per_page
    end = start + per_page
    paged_products = products_list[start:end]
    
    return render(request, 'product_list.html', {
        'products': paged_products,
        'total_records': total,
        'total_pages': total_pages,
        'current_page': page,
    })

@login_required_json
def api_get_customer_inventory(request, customer_id):
    inventory = get_inventory()
    filtered = [i for i in inventory if str(i.get('customer_id')) == str(customer_id)]
    return JsonResponse({'inventory': filtered})


# ==================== 操作员管理 ====================
@admin_required
def operator_list(request):
    operators = get_operators()
    return render(request, 'operator_list.html', {'operators': operators})


@csrf_exempt
@admin_required
def operator_add(request):
    if request.method == 'POST':
        # XSS 防护：所有用户输入必须转义
        def safe(s, length=50):
            return str(s)[:length].replace('<', '&lt;').replace('>', '&gt;').strip()

        username = safe(request.POST.get('username', ''), 30)
        name = safe(request.POST.get('name', ''), 30)
        if not username:
            return json_err('用户名不能为空')
        if not name:
            return json_err('姓名不能为空')

        data = {
            'username': username,
            'password': request.POST.get('password', ''),
            'name': name,
            'role': request.POST.get('role', 'operator'),
        }
        operator = save_operator(data)
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '新增操作员',
            {'operator_id': operator['id'], 'username': username, 'name': name, 'role': data['role']},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok(id=operator['id'])
    return render(request, 'operator_form.html')


@csrf_exempt
@admin_required
def operator_edit(request, operator_id):
    operator = get_operator_by_id(operator_id)
    if not operator:
        return HttpResponse('操作员不存在', status=404)
    current_role = request.session.get('operator_role', '')
    current_id = request.session.get('operator_id')

    # 权限检查（GET 和 POST 均适用）
    # 规则：管理员可编辑所有人；非管理员只能编辑自己
    if current_role != 'admin' and str(current_id) != str(operator_id):
        return HttpResponse('权限不足，仅管理员可编辑其他操作员', status=403)
    # 超级管理员(id=1)不可被任何操作员编辑（但管理员可见自己的编辑页并被拒绝）
    if str(operator_id) == '1':
        return HttpResponse('超级管理员账号不可被编辑', status=403)

    if request.method == 'POST':
        # 只有管理员可以修改角色，普通操作员只能改自己的资料
        new_role = operator.get('role', 'operator')  # 默认保留原角色
        if current_role == 'admin':
            new_role = request.POST.get('role', operator.get('role', 'operator'))
        elif str(current_id) != str(operator_id):
            # 非管理员不能编辑其他人的资料
            return JsonResponse({'status': 'error', 'message': '权限不足，仅管理员可编辑其他操作员'}, status=403)
        
        # XSS 防护
        def safe(s, length=50):
            return str(s)[:length].replace('<', '&lt;').replace('>', '&gt;').strip()

        data = {
            'username': safe(request.POST.get('username', ''), 30),
            'password': request.POST.get('password', operator.get('password', '')),
            'name': safe(request.POST.get('name', ''), 30),
            'role': new_role,
        }
        update_operator(operator_id, data)
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '编辑操作员',
            {'operator_id': operator_id, 'username': data['username'], 'name': data['name'], 'role': data['role']},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok()
    return render(request, 'operator_form.html', {'operator': operator})


@csrf_exempt
@admin_required
def operator_delete(request, operator_id):
    # 超级管理员(id=1)不可被删除
    if str(operator_id) == '1':
        return JsonResponse({'status': 'error', 'message': '超级管理员账号不可被删除'}, status=403)
    # 先获取操作员信息用于日志
    operator = get_operator_by_id(operator_id)
    operator_name = operator.get('name', '') if operator else ''
    delete_operator(operator_id)
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '删除操作员',
        {'operator_id': operator_id, 'name': operator_name},
        request.META.get('REMOTE_ADDR', '')
    )
    return json_ok()


# ==================== 登录登出 ====================
@csrf_exempt
def login_page(request):
    """统一登录页：支持操作员登录，也支持客户（张三/苏俊芬等）登录"""
    import traceback
    try:
        if request.method == "POST":
            account = request.POST.get("account", "").strip()
            password = request.POST.get("password", "").strip()
            client_ip = real_client_ip(request)

            # 防暴力破解
            allowed, remaining, attempts = check_login_rate_limit(client_ip, account)
            if not allowed:
                minutes = (remaining + 59) // 60
                return render(request, "unified_login.html", {
                    "error": f"登录失败次数过多，请 {minutes} 分钟后再试"
                })
            if not account or not password:
                return render(request, "unified_login.html", {"error": "请输入账号和密码"})

            # 优先检查操作员账号
            operator = verify_operator(account, password)
            if operator:
                request.session.flush()
                request.session["operator_id"] = str(operator.get("id"))
                request.session["operator_username"] = operator.get("username")
                request.session["operator_role"] = operator.get("role")
                request.session["login_type"] = "operator"
                log_operation(
                    operator.get('id'), operator.get('username'),
                    '登录成功', {'login_type': 'operator'},
                    client_ip
                )
                clear_login_failures(client_ip, account)
                # 透明密码升级：老 SHA-256 -> PBKDF2
                try:
                    _h = operator.get('password') or ''
                    if is_legacy_hash(_h):
                        import cold_storage.models as _M
                        _M.upgrade_password(operator['id'], password, table='operators', column='password')
                except Exception as _e:
                    import logging as _lg
                    _lg.exception('操作员密码透明迁移失败')
                # 附 sid 参数用于 iOS ITP 绕过（微信浏览器拦截 Cookie 时的备用）
                request.session.save()  # 必须save()后才能获取session_key
                sid = request.session.session_key
                return HttpResponseRedirect(f"/home/?sid={sid}")

            # 再检查客户账号（张三、苏俊芬等）
            customer = verify_customer_password(account, password)
            if customer:
                request.session.flush()
                request.session["portal_customer_id"] = customer.get("id")
                request.session["portal_customer_name"] = customer.get("name")
                request.session["login_type"] = "customer"
                log_operation(
                    0, customer.get('name'),
                    '客户登录成功', {'customer_id': customer.get('id')},
                    client_ip
                )
                clear_login_failures(client_ip, account)
                # 透明密码升级：老 SHA-256 -> PBKDF2
                try:
                    _h = customer.get('login_password') or ''
                    if is_legacy_hash(_h):
                        import cold_storage.models as _M
                        _M.upgrade_password(customer['id'], password, table='customers', column='login_password')
                except Exception as _e:
                    import logging as _lg
                    _lg.exception('客户密码透明迁移失败')
                # 附 sid 参数用于 iOS ITP 绕过
                request.session.save()  # 必须save()后才能获取session_key
                sid = request.session.session_key
                return HttpResponseRedirect(f"/portal/?sid={sid}")

            # 账号密码均错误
            remaining = record_login_failure(client_ip, account)
            log_operation(
                0, account,
                '登录失败',
                {'account': account, 'remaining_attempts': remaining},
                client_ip
            )
            attempts_msg = f"（还剩 {remaining} 次机会）" if remaining > 0 else ""
            return render(request, "unified_login.html", {"error": f"账号或密码错误{attempts_msg}"})
        else:
            return render(request, "unified_login.html")
    except Exception as e:
        import logging
        logging.error(f"Login error: {traceback.format_exc()}")
        return render(request, "unified_login.html", {"error": f"系统错误: {e}"})


@csrf_exempt
def portal_login(request):
    """已废弃：统一跳转到根路径登录页"""
    return HttpResponseRedirect('/')


def portal_logout(request):
    log_operation(
        0, request.session.get('portal_customer_name', ''),
        '客户登出', {'customer_id': request.session.get('portal_customer_id')},
        request.META.get('REMOTE_ADDR', '')
    )
    if 'portal_customer_id' in request.session:
        del request.session['portal_customer_id']
    if 'portal_customer_name' in request.session:
        del request.session['portal_customer_name']
    return HttpResponseRedirect('/')


def portal_check_login(request):
    return request.session.get('portal_customer_id')


# ==================== 客户自助 Portal ====================
@customer_login_required
def portal_index(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    inventory = get_inventory()
    customer_inventory = [i for i in inventory if str(i.get('customer_id')) == str(customer_id)]
    stock_in = get_stock_in_records()
    customer_stock_in = [s for s in stock_in if str(s.get('customer_id')) == str(customer_id)]
    stock_out = get_stock_out_records()
    customer_stock_out = [s for s in stock_out if str(s.get('customer_id')) == str(customer_id)]
    today_str = datetime.now().strftime('%Y-%m-%d')
    warning_items = []
    for i in customer_inventory:
        expiry = i.get('expiry_date', '')
        if expiry and expiry >= today_str:
            days = (datetime.strptime(expiry, '%Y-%m-%d') - datetime.strptime(today_str, '%Y-%m-%d')).days
            if days <= 7:
                warning_items.append(i)
    return render(request, 'portal_index.html', {
        'customer_name': customer_name,
        'inventory_count': len(customer_inventory),
        'stock_in_count': len(customer_stock_in),
        'stock_out_count': len(customer_stock_out),
        'warning_count': len(warning_items),
    })


@customer_login_required
def portal_inventory(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    inventory = [i for i in get_inventory() if str(i.get('customer_id')) == str(customer_id)]
    return render(request, 'portal_inventory.html', {'customer_name': customer_name, 'inventory': inventory})


@customer_login_required
def portal_stock_in(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    records = [s for s in get_stock_in_records() if str(s.get('customer_id')) == str(customer_id)]
    return render(request, 'portal_stock_in.html', {'customer_name': customer_name, 'records': records})


@customer_login_required
def portal_stock_out(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    records = [s for s in get_stock_out_records() if str(s.get('customer_id')) == str(customer_id)]
    return render(request, 'portal_stock_out.html', {'customer_name': customer_name, 'records': records})


@customer_login_required
def portal_fee(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    period = request.GET.get('period', '本月')
    start_date = (request.GET.get('start_date') or '').strip()
    end_date   = (request.GET.get('end_date')   or '').strip()
    try:
        s = _build_statement(int(customer_id), period, use_today_limit=True,
                            start_date_custom=start_date, end_date_custom=end_date)
    except Exception:
        s = {}
    ctx = {
        'customer_name': customer_name,
        'customer_id': str(customer_id),
        'period': s.get('period', period),
        'start_date': s.get('start_date', start_date),
        'end_date': s.get('end_date', end_date),
        'total_fee': s.get('total_fee', 0),
        'daily_fees': s.get('daily_fees', []),
        'fee_details': s.get('fee_details', []),
        'months_count': max(1, len({d['date'][:7] for d in s.get('daily_fees', [])})) if s.get('daily_fees') else 0,
        'avg_monthly': round(s.get('total_fee', 0) / max(1, len({d['date'][:7] for d in s.get('daily_fees', [])})), 2) if s.get('daily_fees') else 0,
    }
    return render(request, 'portal_fee.html', ctx)


@customer_login_required
def portal_statement(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    period = request.GET.get('period', '本月')
    # 2026-09-19: 支持自定义时间段(用户要求: 取消本季度, 任意时间段自选)
    start_date = request.GET.get('start_date', '')
    end_date = request.GET.get('end_date', '')
    statement = _build_statement(str(customer_id), period, use_today_limit=True,
                                 start_date_custom=start_date, end_date_custom=end_date)
    return render(request, 'portal_statement.html', {
        'customer_name': customer_name,
        'period': period,
        'start_date': start_date,
        'end_date': end_date,
        'statement': statement,
    })


@customer_login_required
def portal_expiry(request):
    customer_id = portal_check_login(request)
    if not customer_id:
        return HttpResponseRedirect('/')
    customer_name = request.session.get('portal_customer_name', '')
    inventory = [i for i in get_inventory() if str(i.get('customer_id')) == str(customer_id)]
    today_str = datetime.now().strftime('%Y-%m-%d')
    warning_items = []
    for i in inventory:
        expiry = i.get('expiry_date', '')
        if expiry and expiry >= today_str:
            days = (datetime.strptime(expiry, '%Y-%m-%d') - datetime.strptime(today_str, '%Y-%m-%d')).days
            if days <= 30:
                warning_items.append({
                    'product_name': i.get('product_name', ''),
                    'quantity': i.get('quantity', ''),
                    'unit': i.get('product_unit', ''),
                    'expiry_date': expiry,
                    'days_left': days,
                })
    return render(request, 'portal_expiry.html', {'customer_name': customer_name, 'warning_items': warning_items})


def logout(request):
    # 登出时记录日志
    op_id = request.session.get('operator_id', 0)
    op_name = request.session.get('operator_username', '') or request.session.get('portal_customer_name', '')
    log_operation(
        op_id, op_name, '登出', {},
        request.META.get('REMOTE_ADDR', '')
    )
    for key in ['operator_id', 'operator_username', 'operator_role', 'portal_customer_id', 'portal_customer_name', 'login_type']:
        if key in request.session:
            del request.session[key]
    request.session.flush()
    return HttpResponseRedirect('/')


# ==================== 打印功能 ====================
@login_required
def print_stock_in(request, record_id):
    stock_in = get_stock_in_records()
    record, _ = find_record(stock_in, record_id)
    if not record:
        return HttpResponse('入库记录不存在', status=404)
    record_date = record.get('in_date', '')[:10]
    records = []
    total_quantity = 0
    for r in stock_in:
        if (str(r.get('customer_id')) == str(record.get('customer_id')) and
                r.get('in_date', '')[:10] == record_date):
            records.append(r)
            total_quantity += float(r.get('quantity', 0) or 0)
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '打印入库单',
        {'record_id': record_id, 'customer_id': record.get('customer_id'), 'total_quantity': total_quantity},
        request.META.get('REMOTE_ADDR', '')
    )
    return render(request, 'print_stock_in.html', {'records': records, 'total_quantity': total_quantity})


def _balance_as_of(stock_in, stock_out, r, as_of):
    """某货(客户+品名+库区+库房+批次)截至 as_of 当日(含)的历史结余:
    入库合计(入库日<=as_of) - 出库合计(出库日<=as_of)。"""
    as_of = (as_of or '')[:10]
    def same(x):
        return (str(x.get('customer_id', '')) == str(r.get('customer_id', '')) and
                (x.get('product_name') or '') == (r.get('product_name') or '') and
                (x.get('warehouse_area') or '') == (r.get('warehouse_area') or '') and
                (x.get('warehouse_room') or '') == (r.get('warehouse_room') or '') and
                (x.get('batch') or '') == (r.get('batch') or ''))
    in_q = sum(float(si.get('quantity', 0) or 0) for si in stock_in
               if same(si) and (si.get('in_date') or si.get('created_at') or '')[:10] <= as_of)
    out_q = sum(float(o.get('quantity', 0) or 0) for o in stock_out
                if same(o) and (o.get('out_date') or o.get('created_at') or '')[:10] <= as_of)
    return round(in_q - out_q, 2)


@login_required
def print_stock_out(request, record_id):
    stock_out = get_stock_out_records()
    stock_in = get_stock_in_records()
    inventory = get_inventory()
    record, _ = find_record(stock_out, record_id)
    if not record:
        return HttpResponse('出库记录不存在', status=404)
    record_date = record.get('created_at', '')[:10]
    records = []
    total_quantity = 0
    for r in stock_out:
        if (str(r.get('customer_id')) == str(record.get('customer_id')) and
                r.get('created_at', '')[:10] == record_date):
            remaining = 0
            stock_in_quantity = 0
            in_date = ''
            # 结余口径: 该笔出库当时(截至其出库日,含当日)的结余
            _as_of = (r.get('out_date') or r.get('created_at') or '')[:10]
            if _as_of:
                remaining = _balance_as_of(stock_in, stock_out, r, _as_of)
            # 从入库记录查找入库数量和入库日期
            for si in stock_in:
                if (str(si.get('customer_id')) == str(r.get('customer_id')) and
                        si.get('product_name') == r.get('product_name') and
                        si.get('warehouse_area') == r.get('warehouse_area') and
                        si.get('warehouse_room') == r.get('warehouse_room') and
                        (si.get('batch') or '') == (r.get('batch') or '')):
                    stock_in_quantity = float(si.get('quantity', 0) or 0)
                    in_date = si.get('in_date') or si.get('created_at', '')[:10]
                    r['production_date'] = si.get('production_date', '')
                    break
            # 库存记录: 补入库日期; 无出库日期的老单据回退为当前库存
            for item in inventory:
                if (str(item.get('customer_id')) == str(r.get('customer_id')) and
                        item.get('product_name') == r.get('product_name') and
                        item.get('warehouse_area') == r.get('warehouse_area') and
                        item.get('warehouse_room') == r.get('warehouse_room') and
                        (item.get('batch') or '') == (r.get('batch') or '')):
                    if not in_date:
                        in_date = item.get('in_date') or ''
                    if not _as_of:
                        remaining = float(item.get('quantity', 0) or 0)
                    break
            r['remaining'] = remaining
            r['stock_in_quantity'] = stock_in_quantity
            r['in_date'] = in_date
            if 'production_date' not in r:
                r['production_date'] = ''
            records.append(r)
            total_quantity += float(r.get('quantity', 0) or 0)
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '打印出库单',
        {'record_id': record_id, 'customer_id': record.get('customer_id'), 'total_quantity': total_quantity},
        request.META.get('REMOTE_ADDR', '')
    )
    return render(request, 'print_stock_out.html', {
        'records': records,
        'total_quantity': total_quantity,
    })


@login_required
def print_inventory(request, record_id):
    """库存打印"""
    inventory = get_inventory()
    record = None
    for i in inventory:
        if str(i.get('id')) == str(record_id):
            record = i
            break
    if not record:
        return HttpResponse('库存记录不存在', status=404)
    
    # 查找同一客户的所有库存
    customer_id = record.get('customer_id')
    records = [i for i in inventory if str(i.get('customer_id')) == str(customer_id)]
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '打印库存',
        {'record_id': record_id, 'customer_id': customer_id},
        request.META.get('REMOTE_ADDR', '')
    )
    return render(request, 'print_inventory.html', {
        'record': record,
        'records': records,
    })


# ==================== 勾选批量打印功能 =======================
@login_required
def print_selected_out(request):
    """批量打印选中的出库记录，所有记录合并到一张表里打印（仅限同一客户）"""
    ids_raw = request.GET.get('ids', '')
    if not ids_raw:
        return HttpResponse('请选择要打印的记录', status=400)
    try:
        record_ids = [int(x.strip()) for x in ids_raw.split(',') if x.strip()]
    except ValueError:
        return HttpResponse('无效的记录ID', status=400)
    if not record_ids:
        return HttpResponse('没有选中的记录', status=400)

    stock_out_all = get_stock_out_records()
    stock_in = get_stock_in_records()
    inventory = get_inventory()

    # 收集所有选中的记录
    records = []
    total_quantity = 0
    customer_ids = set()  # 用于检查是否为同一客户

    for record_id in record_ids:
        record, _ = find_record(stock_out_all, record_id)
        if not record:
            continue
        customer_ids.add(str(record.get('customer_id')))

        # 为每条记录补充信息（入库数量、结余等）
        remaining = 0
        stock_in_quantity = 0
        in_date = ''
        _as_of = (record.get('out_date') or record.get('created_at') or '')[:10]
        if _as_of:
            remaining = _balance_as_of(stock_in, stock_out_all, record, _as_of)

        for si in stock_in:
            if (str(si.get('customer_id')) == str(record.get('customer_id')) and
                    si.get('product_name') == record.get('product_name') and
                    si.get('warehouse_area') == record.get('warehouse_area') and
                    si.get('warehouse_room') == record.get('warehouse_room') and
                    (si.get('batch') or '') == (record.get('batch') or '')):
                stock_in_quantity = float(si.get('quantity', 0) or 0)
                in_date = si.get('in_date') or si.get('created_at', '')[:10]
                record['production_date'] = si.get('production_date', '')
                break

        for item in inventory:
            if (str(item.get('customer_id')) == str(record.get('customer_id')) and
                    item.get('product_name') == record.get('product_name') and
                    item.get('warehouse_area') == record.get('warehouse_area') and
                    item.get('warehouse_room') == record.get('warehouse_room') and
                    (item.get('batch') or '') == (record.get('batch') or '')):
                if not in_date:
                    in_date = item.get('in_date') or ''
                if not _as_of:
                    remaining = float(item.get('quantity', 0) or 0)
                break

        record['remaining'] = remaining
        record['stock_in_quantity'] = stock_in_quantity
        record['in_date'] = in_date
        if 'production_date' not in record:
            record['production_date'] = ''

        records.append(record)
        total_quantity += float(record.get('quantity', 0) or 0)

    # 2026-10-24 修复: 选中的记录全部不存在(已被删除/作废/列表页过期)时,
    # 旧代码把空 records 传给模板, 模板 records.0 触发 VariableDoesNotExist → 500 白页。
    # 现在直接返回友好提示页(400)。
    if not records:
        _missing = ', '.join(str(x) for x in record_ids)
        return HttpResponse('''
        <html>
        <head><meta charset="UTF-8"><title>提示</title></head>
        <body style="font-family: sans-serif; padding: 40px; text-align: center;">
            <h2 style="color: #e74c3c;">⚠️ 未找到选中的记录</h2>
            <p style="font-size: 16px; color: #555;">您勾选的记录不存在或已被删除（ID: <strong>{_missing}</strong>）。</p>
            <p style="font-size: 14px; color: #888;">请关闭本页，返回列表刷新后重新勾选。</p>
            <button onclick="window.close()" style="margin-top: 20px; padding: 10px 30px; font-size: 14px; cursor: pointer;">关闭</button>
        </body>
        </html>
        '''.format(_missing=_missing), status=400)

    # 校验：是否为同一客户
    if len(customer_ids) > 1:
        return HttpResponse('''
        <html>
        <head><meta charset="UTF-8"><title>提示</title></head>
        <body style="font-family: sans-serif; padding: 40px; text-align: center;">
            <h2 style="color: #e74c3c;">⚠️ 无法打印</h2>
            <p style="font-size: 16px; color: #555;">您选择了 <strong>不同客户</strong> 的出库记录，不能打印在同一张出库单上。</p>
            <p style="font-size: 14px; color: #888;">请只勾选同一客户的记录进行打印。</p>
            <button onclick="window.close()" style="margin-top: 20px; padding: 10px 30px; font-size: 14px; cursor: pointer;">关闭</button>
        </body>
        </html>
        ''', status=400)

    # 标记为已打印
    import sqlite3
    db_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'cold_storage.db')
    conn = sqlite3.connect(db_path, timeout=30)
    cursor = conn.cursor()
    for rid in record_ids:
        cursor.execute('UPDATE stock_out SET printed = 1 WHERE id = ?', (rid,))
    conn.commit()
    conn.close()

    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '批量打印出库单',
        {'record_ids': record_ids, 'total_quantity': total_quantity},
        request.META.get('REMOTE_ADDR', '')
    )
    # 直接渲染到一张表
    return render(request, 'print_stock_out.html', {
        'records': records,
        'total_quantity': total_quantity,
    })


# ==================== 入库单勾选批量打印 =======================
@login_required
def print_selected_in(request):
    """批量打印选中的入库记录，所有记录合并到一张表里打印（仅限同一客户+同一天）"""
    ids_raw = request.GET.get('ids', '')
    if not ids_raw:
        return HttpResponse('请选择要打印的记录', status=400)
    try:
        record_ids = [int(x.strip()) for x in ids_raw.split(',') if x.strip()]
    except ValueError:
        return HttpResponse('无效的记录ID', status=400)
    if not record_ids:
        return HttpResponse('没有选中的记录', status=400)

    stock_in_all = get_stock_in_records()

    # 收集所有选中的记录
    records = []
    total_quantity = 0
    customer_ids = set()
    in_dates = set()

    for record_id in record_ids:
        record, _ = find_record(stock_in_all, record_id)
        if not record:
            continue
        customer_ids.add(str(record.get('customer_id')))
        in_date_str = (record.get('in_date') or '')[:10]
        in_dates.add(in_date_str)
        records.append(record)
        total_quantity += float(record.get('quantity', 0) or 0)

    # 2026-10-24 修复: 选中的记录全部不存在(已被删除/作废/列表页过期)时,
    # 旧代码把空 records 传给模板, 模板 records.0 触发 VariableDoesNotExist → 500 白页。
    # 现在直接返回友好提示页(400)。
    if not records:
        _missing = ', '.join(str(x) for x in record_ids)
        return HttpResponse('''
        <html>
        <head><meta charset="UTF-8"><title>提示</title></head>
        <body style="font-family: sans-serif; padding: 40px; text-align: center;">
            <h2 style="color: #e74c3c;">⚠️ 未找到选中的记录</h2>
            <p style="font-size: 16px; color: #555;">您勾选的记录不存在或已被删除（ID: <strong>{_missing}</strong>）。</p>
            <p style="font-size: 14px; color: #888;">请关闭本页，返回列表刷新后重新勾选。</p>
            <button onclick="window.close()" style="margin-top: 20px; padding: 10px 30px; font-size: 14px; cursor: pointer;">关闭</button>
        </body>
        </html>
        '''.format(_missing=_missing), status=400)

    # 校验：是否为同一客户
    if len(customer_ids) > 1:
        return HttpResponse('''
        <html>
        <head><meta charset="UTF-8"><title>提示</title></head>
        <body style="font-family: sans-serif; padding: 40px; text-align: center;">
            <h2 style="color: #e74c3c;">⚠️ 无法打印</h2>
            <p style="font-size: 16px; color: #555;">您选择了 <strong>不同客户</strong> 的入库记录，不能打印在同一张入库单上。</p>
            <p style="font-size: 14px; color: #888;">请只勾选同一客户的记录进行打印。</p>
            <button onclick="window.close()" style="margin-top: 20px; padding: 10px 30px; font-size: 14px; cursor: pointer;">关闭</button>
        </body>
        </html>
        ''', status=400)

    # 校验：多条记录时是否为同一天
    if len(record_ids) > 1 and len(in_dates) > 1:
        return HttpResponse('''
        <html>
        <head><meta charset="UTF-8"><title>提示</title></head>
        <body style="font-family: sans-serif; padding: 40px; text-align: center;">
            <h2 style="color: #e74c3c;">⚠️ 无法合并打印</h2>
            <p style="font-size: 16px; color: #555;">您选择的入库记录 <strong>入库日期不同</strong>，不能打印在同一张入库单上。</p>
            <p style="font-size: 14px; color: #888;">请只勾选同一入库日期的记录进行合并打印。</p>
            <button onclick="window.close()" style="margin-top: 20px; padding: 10px 30px; font-size: 14px; cursor: pointer;">关闭</button>
        </body>
        </html>
        ''', status=400)

    # 标记为已打印
    import sqlite3
    db_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'cold_storage.db')
    conn = sqlite3.connect(db_path, timeout=30)
    cursor = conn.cursor()
    for rid in record_ids:
        cursor.execute('UPDATE stock_in SET printed = 1 WHERE id = ?', (rid,))
    conn.commit()
    conn.close()

    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '批量打印入库单',
        {'record_ids': record_ids, 'total_quantity': total_quantity},
        request.META.get('REMOTE_ADDR', '')
    )
    # 直接渲染到一张表（复用现有打印模板）
    return render(request, 'print_stock_in.html', {
        'records': records,
        'total_quantity': total_quantity,
    })


# ==================== 编辑和删除功能（业务下沉到 storage 层）====================
@csrf_exempt
@login_required
def edit_stock_in(request, record_id):
    stock_in = get_stock_in_records()
    record, _ = find_record(stock_in, record_id)
    if not record:
        return json_err('记录不存在', 404)
    if request.method == 'POST':
        _new_in_date = request.POST.get('in_date', '')
        if _new_in_date and str(_new_in_date) != str(record.get('in_date', '')):
            from cold_storage.models import _validate_in_date as _vin_date
            _e_in, _n_in = _vin_date(_new_in_date)
            if _e_in:
                return json_err(_e_in)
        # 解析数量（按托盘计费时允许为空）
        fee_type = request.POST.get('fee_type', '') or record.get('fee_type', '')
        is_pallet = '托盘' in fee_type
        try:
            qty_raw = request.POST.get('quantity', '').strip()
            quantity = float(qty_raw) if qty_raw else 0.0
        except ValueError:
            return json_err('数量格式错误')
        if is_pallet:
            try:
                pallet_count_raw = request.POST.get('pallet_count', '').strip()
                pallet_count = float(pallet_count_raw) if pallet_count_raw else 0.0
                if pallet_count <= 0:
                    return json_err('托盘数量必须大于0')
            except ValueError:
                return json_err('托盘数量格式错误')
        _v = {
            'customer_id': record.get('customer_id', ''),
            'customer_name': record.get('customer_name', ''),
            'product_name': request.POST.get('product_name', record.get('product_name', '')),
            'product_spec': request.POST.get('product_spec', record.get('product_spec', '')),
            'product_unit': request.POST.get('product_unit', record.get('product_unit', '箱')),
            'warehouse_area': request.POST.get('warehouse_area', record.get('warehouse_area', '')),
            'warehouse_room': request.POST.get('warehouse_room', record.get('warehouse_room', '')),
            'in_date': request.POST.get('in_date', record.get('in_date', '')),
            'quantity': quantity,
            'pallet_count': request.POST.get('pallet_count', ''),
            'weight': request.POST.get('weight', record.get('weight', '')),
            'fee_type': fee_type,
            'fee_price': request.POST.get('fee_price', record.get('fee_price', '')),
        }
        _errs, _auto_spec = _validate_stock_in_core(_v, is_edit=True)
        if _errs:
            return json_err('请补全以下项：' + '；'.join(_errs))
        _final_spec = _v['product_spec'] or _auto_spec or ''
        updates = {
            'product_name': _v['product_name'],
            'product_spec': _final_spec,
            'product_unit': _v['product_unit'],
            'quantity': quantity,
            'weight': _v['weight'],
            'pallet_count': _v['pallet_count'],
            'warehouse_area': _v['warehouse_area'],
            'warehouse_room': _v['warehouse_room'],
            'batch': request.POST.get('batch', record.get('batch', '')),
            'in_date': _v['in_date'],
            'production_date': request.POST.get('production_date', record.get('production_date', '')),
            'expiry_date': request.POST.get('expiry_date', record.get('expiry_date', '')),
            'fee_type': fee_type,
            'fee_price': _v['fee_price'],
        }
        _, err = update_stock_in(record_id, updates)
        if err:
            return json_err(str(err))
        # 记录操作日志
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '编辑入库单',
            {'record_id': record_id, 'updates': updates},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok()
    customers = get_customers()
    areas = get_warehouse_areas()
    return render(request, 'stock_in_edit.html', {
        'record': record, 'customers': customers, 'areas': areas, 'fee_types': FEE_TYPES,
        'price_options': _price_options_map(),
        'price_options_json': json.dumps(_price_options_map(), ensure_ascii=False),
    })


@csrf_exempt
@login_required
def _void_reason_of(request):
    """取"作废原因": 兼容 form-encoded 与 JSON body。"""
    r = str(request.POST.get('reason', '') or '').strip()
    if not r:
        try:
            _b = json.loads((request.body or b'{}').decode('utf-8', 'ignore') or '{}')
            r = str((_b or {}).get('reason', '') or '').strip()
        except Exception:
            r = ''
    return r[:200]


@login_required
def delete_stock_in(request, record_id):
    """作废入库单 (2026-09-16 用户定: 入库单只允许编辑, 不做物理删除; 误录的走"作废"留痕)。

    作废前提(与原删除守卫一致):
      ① 该批次货品从未有过出库单  ② 库存未被调整到其他库区/库房
    """
    if request.method != 'POST':
        return json_err('仅支持POST请求', 405)
    stock_in = get_stock_in_records(include_void=True)
    record, _ = find_record(stock_in, record_id)
    if not record:
        return json_err('记录不存在', 404)
    if int(record.get('is_void') or 0) == 1:
        return json_err('该入库单已作废，无需重复操作')
    reason = _void_reason_of(request)
    info, err = void_stock_in_record(
        record_id,
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        reason)
    if err:
        return json_err(str(err))
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '作废入库单',
        {'record_id': record_id, 'reason': reason,
         'batch': (info or {}).get('batch', ''),
         'product_name': (info or {}).get('product_name', ''),
         'quantity': (info or {}).get('quantity')},
        request.META.get('REMOTE_ADDR', '')
    )
    return JsonResponse({'status': 'success',
                         'message': '已作废（单据保留在台账中，可随时查阅）',
                         'id': record_id})


@csrf_exempt
@login_required
def edit_stock_out(request, record_id):
    stock_out = get_stock_out_records()
    record, _ = find_record(stock_out, record_id)
    if not record:
        return json_err('记录不存在', 404)
    if request.method == 'POST':
        updates = {
            'customer_id': request.POST.get('customer_id', record.get('customer_id', '')),
            'customer_name': request.POST.get('customer_name', record.get('customer_name', '')),
            'product_name': request.POST.get('product_name', record.get('product_name', '')),
            'warehouse_area': request.POST.get('warehouse_area', record.get('warehouse_area', '')),
            'warehouse_room': request.POST.get('warehouse_room', record.get('warehouse_room', '')),
            'batch': request.POST.get('batch', record.get('batch', '')),
            'in_date': request.POST.get('in_date', record.get('in_date', '')),
            'quantity': float(request.POST.get('quantity', record.get('quantity', 0)) or 0),
        }
        try:
            _, err = update_stock_out(record_id, updates)
        except ValueError as ve:
            return json_err(str(ve))
        if err:
            return json_err(str(err))
        # 记录操作日志
        log_operation(
            request.session.get('operator_id', 0),
            request.session.get('operator_username', ''),
            '编辑出库单',
            {'record_id': record_id, 'updates': updates},
            request.META.get('REMOTE_ADDR', '')
        )
        return json_ok()
    inventory = get_inventory()
    customers = get_customers()
    # 2026-09-16 智能三层批次下拉: 已出清批次置灰列出(让仓管看清同品名有几批货、哪批已出清),
    # 避免像 9/10 客户6 那样批次选错。
    _bp = get_batch_dropdown_payload()
    _cid = str(record.get('customer_id'))
    _cleared = [b for b in _bp['cleared'] if str(b.get('customer_id')) == _cid]
    return render(request, 'stock_out_edit.html', {
        'record': record,
        'inventory_json': json.dumps(inventory, ensure_ascii=False),
        'cleared_batches_json': json.dumps(_cleared, ensure_ascii=False),
        'hist_products_json': json.dumps(_bp['hist'], ensure_ascii=False),
        'customers_json': json.dumps(customers, ensure_ascii=False),
    })


@login_required
def delete_stock_out(request, record_id):
    """作废出库单 (2026-09-16 用户定: 不做物理删除; 误录的走"作废"留痕 + 库存自动回补)。

    作废后果 = 该笔货退回库存 + 该笔不再进计费时间线(仓储费自动重算)。
    """
    if request.method != 'POST':
        return json_err('仅支持POST请求', 405)
    stock_out = get_stock_out_records(include_void=True)
    record, _ = find_record(stock_out, record_id)
    if not record:
        return json_err('记录不存在', 404)
    if int(record.get('is_void') or 0) == 1:
        return json_err('该出库单已作废，无需重复操作')
    reason = _void_reason_of(request)
    info, err = void_stock_out_record(
        record_id,
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        reason)
    if err:
        return json_err(str(err))
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '作废出库单',
        {'record_id': record_id, 'reason': reason,
         'batch': (info or {}).get('batch', ''),
         'product_name': (info or {}).get('product_name', ''),
         'quantity': (info or {}).get('quantity')},
        request.META.get('REMOTE_ADDR', '')
    )
    return JsonResponse({'status': 'success',
                         'message': '已作废（库存已回补，单据保留在台账中）',
                         'id': record_id})


# ==================== Excel 导出（出入库合并）====================
def _build_excel_doc(record, records, doc_type='in'):
    """生成出入库 Excel 文档"""
    from openpyxl import Workbook
    from openpyxl.styles import Font, Alignment, Border, Side
    wb = Workbook()
    ws = wb.active
    ws.title = '入库单' if doc_type == 'in' else '出库单'
    title_font = Font(size=18, bold=True)
    header_font = Font(size=12, bold=True)
    center = Alignment(horizontal='center', vertical='center')
    thin = Border(left=Side(style='thin'), right=Side(style='thin'), top=Side(style='thin'), bottom=Side(style='thin'))
    ws['A1'] = '入库单' if doc_type == 'in' else '出库单'
    ws['A1'].font = title_font
    ws['A1'].alignment = center
    ws.merge_cells('A1:G1' if doc_type == 'in' else 'A1:H1')
    date_field = 'in_date' if doc_type == 'in' else 'out_date'
    record_date = record.get(date_field) or record.get('created_at', '')[:10]
    ws['A3'] = '客户名称:'
    ws['B3'] = record.get('customer_name', '')
    ws['E3'] = '入库日期:' if doc_type == 'in' else '出库日期:'
    ws['F3'] = record_date
    if doc_type == 'in':
        headers = ['序号', '库房', '货品名称', '规格', '单位', '数量', '批次']
    else:
        headers = ['序号', '库房', '货品名称', '规格', '单位', '出库数量', '结余数量', '批次']
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=5, column=col, value=h)
        cell.font = header_font
        cell.alignment = center
        cell.border = thin
    total_qty = 0
    for idx, r in enumerate(records):
        row = 6 + idx
        room = f"{r.get('warehouse_area', '')}-{r.get('warehouse_room', '')}"
        data = [idx + 1, room, r.get('product_name', ''), r.get('product_spec', ''),
                r.get('product_unit', ''), r.get('quantity', 0)]
        if doc_type == 'out':
            data.append(r.get('remaining', 0))
        data.append(r.get('batch', ''))
        for col, val in enumerate(data, 1):
            cell = ws.cell(row=row, column=col, value=val)
            cell.alignment = center
            cell.border = thin
        total_qty += float(r.get('quantity', 0) or 0)
    total_row = 6 + len(records)
    ws.cell(row=total_row, column=5, value='合计:').font = header_font
    ws.cell(row=total_row, column=6, value=total_qty).font = header_font
    widths = [8, 10, 20, 12, 8, 10, 10, 15] if doc_type == 'out' else [8, 10, 20, 12, 8, 10, 15]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[chr(64 + i)].width = w
    return wb


@login_required
def export_stock_in_excel(request, record_id):
    stock_in = get_stock_in_records()
    record, _ = find_record(stock_in, record_id)
    if not record:
        return json_err('记录不存在')
    record_date = record.get('in_date') or record.get('created_at', '')[:10]
    records = [r for r in stock_in
               if str(r.get('customer_id')) == str(record.get('customer_id'))
               and (r.get('in_date') or r.get('created_at', '')[:10]) == record_date]
    wb = _build_excel_doc(record, records, 'in')
    buffer = BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '导出入库单Excel',
        {'record_id': record_id, 'customer_id': record.get('customer_id'), 'date': record_date},
        request.META.get('REMOTE_ADDR', '')
    )
    response = FileResponse(buffer, as_attachment=True,
                           filename=f'入库单_{record.get("customer_name", "")}_{record_date}.xlsx')
    response['Content-Type'] = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    return response


@login_required
def export_stock_out_excel(request, record_id):
    stock_out = get_stock_out_records()
    inventory = get_inventory()
    record, _ = find_record(stock_out, record_id)
    if not record:
        return json_err('记录不存在')
    record_date = record.get('out_date') or record.get('created_at', '')[:10]
    records = []
    for r in stock_out:
        if (str(r.get('customer_id')) == str(record.get('customer_id'))
                and (r.get('out_date') or r.get('created_at', '')[:10]) == record_date):
            remaining = 0
            for item in inventory:
                if (str(item.get('customer_id')) == str(r.get('customer_id'))
                        and item.get('product_name') == r.get('product_name')
                        and item.get('warehouse_area') == r.get('warehouse_area')
                        and item.get('warehouse_room') == r.get('warehouse_room')):
                    remaining = float(item.get('quantity', 0) or 0)
                    break
            r['remaining'] = remaining
            records.append(r)
    wb = _build_excel_doc(record, records, 'out')
    buffer = BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    log_operation(
        request.session.get('operator_id', 0),
        request.session.get('operator_username', ''),
        '导出出库单Excel',
        {'record_id': record_id, 'customer_id': record.get('customer_id'), 'date': record_date},
        request.META.get('REMOTE_addr', '')
    )
    response = FileResponse(buffer, as_attachment=True,
                           filename=f'出库单_{record.get("customer_name", "")}_{record_date}.xlsx')
    response['Content-Type'] = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    return response
