"""
冷库系统数据访问层 — SQLite 实现
接口与 JSON 版 storage.py 完全一致，可无缝替换。
"""
import hashlib
import re
import threading
import time
import os
from datetime import datetime
import sqlite3
import json
from functools import lru_cache
from cold_storage.db import (
    get_db, init_schema, migrate_json_to_sqlite,
    db_health_check, backup_to_json,
    close_connection, reset_connections,
)

_PASSWORD_SALT = os.environ.get(
    'PASSWORD_HASH_SALT',
    'yuhai-cold-storage-salt-2026'
)

# ============================================================
# 公共工具函数

def safe_float(v, default=0.0):
    """安全转换为浮点数"""
    try:
        return float(str(v).strip()) if str(v).strip() else default
    except (ValueError, TypeError):
        return default

def safe_int(v, default=0):
    """安全转换为整数"""
    try:
        return int(float(str(v).strip())) if str(v).strip() else default
    except (ValueError, TypeError):
        return default

def escape_html(s, max_length=None):
    """转义HTML特殊字符，防止XSS"""
    if s is None:
        return ''
    result = str(s).replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
    if max_length:
        result = result[:max_length]
    return result

# ============================================================
# 缓存装饰器（用于不常变化的数据）

def ttl_cache(maxsize=128, ttl=300):
    """带过期时间的简单缓存装饰器"""
    cache = {}
    def decorator(func):
        def wrapper(*args, **kwargs):
            key = str(args) + str(sorted(kwargs.items()))
            now = time.time()
            if key in cache:
                result, expire_time = cache[key]
                if now < expire_time:
                    return result
            result = func(*args, **kwargs)
            cache[key] = (result, now + ttl)
            return result
        wrapper.cache = cache
        wrapper.clear_cache = lambda: cache.clear()
        return wrapper
    return decorator

# ============================================================
# 密码工具
# ============================================================

def hash_password(password: str) -> str:
    return hashlib.sha256(
        f"{_PASSWORD_SALT}{password}".encode('utf-8')
    ).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    if not password or not hashed:
        return False
    if len(hashed) == 64:
        return hash_password(password) == hashed
    return False

# ============================================================
# 登录防暴力破解（进程内存）
# ============================================================
_login_fail_lock = threading.Lock()
_login_fail_cache = {}
_LOCKOUT_DURATION = 900   # 15 分钟
_MAX_ATTEMPTS = 5


def check_login_rate_limit(ip: str, account: str) -> tuple:
    key = (ip.strip(), account.strip().lower())
    now = time.time()
    cutoff = now - _LOCKOUT_DURATION
    with _login_fail_lock:
        if key in _login_fail_cache:
            _login_fail_cache[key] = [t for t in _login_fail_cache[key] if t > cutoff]
            if not _login_fail_cache[key]:
                del _login_fail_cache[key]
        if key not in _login_fail_cache:
            return True, 0, _MAX_ATTEMPTS
        attempts = _login_fail_cache[key]
        oldest = min(attempts)
        remaining = int(_LOCKOUT_DURATION - (now - oldest))
        if remaining > 0:
            return False, remaining, 0
        return True, 0, max(0, _MAX_ATTEMPTS - len(attempts))


def record_login_failure(ip: str, account: str) -> int:
    key = (ip.strip(), account.strip().lower())
    now = time.time()
    with _login_fail_lock:
        if key not in _login_fail_cache:
            _login_fail_cache[key] = []
        _login_fail_cache[key].append(now)
        return max(0, _MAX_ATTEMPTS - len(_login_fail_cache[key]))


def clear_login_failures(ip: str, account: str):
    key = (ip.strip(), account.strip().lower())
    with _login_fail_lock:
        _login_fail_cache.pop(key, None)

# ============================================================
# 初始化（启动时调用）
# ============================================================
_initialized = False
_init_lock = threading.Lock()


def ensure_init():
    """确保数据库已初始化 + 迁移"""
    global _initialized
    if _initialized:
        return
    with _init_lock:
        if _initialized:
            return
        init_schema()
        migrate_json_to_sqlite()
        # 确保超级管理员存在
        _ensure_admin()
        _initialized = True


def _ensure_admin():
    """确保 id=1 超级管理员存在"""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id FROM operators WHERE id=1"
        ).fetchone()
        if not row:
            conn.execute("""
                INSERT INTO operators (id, username, password, name, role, is_active, created_at)
                VALUES (1, 'admin', ?, '系统管理员', 'admin', 1, ?)
            """, (hash_password('admin123'), datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
            print("✅ 已创建超级管理员账号 (admin / admin123)")


# ============================================================
# 客户
# ============================================================
def get_customers():
    ensure_init()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM customers ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


def get_customer_by_id(customer_id):
    ensure_init()
    try:
        cid = int(customer_id)
    except (ValueError, TypeError):
        return None
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM customers WHERE id=?", (cid,)
        ).fetchone()
        return dict(row) if row else None


def save_customer(data: dict):
    """新建客户，自动分配 id。检查登录账号唯一性。XSS 防护。"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    raw_pwd = data.get('login_password', '')
    login_password = hash_password(raw_pwd) if raw_pwd else ''
    login_account = data.get('login_account', '')[:30]

    # XSS 防护：转义 HTML 特殊字符
    def escape_html(s, length=100):
        s = str(s)[:length]
        return (s.replace('&', '&amp;')
                 .replace('<', '&lt;')
                 .replace('>', '&gt;')
                 .replace('"', '&quot;')
                 .replace("'", '&#x27;'))

    with get_db() as conn:
        # 检查登录账号是否已存在
        if login_account:
            existing = conn.execute(
                "SELECT id FROM customers WHERE login_account=?", (login_account,)
            ).fetchone()
            if existing:
                return {'status': 'error', 'message': '该登录账号已被使用，请换一个'}

        conn.execute("""
            INSERT INTO customers (name, phone, address, remark,
                login_account, login_password, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            escape_html(data.get('name', ''), 50),
            escape_html(data.get('phone', ''), 20),
            escape_html(data.get('address', ''), 200),
            escape_html(data.get('remark', ''), 500),
            login_account,
            login_password,
            now,
        ))
        cid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

        row = conn.execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
        return dict(row)


def update_customer(customer_id, data: dict):
    """更新客户，保留原密码"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    try:
        cid = int(customer_id)
    except (ValueError, TypeError):
        raise Exception(f"客户ID {customer_id} 无效")

    with get_db() as conn:
        existing = conn.execute(
            "SELECT login_password FROM customers WHERE id=?", (cid,)
        ).fetchone()
        if not existing:
            raise Exception(f"客户ID {customer_id} 不存在")

        raw_pwd = data.get('login_password', '')
        if not raw_pwd:
            # 密码字段为空 → 保留原密码
            login_password = existing['login_password']
        elif len(raw_pwd) == 64:
            # 收到的是 64 位哈希 → 区分两种情况：
            # (1) 与原密码相同 → 用户未改密码，保持原样
            # (2) 与原密码不同 → 用户复制粘贴了旧的哈希，视为无效输入，保留原密码
            login_password = existing['login_password']
        else:
            # 明文密码 → 哈希后存储
            login_password = hash_password(raw_pwd)

        conn.execute("""
            UPDATE customers SET
                name=?, phone=?, address=?, remark=?,
                login_account=?, login_password=?,
                updated_at=?
            WHERE id=?
        """, (
            data.get('name', '')[:50],
            data.get('phone', '')[:20],
            data.get('address', '')[:200],
            data.get('remark', '')[:500],
            data.get('login_account', '')[:30],
            login_password,
            now, cid
        ))


def delete_customer(customer_id):
    """删除客户（级联删除已由 SQLite FK ON DELETE CASCADE 处理）"""
    ensure_init()
    try:
        cid = int(customer_id)
    except (ValueError, TypeError):
        return
    with get_db() as conn:
        conn.execute("DELETE FROM customers WHERE id=?", (cid,))


def delete_customer_cascade(customer_id):
    """删除客户及所有关联数据"""
    ensure_init()
    cid = int(customer_id)
    with get_db() as conn:
        conn.execute("DELETE FROM inventory WHERE customer_id=?", (cid,))
        conn.execute("DELETE FROM stock_in WHERE customer_id=?", (cid,))
        conn.execute("DELETE FROM stock_out WHERE customer_id=?", (cid,))
        conn.execute("DELETE FROM customers WHERE id=?", (cid,))


def verify_customer_password(account, password):
    """验证客户密码，大小写不敏感"""
    ensure_init()
    al = account.lower().strip()
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM customers WHERE lower(login_account)=?",
            (al,)
        ).fetchone()
        if not row:
            return None
        hashed = row['login_password'] or ''
        if verify_password(password, hashed):
            return dict(row)
        if password == hashed:  # 明文兼容
            conn.execute(
                "UPDATE customers SET login_password=? WHERE id=?",
                (hash_password(password), row['id'])
            )
            return dict(row)
        return None


# ============================================================
# 操作员
# ============================================================
def get_operators():
    ensure_init()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM operators WHERE is_active=1 ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


def get_operator_by_id(operator_id):
    ensure_init()
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM operators WHERE id=?", (int(operator_id),)
        ).fetchone()
        return dict(row) if row else None


def save_operator(data: dict):
    """新建操作员"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    raw_pwd = data.get('password', '')
    password = hash_password(raw_pwd) if raw_pwd else hash_password('')

    with get_db() as conn:
        conn.execute("""
            INSERT INTO operators (username, password, name, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
        """, (
            (data.get('username') or '')[:30],
            password,
            (data.get('name') or '')[:30],
            data.get('role', 'operator'),
            now,
        ))
        oid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        row = conn.execute("SELECT * FROM operators WHERE id=?", (oid,)).fetchone()
        return dict(row)


def update_operator(operator_id, data: dict):
    """更新操作员"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    oid = int(operator_id)

    with get_db() as conn:
        existing = conn.execute(
            "SELECT password FROM operators WHERE id=?", (oid,)
        ).fetchone()
        if not existing:
            return None

        raw_pwd = data.get('password', '')
        if raw_pwd:
            password = hash_password(raw_pwd) if len(raw_pwd) != 64 else raw_pwd
        else:
            password = existing['password']

        conn.execute("""
            UPDATE operators SET
                username=?, password=?, name=?, role=?, updated_at=?
            WHERE id=?
        """, (
            (data.get('username') or '')[:30],
            password,
            (data.get('name') or '')[:30],
            data.get('role', 'operator'),
            now, oid,
        ))
        row = conn.execute("SELECT * FROM operators WHERE id=?", (oid,)).fetchone()
        return dict(row)


def delete_operator(operator_id):
    ensure_init()
    oid = int(operator_id)
    with get_db() as conn:
        conn.execute("UPDATE operators SET is_active=0, updated_at=? WHERE id=?",
                     (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), oid))


def update_operator_last_login(operator_id):
    """更新最后登录时间（非阻塞）"""
    try:
        ensure_init()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        with get_db() as conn:
            conn.execute("UPDATE operators SET last_login=? WHERE id=?",
                         (now, int(operator_id)))
    except Exception as e:
        # 静默处理，不阻塞登录流程
        import logging
        logging.debug(f"更新最后登录时间失败（非阻塞）: {e}")


def verify_operator(username, password):
    """验证操作员，大小写不敏感"""
    ensure_init()
    ul = username.lower().strip()
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM operators WHERE lower(username)=? AND is_active=1",
            (ul,)
        ).fetchone()
        if not row:
            return None
        hashed = row['password'] or ''
        if verify_password(password, hashed):
            update_operator_last_login(row['id'])
            return dict(row)
        if password == hashed:
            conn.execute(
                "UPDATE operators SET password=? WHERE id=?",
                (hash_password(password), row['id'])
            )
            update_operator_last_login(row['id'])
            return dict(row)
        return None


# ============================================================
# 货品
# ============================================================
def get_products():
    ensure_init()
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM products ORDER BY id").fetchall()
        return [dict(r) for r in rows]


def save_product(data: dict):
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with get_db() as conn:
        conn.execute("""
            INSERT INTO products (name, spec, unit, customer_id, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            data.get('name', '')[:50],
            data.get('spec', '')[:100],
            data.get('unit', '')[:20],
            data.get('customer_id'),
            now,
        ))
        pid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        row = conn.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
        return dict(row)

# ============================================================
# 计费规则
# ============================================================
WAREHOUSE_STRUCTURE = {
    'A': [f'A{i}' for i in range(1, 10)],
    'B': [f'B{i}' for i in range(1, 9)],
    'C': [f'C{i}' for i in range(1, 7)],
    'D': ['D1'],
}

FEE_TYPES = ['按重量（元/千克/天）', '按托盘（元/托盘/天）']
FEE_PERIODS = [
    '入库当日计费/出库当日也计费',
    '入库当日计费/出库当日不计费',
    '入库当日不计费/出库当日计费',
    '按自然日全量计费',
]


@ttl_cache(maxsize=1, ttl=60)
def get_fee_rules():
    """获取所有启用的计费规则（带60秒缓存）"""
    ensure_init()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM fee_rules WHERE is_active=1 ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


def get_fee_rule_by_id(rule_id):
    ensure_init()
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM fee_rules WHERE id=?", (int(rule_id),)
        ).fetchone()
        return dict(row) if row else None


def save_fee_rule(data: dict):
    """新建计费规则"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    def safe_float(v, default=0.0):
        s = str(v).strip()
        m = re.search(r'[\d.]+', s)
        return float(m.group()) if m else default

    def safe_int(v, default=0):
        s = str(v).strip()
        m = re.search(r'\d+', s)
        return int(m.group()) if m else default

    with get_db() as conn:
        conn.execute("""
            INSERT INTO fee_rules (name, storage_type, fee_type, fee_period,
                unit_price, min_unit, min_charge, free_days, price_per_unit,
                is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """, (
            (data.get('name') or '')[:50],
            data.get('storage_type', '')[:50],
            data.get('fee_type') or data.get('price_type') or '',
            data.get('fee_period', '')[:50],
            safe_float(data.get('unit_price', 0)) or safe_float(data.get('price_per_unit', 0)),
            data.get('min_unit', '')[:20],
            safe_float(data.get('min_charge', 0)),
            safe_int(data.get('free_days', 0)),
            safe_float(data.get('price_per_unit', 0)),
            now,
        ))
        rid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        row = conn.execute("SELECT * FROM fee_rules WHERE id=?", (rid,)).fetchone()
        # 清除费率规则缓存
        get_fee_rules.clear_cache()
        return dict(row)


def update_fee_rule(rule_id, data: dict):
    """更新计费规则"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    def safe_float(v, default=0.0):
        s = str(v).strip()
        m = re.search(r'[\d.]+', s)
        return float(m.group()) if m else default

    def safe_int(v, default=0):
        s = str(v).strip()
        m = re.search(r'\d+', s)
        return int(m.group()) if m else default

    with get_db() as conn:
        conn.execute("""
            UPDATE fee_rules SET
                name=?, storage_type=?, fee_type=?, fee_period=?,
                unit_price=?, min_unit=?, min_charge=?, free_days=?,
                price_per_unit=?, updated_at=?
            WHERE id=?
        """, (
            (data.get('name') or '')[:50],
            data.get('storage_type', '')[:50],
            data.get('fee_type') or data.get('price_type') or '',
            data.get('fee_period', '')[:50],
            safe_float(data.get('unit_price', 0)) or safe_float(data.get('price_per_unit', 0)),
            data.get('min_unit', '')[:20],
            safe_float(data.get('min_charge', 0)),
            safe_int(data.get('free_days', 0)),
            safe_float(data.get('price_per_unit', 0)),
            now, int(rule_id),
        ))
        # 清除费率规则缓存
        get_fee_rules.clear_cache()


def delete_fee_rule(rule_id):
    """软删除计费规则"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with get_db() as conn:
        conn.execute(
            "UPDATE fee_rules SET is_active=0, updated_at=? WHERE id=?",
            (now, int(rule_id))
        )
        # 清除费率规则缓存
        get_fee_rules.clear_cache()

# ============================================================
# 入库记录
# ============================================================
def get_stock_in_records():
    ensure_init()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM stock_in ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def save_stock_in(data: dict):
    """新建入库单 + 联动库存。验证数量不能为负。"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # 使用模块级 safe_float 函数
    sf = safe_float

    # 验证数量不能为负
    qty = sf(data.get('quantity', 0))
    pallet = int(sf(data.get('pallet_count', 0)))
    if qty < 0 or pallet < 0:
        return {'status': 'error', 'message': '数量不能为负数'}

    with get_db() as conn:
        conn.execute("""
            INSERT INTO stock_in (customer_id, customer_name, product_name,
                product_spec, product_unit, quantity, weight, pallet_count,
                warehouse_area, warehouse_room, batch, in_date, production_date, expiry_date,
                fee_type, fee_price, remark, operator_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data.get('customer_id'),
            data.get('customer_name', ''),
            data.get('product_name', ''),
            data.get('product_spec', ''),
            data.get('product_unit', '件'),
            sf(data.get('quantity', 0)),
            sf(data.get('weight', 0)),
            int(sf(data.get('pallet_count', 0))),
            data.get('warehouse_area', ''),
            data.get('warehouse_room', ''),
            data.get('batch', ''),
            data.get('in_date') or now[:10],
            data.get('production_date', ''),
            data.get('expiry_date', ''),
            data.get('fee_type', ''),
            sf(data.get('fee_price', 0)),
            data.get('remark', ''),
            data.get('operator_id'),
            now,
        ))
        sid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        row = conn.execute("SELECT * FROM stock_in WHERE id=?", (sid,)).fetchone()
        record = dict(row)
        # 联动库存
        _update_inventory_on_stock_in(conn, record)
        return record


def update_stock_in(record_id, updates: dict):
    """更新入库单 + 联动库存"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    sf = safe_float

    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM stock_in WHERE id=?", (int(record_id),)
        ).fetchone()
        if not existing:
            return None, Exception("记录不存在")

        old = dict(existing)
        new_qty = sf(updates.get('quantity', old['quantity']))
        new_weight = sf(updates.get('weight', old['weight']))
        new_pallet = int(sf(updates.get('pallet_count', old['pallet_count'])))
        new_area = updates.get('warehouse_area', old['warehouse_area'])
        new_room = updates.get('warehouse_room', old['warehouse_room'])
        fee_type = updates.get('fee_type', old['fee_type'])
        fee_price = sf(updates.get('fee_price', old['fee_price']))

        conn.execute("""
            UPDATE stock_in SET
                customer_id=?, customer_name=?, product_name=?, product_spec=?,
                product_unit=?, quantity=?, weight=?, pallet_count=?,
                warehouse_area=?, warehouse_room=?, batch=?, in_date=?,
                production_date=?, expiry_date=?, fee_type=?, fee_price=?, remark=?,
                operator_id=?, updated_at=?
            WHERE id=?
        """, (
            updates.get('customer_id', old['customer_id']),
            updates.get('customer_name', old['customer_name']),
            updates.get('product_name', old['product_name']),
            updates.get('product_spec', old['product_spec']),
            updates.get('product_unit', old['product_unit']),
            new_qty, new_weight, new_pallet,
            new_area, new_room,
            updates.get('batch', old['batch']),
            updates.get('in_date', old['in_date']),
            updates.get('production_date', old.get('production_date', '')),
            updates.get('expiry_date', old['expiry_date']),
            fee_type, fee_price,
            updates.get('remark', old['remark']),
            old['operator_id'],
            now, int(record_id),
        ))
        updated = dict(conn.execute(
            "SELECT * FROM stock_in WHERE id=?", (int(record_id),)
        ).fetchone())

        # 库存联动
        _update_inventory_after_edit(conn, old, updated)
        return updated, None


def delete_stock_in_record(record_id):
    """删除入库单 + 减少库存"""
    ensure_init()
    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM stock_in WHERE id=?", (int(record_id),)
        ).fetchone()
        if not existing:
            return Exception("记录不存在")
        old = dict(existing)
        conn.execute("DELETE FROM stock_in WHERE id=?", (int(record_id),))
        _update_inventory_after_delete(conn, old)
    return None


def _update_inventory_on_stock_in(conn, record):
    """入库时联动更新库存（事务内）"""
    sf = safe_float

    batch = record.get('batch') or ''
    cid = int(record['customer_id'])
    fee_type = record.get('fee_type', '')

    if '托盘' in fee_type or '托' in fee_type:
        delta = int(sf(record.get('pallet_count', 0)))
    else:
        delta = sf(record.get('quantity', 0))

    existing = conn.execute("""
        SELECT id, quantity, pallet_count FROM inventory
        WHERE customer_id=? AND product_name=? AND warehouse_area=?
          AND warehouse_room=? AND batch=?
    """, (cid, record.get('product_name', ''),
          record.get('warehouse_area', ''),
          record.get('warehouse_room', ''), batch)).fetchone()

    if existing:
        if '托盘' in fee_type or '托' in fee_type:
            # 托盘模式：quantity 和 pallet_count 同步增加
            new_qty = sf(existing['quantity']) + delta
            new_pallet = existing['pallet_count'] + delta
        else:
            new_qty = sf(existing['quantity']) + delta
            new_pallet = existing['pallet_count']
        conn.execute("""
            UPDATE inventory SET quantity=?, pallet_count=?, weight=?,
                fee_type=?, fee_price=?, in_date=?, expiry_date=?,
                production_date=?, product_id=?, updated_at=?
            WHERE id=?
        """, (new_qty, new_pallet,
              sf(record.get('weight', 0)),
              fee_type, sf(record.get('fee_price', 0)),
              record.get('in_date') or '',
              record.get('expiry_date', ''),
              record.get('production_date', ''),
              record.get('product_id'),
              datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
              existing['id']))
    else:
        conn.execute("""
            INSERT INTO inventory (customer_id, customer_name, product_id, product_name,
                product_spec, product_unit, weight, warehouse_area, warehouse_room,
                batch, quantity, pallet_count, in_date, expiry_date,
                fee_type, fee_price, created_at, production_date)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            cid, record.get('customer_name', ''),
            record.get('product_id'), record.get('product_name', ''),
            record.get('product_spec', ''),
            record.get('product_unit', '件'),
            sf(record.get('weight', 0)),
            record.get('warehouse_area', ''), record.get('warehouse_room', ''),
            batch,
            sf(record.get('quantity', 0)),
            int(sf(record.get('pallet_count', 0))),
            record.get('in_date') or '',
            record.get('expiry_date', ''),
            fee_type, sf(record.get('fee_price', 0)),
            datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            record.get('production_date', ''),
        ))


def _update_inventory_after_edit(conn, old, new):
    """编辑入库单后联动库存"""
    sf = safe_float

    fee_type = new.get('fee_type') or old.get('fee_type', '')
    is_pallet = '托盘' in fee_type or '托' in fee_type

    if is_pallet:
        old_delta = -int(sf(old.get('pallet_count', 0)))
        new_delta = int(sf(new.get('pallet_count', 0)))
        delta = old_delta + new_delta
    else:
        delta = sf(new.get('quantity', 0)) - sf(old.get('quantity', 0))

    batch = old.get('batch') or ''
    cid = int(old['customer_id'])

    # 扣减旧位置
    old_key = (cid, old.get('product_name', ''), old.get('warehouse_area', ''),
               old.get('warehouse_room', ''), batch)
    new_key = (cid, new.get('product_name', ''),
               new.get('warehouse_area', old.get('warehouse_area', '')),
               new.get('warehouse_room', old.get('warehouse_room', '')),
               new.get('batch', batch))

    if old_key == new_key:
        # 同库区：调整数量
        existing = conn.execute("""
            SELECT id, quantity, pallet_count FROM inventory
            WHERE customer_id=? AND product_name=? AND warehouse_area=?
              AND warehouse_room=? AND batch=?
        """, old_key).fetchone()
        if existing:
            if is_pallet:
                new_val = max(0, existing['pallet_count'] + delta)
                conn.execute(
                    "UPDATE inventory SET pallet_count=?, fee_type=?, fee_price=?, in_date=?, production_date=?, expiry_date=?, updated_at=? WHERE id=?",
                    (new_val, fee_type, sf(new.get('fee_price', 0)),
                     new.get('in_date', ''),
                     new.get('production_date', ''), new.get('expiry_date', ''),
                     datetime.now().strftime('%Y-%m-%d %H:%M:%S'), existing['id'])
                )
            else:
                new_val = sf(existing['quantity']) + delta
                conn.execute(
                    "UPDATE inventory SET quantity=?, fee_type=?, fee_price=?, in_date=?, production_date=?, expiry_date=?, updated_at=? WHERE id=?",
                    (new_val, fee_type, sf(new.get('fee_price', 0)),
                     new.get('in_date', ''),
                     new.get('production_date', ''), new.get('expiry_date', ''),
                     datetime.now().strftime('%Y-%m-%d %H:%M:%S'), existing['id'])
                )
    else:
        # 跨库区：先扣旧位置，再加新位置
        _adjust_inventory(conn, old_key, is_pallet, -sf(old.get('quantity', 0)) if not is_pallet else -int(sf(old.get('pallet_count', 0))))
        _add_inventory(conn, new, is_pallet)


def _update_inventory_after_delete(conn, record):
    """删除入库单后恢复库存"""
    sf = safe_float

    fee_type = record.get('fee_type', '')
    is_pallet = '托盘' in fee_type or '托' in fee_type
    if is_pallet:
        delta = -int(sf(record.get('pallet_count', 0)))
    else:
        delta = -sf(record.get('quantity', 0))
    key = (int(record['customer_id']), record.get('product_name', ''),
           record.get('warehouse_area', ''), record.get('warehouse_room', ''),
           record.get('batch') or '')
    _adjust_inventory(conn, key, is_pallet, delta)


def _adjust_inventory(conn, key, is_pallet, delta):
    """调整指定库存项的数量"""
    sf = safe_float
    existing = conn.execute("""
        SELECT id, quantity, pallet_count FROM inventory
        WHERE customer_id=? AND product_name=? AND warehouse_area=?
          AND warehouse_room=? AND batch=?
    """, key).fetchone()
    if existing:
        if is_pallet:
            new_val = existing['pallet_count'] + delta
            if new_val <= 0:
                conn.execute("DELETE FROM inventory WHERE id=?", (existing['id'],))
            else:
                conn.execute(
                    "UPDATE inventory SET pallet_count=? WHERE id=?",
                    (new_val, existing['id'])
                )
        else:
            new_val = sf(existing['quantity']) + delta
            if new_val <= 0:
                conn.execute("DELETE FROM inventory WHERE id=?", (existing['id'],))
            else:
                conn.execute(
                    "UPDATE inventory SET quantity=? WHERE id=?",
                    (new_val, existing['id'])
                )


def _add_inventory(conn, record, is_pallet):
    """在指定库区新增库存项"""
    sf = safe_float

    if is_pallet:
        qty = 0
        pallets = int(sf(record.get('pallet_count', 0)))
    else:
        qty = sf(record.get('quantity', 0))
        pallets = 0

    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    try:
        conn.execute("""
            INSERT INTO inventory (customer_id, customer_name, product_id, product_name,
                product_spec, product_unit, weight, warehouse_area, warehouse_room,
                batch, quantity, pallet_count, in_date, production_date, expiry_date,
                fee_type, fee_price, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record['customer_id'], record.get('customer_name', ''),
            record.get('product_id'),
            record.get('product_name', ''), record.get('product_spec', ''),
            record.get('product_unit', '件'),
            sf(record.get('weight', 0)),
            record.get('warehouse_area', ''), record.get('warehouse_room', ''),
            record.get('batch') or '', qty, pallets,
            record.get('in_date') or '',
            record.get('production_date', ''),
            record.get('expiry_date', ''),
            record.get('fee_type', ''), sf(record.get('fee_price', 0)), now,
        ))
    except sqlite3.IntegrityError:
        # UNIQUE 冲突时累加
        if is_pallet:
            conn.execute("""
                UPDATE inventory SET pallet_count=pallet_count+?, updated_at=? WHERE
                customer_id=? AND product_name=? AND warehouse_area=? AND
                warehouse_room=? AND batch=?
            """, (pallets, now, record['customer_id'],
                  record.get('product_name', ''),
                  record.get('warehouse_area', ''),
                  record.get('warehouse_room', ''),
                  record.get('batch') or ''))
        else:
            conn.execute("""
                UPDATE inventory SET quantity=quantity+?, updated_at=? WHERE
                customer_id=? AND product_name=? AND warehouse_area=? AND
                warehouse_room=? AND batch=?
            """, (qty, now, record['customer_id'],
                  record.get('product_name', ''),
                  record.get('warehouse_area', ''),
                  record.get('warehouse_room', ''),
                  record.get('batch') or ''))


# ============================================================
# 出库记录
# ============================================================
def get_stock_out_records():
    ensure_init()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM stock_out ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def save_stock_out(data: dict):
    """新建出库单 + 联动库存。返回出库记录和实际出库数量。验证数量不能为负。"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    sf = safe_float

    # 验证数量不能为负
    request_qty = sf(data.get('quantity', 0))
    if request_qty < 0:
        return {'status': 'error', 'message': '出库数量不能为负数'}

    with get_db() as conn:
        conn.execute("""
            INSERT INTO stock_out (stock_in_id, customer_id, customer_name,
                product_id, product_name, product_spec, product_unit, quantity,
                weight, pallet_count, warehouse_area, warehouse_room, batch,
                out_date, in_date, fee_type, fee_price, remark, operator_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data.get('stock_in_id'),
            data.get('customer_id'),
            data.get('customer_name', ''),
            data.get('product_id'),
            data.get('product_name', ''),
            data.get('product_spec', ''),
            data.get('product_unit', '件'),
            request_qty,
            sf(data.get('weight', 0)),
            int(sf(data.get('pallet_count', 0))),
            data.get('warehouse_area', ''),
            data.get('warehouse_room', ''),
            data.get('batch', ''),
            data.get('out_date') or now[:10],
            data.get('in_date', ''),
            data.get('fee_type', ''),
            sf(data.get('fee_price', 0)),
            data.get('remark', ''),
            data.get('operator_id'),
            now,
        ))
        sid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        row = conn.execute("SELECT * FROM stock_out WHERE id=?", (sid,)).fetchone()
        record = dict(row)
        actual_qty = _update_inventory_on_stock_out(conn, record)

        # 修正：只在「找到库存但部分出库」时更新 quantity
        # 不应该把 quantity 覆盖成 0（_update_inventory_on_stock_out 找不到库存时返回0，
        # 此时 quantity 应保持原值不变）
        existing_inv = conn.execute("""
            SELECT id FROM inventory WHERE customer_id=? AND product_name=?
              AND warehouse_area=? AND warehouse_room=? AND batch=?
        """, (record['customer_id'], record['product_name'],
              record.get('warehouse_area', ''), record.get('warehouse_room', ''),
              record.get('batch', ''))).fetchone()

        if existing_inv and actual_qty < request_qty:
            conn.execute("UPDATE stock_out SET quantity=? WHERE id=?", (actual_qty, sid))
            record['quantity'] = actual_qty

        return record


def update_stock_out(record_id, updates: dict):
    """更新出库单 + 联动库存"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    sf = safe_float

    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM stock_out WHERE id=?", (int(record_id),)
        ).fetchone()
        if not existing:
            return None, Exception("记录不存在")

        old = dict(existing)
        new_qty = sf(updates.get('quantity', old['quantity']))

        conn.execute("""
            UPDATE stock_out SET
                product_name=?, product_spec=?, product_unit=?, quantity=?,
                warehouse_area=?, warehouse_room=?, batch=?, out_date=?,
                fee_type=?, fee_price=?, remark=?, updated_at=?
            WHERE id=?
        """, (
            updates.get('product_name', old['product_name']),
            updates.get('product_spec', old['product_spec']),
            updates.get('product_unit', old['product_unit']),
            new_qty,
            updates.get('warehouse_area', old['warehouse_area']),
            updates.get('warehouse_room', old['warehouse_room']),
            updates.get('batch', old['batch']),
            updates.get('out_date', old['out_date']),
            updates.get('fee_type', old['fee_type']),
            sf(updates.get('fee_price', old['fee_price'])),
            updates.get('remark', old['remark']),
            now, int(record_id),
        ))
        updated = dict(conn.execute(
            "SELECT * FROM stock_out WHERE id=?", (int(record_id),)
        ).fetchone())
        # 恢复旧出库 + 扣除新出库
        _undo_inventory(conn, old)
        _update_inventory_on_stock_out(conn, updated)
        return updated, None


def delete_stock_out_record(record_id):
    """删除出库单 + 恢复库存"""
    ensure_init()
    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM stock_out WHERE id=?", (int(record_id),)
        ).fetchone()
        if not existing:
            return Exception("记录不存在")
        record = dict(existing)
        conn.execute("DELETE FROM stock_out WHERE id=?", (int(record_id),))
        _undo_inventory(conn, record)
    return None


def _update_inventory_on_stock_out(conn, record):
    """出库时扣减库存。返回实际扣减数量。"""
    sf = safe_float

    fee_type = record.get('fee_type', '')
    is_pallet = '托盘' in fee_type or '托' in fee_type
    batch = record.get('batch') or ''
    cid = int(record['customer_id'])
    pname = record.get('product_name', '')
    area = record.get('warehouse_area', '')
    room = record.get('warehouse_room', '')
    request_qty = sf(record.get('quantity', 0))

    existing = conn.execute("""
        SELECT id, quantity, pallet_count FROM inventory
        WHERE customer_id=? AND product_name=? AND warehouse_area=?
          AND warehouse_room=? AND batch=?
    """, (cid, pname, area, room, batch)).fetchone()

    actual_qty = 0  # 实际出库数量

    if existing:
        if is_pallet:
            out_qty = int(request_qty)
            actual_qty = min(out_qty, existing['pallet_count'])  # 限制为可用数量
            new_pallet = existing['pallet_count'] - actual_qty
            new_qty = max(0, sf(existing['quantity']) - actual_qty)
        else:
            actual_qty = min(request_qty, sf(existing['quantity']))  # 限制为可用数量
            new_qty = sf(existing['quantity']) - actual_qty
            new_pallet = existing['pallet_count']

        if new_qty <= 0 and new_pallet <= 0:
            conn.execute("DELETE FROM inventory WHERE id=?", (existing['id'],))
        else:
            conn.execute(
                "UPDATE inventory SET quantity=?, pallet_count=? WHERE id=?",
                (new_qty, new_pallet, existing['id'])
            )
    else:
        # 找不到库存记录：记录0出库
        actual_qty = 0

    return actual_qty


def _undo_inventory(conn, record):
    """恢复出库对应的库存（删除出库时用）"""
    sf = safe_float

    fee_type = record.get('fee_type', '')
    is_pallet = '托盘' in fee_type or '托' in fee_type
    batch = record.get('batch') or ''
    cid = int(record['customer_id'])

    existing = conn.execute("""
        SELECT id, quantity, pallet_count FROM inventory
        WHERE customer_id=? AND product_name=? AND warehouse_area=?
          AND warehouse_room=? AND batch=?
    """, (cid, record.get('product_name', ''),
          record.get('warehouse_area', ''),
          record.get('warehouse_room', ''), batch)).fetchone()
    if existing:
        if is_pallet:
            new_val = existing['pallet_count'] + int(sf(record.get('quantity', 0)))
            conn.execute(
                "UPDATE inventory SET pallet_count=? WHERE id=?",
                (new_val, existing['id'])
            )
        else:
            new_val = sf(existing['quantity']) + sf(record.get('quantity', 0))
            conn.execute(
                "UPDATE inventory SET quantity=? WHERE id=?",
                (new_val, existing['id'])
            )
    else:
        # 库存项被完全出库后已删除，重新插入
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        conn.execute("""
            INSERT INTO inventory (customer_id, customer_name, product_name,
                product_spec, product_unit, weight, warehouse_area, warehouse_room,
                batch, quantity, pallet_count, in_date, fee_type, fee_price,
                created_at, expiry_date, production_date)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            cid, record.get('customer_name', ''),
            record.get('product_name', ''), record.get('product_spec', ''),
            record.get('product_unit', '件'),
            0, record.get('warehouse_area', ''), record.get('warehouse_room', ''),
            batch,
            sf(record.get('quantity', 0)) if not is_pallet else 0,
            int(sf(record.get('quantity', 0))) if is_pallet else 0,
            record.get('in_date', ''),
            fee_type, sf(record.get('fee_price', 0)),
            now,
            record.get('expiry_date', ''),
            record.get('production_date', ''),
        ))

# ============================================================
# 库存
# ============================================================
def get_inventory():
    ensure_init()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM inventory ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]

# ============================================================
# 费用计算（与原 JSON 版逻辑完全一致，仅数据来源改为 SQLite）
# ============================================================
def calculate_storage_fee(customer_id, start_date=None, end_date=None, use_today_limit=True):
    import datetime
    ensure_init()
    today = datetime.date.today()

    if isinstance(start_date, str):
        start_date = datetime.datetime.strptime(start_date, '%Y-%m-%d').date()
    if isinstance(end_date, str):
        end_date = datetime.datetime.strptime(end_date, '%Y-%m-%d').date()
    if end_date is None:
        end_date = today
    if start_date is None:
        start_date = end_date.replace(day=1)

    effective_end = min(end_date, today) if use_today_limit else end_date

    with get_db() as conn:
        rows = conn.execute("""
            SELECT * FROM inventory WHERE customer_id=? ORDER BY id DESC
        """, (int(customer_id),)).fetchall()
        inventory = [dict(r) for r in rows]

    fee_details = []
    total_fee = 0.0

    for item in inventory:
        fee_type = item.get('fee_type', '')
        fee_price = float(item.get('fee_price') or 0)
        quantity = float(item.get('quantity') or 0)
        pallet_count = float(item.get('pallet_count') or 0)
        unit = item.get('product_unit', '').strip()
        in_date_str = item.get('in_date') or ''

        if in_date_str:
            try:
                in_date = datetime.datetime.strptime(in_date_str[:10], '%Y-%m-%d').date()
            except Exception:
                in_date = start_date
        else:
            in_date = start_date

        effective_start = max(start_date, in_date)

        if effective_end >= effective_start:
            days = (effective_end - effective_start).days + 1
        else:
            days = 0

        fee = 0.0
        if days > 0 and fee_price > 0:
            fee_type_lower = fee_type.lower()
            if '托' in fee_type or 'pallet' in fee_type_lower:
                if pallet_count <= 0 and quantity <= 0:
                    fee = 0.0
                else:
                    base = max(1, pallet_count if pallet_count > 0 else quantity)
                    fee = base * fee_price * max(1, days)
            elif '重量' in fee_type or '千克' in fee_type or 'kg' in fee_type_lower:
                weight = float(item.get('weight') or 0)
                total_weight = quantity * weight
                fee = total_weight * fee_price * max(1, days)
            else:
                fee = quantity * fee_price * max(1, days)

        total_fee += fee
        fee_details.append({
            'product_name': item.get('product_name', ''),
            'product_spec': item.get('product_spec', ''),
            'warehouse_area': item.get('warehouse_area', ''),
            'warehouse_room': item.get('warehouse_room', ''),
            'batch': item.get('batch', ''),
            'quantity': quantity,
            'pallet_count': pallet_count,
            'weight': float(item.get('weight') or 0),
            'unit': unit,
            'fee_type': fee_type,
            'fee_price': fee_price,
            'in_date': in_date_str[:10] if in_date_str else '',
            'effective_start': effective_start.strftime('%Y-%m-%d'),
            'effective_end': effective_end.strftime('%Y-%m-%d'),
            'days': days,
            'fee': round(fee, 2)
        })

    return {'total_fee': round(total_fee, 2), 'fee_details': fee_details}


def generate_statement(customer_id, period='本月', use_today_limit=False, start_date_custom=None, end_date_custom=None):
    import datetime
    ensure_init()
    today = datetime.date.today()

    # 支持自定义日期范围
    if start_date_custom and end_date_custom:
        try:
            start_date = datetime.datetime.strptime(start_date_custom, '%Y-%m-%d').date()
            end_date = datetime.datetime.strptime(end_date_custom, '%Y-%m-%d').date()
            period = f'{start_date_custom} 至 {end_date_custom}'
        except (ValueError, TypeError):
            # 日期格式错误，使用默认期间
            start_date = today.replace(day=1)
            end_date = today
    elif period == '本月':
        start_date = today.replace(day=1)
        if today.month == 12:
            end_date = today.replace(year=today.year+1, month=1, day=1) - datetime.timedelta(days=1)
        else:
            end_date = today.replace(month=today.month+1, day=1) - datetime.timedelta(days=1)
    elif period == '上月':
        first_this = today.replace(day=1)
        end_date = first_this - datetime.timedelta(days=1)
        start_date = end_date.replace(day=1)
    elif period == '本季度':
        q = (today.month - 1) // 3
        start_date = today.replace(month=q*3+1, day=1)
        q_end_month = (q+1)*3
        if q_end_month > 12:
            end_date = today.replace(year=today.year+1, month=q_end_month-12, day=1) - datetime.timedelta(days=1)
        else:
            end_date = today.replace(month=q_end_month, day=1) - datetime.timedelta(days=1)
    else:
        start_date = today.replace(day=1)
        end_date = today

    start_str = start_date.strftime('%Y-%m-%d')
    end_str = end_date.strftime('%Y-%m-%d')
    effective_end = min(end_date, today) if use_today_limit else end_date

    with get_db() as conn:
        customer = conn.execute(
            "SELECT * FROM customers WHERE id=?", (int(customer_id),)
        ).fetchone()
        if customer:
            customer = dict(customer)
        else:
            return {}

        def parse_dt(s):
            try:
                return datetime.datetime.strptime(str(s)[:10], '%Y-%m-%d')
            except Exception:
                return None

        # 使用入库日期/出库日期过滤（优先），若为空则回退到创建时间
        in_rows = conn.execute(
            "SELECT * FROM stock_in WHERE customer_id=? AND COALESCE(NULLIF(in_date, ''), created_at) >= ? AND COALESCE(NULLIF(in_date, ''), created_at) <= ? ORDER BY in_date, created_at",
            (int(customer_id), start_str, end_str + ' 23:59:59')
        ).fetchall()

        out_rows = conn.execute(
            "SELECT * FROM stock_out WHERE customer_id=? AND COALESCE(NULLIF(out_date, ''), created_at) >= ? AND COALESCE(NULLIF(out_date, ''), created_at) <= ? ORDER BY out_date, created_at",
            (int(customer_id), start_str, end_str + ' 23:59:59')
        ).fetchall()

        inv_rows = conn.execute(
            "SELECT * FROM inventory WHERE customer_id=? AND (quantity > 0 OR pallet_count > 0) ORDER BY id DESC",
            (int(customer_id),)
        ).fetchall()

        # 查询时间段内的库存数据（按入库日期/创建时间落在期间内，与出入库的过滤口径一致）
        inv_period_rows = conn.execute(
            "SELECT * FROM inventory WHERE customer_id=? "
            "AND COALESCE(NULLIF(in_date, ''), created_at) >= ? "
            "AND COALESCE(NULLIF(in_date, ''), created_at) <= ? "
            "ORDER BY COALESCE(NULLIF(in_date, ''), created_at), id",
            (int(customer_id), start_str, end_str + ' 23:59:59')
        ).fetchall()

    total_in = sum(float(r['quantity'] or 0) for r in in_rows)
    total_out = sum(float(r['quantity'] or 0) for r in out_rows)

    # === 出库记录溯源：补缺失的 in_date/weight/pallet_count ===
    # 溯源时从全部历史入库记录查找（不限当前周期），避免跨月出库时溯源失败
    with get_db() as conn_trace:
        all_in_rows = conn_trace.execute(
            "SELECT * FROM stock_in WHERE customer_id=? AND weight>0",
            (int(customer_id),)
        ).fetchall()
    in_index = {(str(r['customer_id']), r['product_name'], (r.get('batch') or '')): r
                for r in [dict(rr) for rr in all_in_rows]}
    # 将 out_rows 转为可修改的 dict 列表
    out_rows_dict = [dict(r) for r in out_rows]
    for o in out_rows_dict:
        key = (str(o.get('customer_id', '')), o.get('product_name', ''), (o.get('batch') or ''))
        if key in in_index:
            src = in_index[key]
            # 只有当出库记录缺少这些字段时才从入库记录溯源
            if not o.get('in_date') or o.get('in_date') in ('None', ''):
                o['in_date'] = src.get('in_date', '')
            if not o.get('weight') or o.get('weight') == 0:
                o['weight'] = src.get('weight', 0)
            if not o.get('pallet_count') or o.get('pallet_count') == 0:
                o['pallet_count'] = src.get('pallet_count', 0)
            if not o.get('fee_type') or o.get('fee_type') in ('None', ''):
                o['fee_type'] = src.get('fee_type', '')
            if not o.get('fee_price') or o.get('fee_price') == 0:
                o['fee_price'] = src.get('fee_price', 0)

    # === 计算出库费用（按出库记录实时计算，含天数）===
    out_fee = 0.0
    out_fee_details = []
    for o in out_rows_dict:
        o_fee_type = o.get('fee_type', '')
        o_fee_price = float(o.get('fee_price') or 0)
        o_qty = float(o.get('quantity') or 0)
        o_pallet = int(float(o.get('pallet_count') or 0))
        o_weight = float(o.get('weight') or 0)
        in_date_str = o.get('in_date', '') or ''
        out_date_str = o.get('out_date', '')[:10] if o.get('out_date') else ''
        unit = o.get('product_unit', '').strip()

        o_fee = 0.0
        if o_fee_price > 0 and in_date_str and out_date_str:
            try:
                d1 = datetime.datetime.strptime(in_date_str[:10], '%Y-%m-%d').date()
                d2 = datetime.datetime.strptime(out_date_str[:10], '%Y-%m-%d').date()
                days = max(1, (d2 - d1).days + 1)
            except Exception:
                days = 1

            ftl = o_fee_type.lower()
            if '托' in o_fee_type or 'pallet' in ftl:
                base = max(1, o_pallet if o_pallet > 0 else o_qty)
                o_fee = base * o_fee_price * days
            elif '重量' in o_fee_type or 'kg' in ftl or '千克' in o_fee_type:
                o_fee = o_qty * o_weight * o_fee_price * days
            else:
                o_fee = o_qty * o_fee_price * days

        out_fee += o_fee
        out_fee_details.append({
            'product_name': o.get('product_name', ''),
            'quantity': o_qty,
            'pallet_count': o_pallet,
            'weight': o_weight,
            'unit': unit,
            'fee_type': o_fee_type,
            'fee_price': o_fee_price,
            'in_date': in_date_str,
            'out_date': out_date_str,
            'days': days if o_fee_price > 0 and in_date_str and out_date_str else 0,
            'fee': round(o_fee, 2),
        })

    # === 计算在库费用（按天计算）===
    total_fee = 0.0
    fee_details = []

    for item in [dict(r) for r in inv_rows]:
        fee_type = item.get('fee_type') or ''
        fee_price = float(item.get('fee_price') or 0)
        quantity = float(item.get('quantity') or 0)
        pallet_count = float(item.get('pallet_count') or 0)
        unit = item.get('product_unit', '').strip()
        in_date_str = item.get('in_date') or ''

        if in_date_str:
            try:
                in_date = datetime.datetime.strptime(in_date_str[:10], '%Y-%m-%d').date()
            except Exception:
                in_date = start_date
        else:
            in_date = start_date

        effective_start = max(start_date, in_date)

        if effective_end >= effective_start:
            days = (effective_end - effective_start).days + 1
        else:
            days = 0

        fee = 0.0
        if days > 0 and fee_price > 0:
            ftl = fee_type.lower()
            if '托' in fee_type or 'pallet' in ftl:
                base = max(1, pallet_count if pallet_count > 0 else quantity)
                fee = base * fee_price * max(1, days)
            elif '重量' in fee_type or 'kg' in ftl or '千克' in fee_type:
                weight = float(item.get('weight') or 0)
                fee = quantity * weight * fee_price * max(1, days)
            else:
                fee = quantity * fee_price * max(1, days)

        total_fee += fee
        # 单件重量(kg)与总重量(kg)，用于"按重量"客户在费用统计页显示重量
        unit_weight = float(item.get('weight') or 0)
        weight_kg = round(quantity * unit_weight, 2)
        if fee > 0:
            fee_details.append({
                'product_name': (item.get('product_name') or '').strip(),
                'quantity': quantity,
                'pallet_count': pallet_count,
                'unit': unit,
                'fee_type': fee_type,
                'fee_price': fee_price,
                # 库区-库房 / 批次 / 重量（此前缺失，导致费用统计页这些列显示为空）
                'warehouse_area': item.get('warehouse_area') or '',
                'warehouse_room': item.get('warehouse_room') or '',
                'batch': (item.get('batch') or '').strip(),
                'weight': unit_weight,
                'weight_kg': weight_kg,
                'in_date': in_date_str[:10] if in_date_str else '',
                'days': days,
                'fee': round(fee, 2),
            })

    return {
        'customer': customer,
        'period': period,
        'start_date': start_str,
        'end_date': end_str,
        'total_in': total_in,
        'total_out': total_out,
        'current_inventory_count': len([r for r in inv_rows if float(r['quantity'] or 0) > 0]),
        'total_storage_fee': round(total_fee, 2),    # 在库费用
        'total_out_fee': round(out_fee, 2),          # 出库费用
        'total_fee': round(total_fee + out_fee, 2),  # 总费用
        'fee_details': fee_details,                  # 在库费用明细
        'out_fee_details': out_fee_details,          # 出库费用明细
        'in_records': sorted([dict(r) for r in in_rows], key=lambda x: x.get('created_at', '')),
        'out_records': sorted([dict(r) for r in out_rows], key=lambda x: x.get('created_at', '')),
        'current_inventory': [dict(r) for r in inv_rows],
        'period_inventory': [dict(r) for r in inv_period_rows],  # 查询时间段内的库存数据
    }


# ============================================================
# 操作日志（新增）
# ============================================================
def log_operation(operator_id, username, action, detail, ip=''):
    """记录操作日志"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    try:
        with get_db() as conn:
            conn.execute("""
                INSERT INTO operation_logs (operator_id, username, action, detail, ip, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (operator_id, username, action,
                  json.dumps(detail, ensure_ascii=False),
                  ip, now))
    except Exception as e:
        # 日志失败不阻断业务，但记录到stderr
        import sys
        print(f"[LOG_ERROR] 记录操作日志失败: {e}", file=sys.stderr)


def delete_operation_logs(cutoff_date_str: str) -> dict:
    """
    删除指定日期之前的操作日志
    返回: {'deleted': 删除条数, 'errors': 错误列表}
    """
    ensure_init()
    from datetime import datetime
    try:
        cutoff = datetime.strptime(cutoff_date_str, '%Y-%m-%d')
        cutoff_iso = cutoff.strftime('%Y-%m-%d')
    except ValueError:
        return {'deleted': 0, 'errors': ['日期格式错误，应为 YYYY-MM-DD']}

    try:
        with get_db() as conn:
            # 先统计要删除的条数
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM operation_logs WHERE created_at < ?",
                (cutoff_iso + ' 00:00:00',)
            ).fetchone()
            to_delete = row['cnt'] if row else 0

            # 执行删除
            conn.execute(
                "DELETE FROM operation_logs WHERE created_at < ?",
                (cutoff_iso + ' 00:00:00',)
            )
            return {'deleted': to_delete, 'errors': []}
    except Exception as e:
        return {'deleted': 0, 'errors': [str(e)]}


def get_operation_logs(start_date=None, end_date=None, operator_id=None, action=None, limit=1000, offset=0):
    """查询操作日志（支持筛选，支持分页）"""
    import datetime
    ensure_init()
    
    # 默认显示最近1天
    today = datetime.date.today()
    if not start_date and not end_date:
        start_date = (today - datetime.timedelta(days=1)).strftime('%Y-%m-%d')
        end_date = today.strftime('%Y-%m-%d')
    
    where = ["1=1"]
    params = []

    if start_date:
        where.append("created_at >= ?")
        params.append(start_date + ' 00:00:00')
    if end_date:
        where.append("created_at <= ?")
        params.append(end_date + ' 23:59:59')
    if operator_id:
        where.append("operator_id = ?")
        params.append(int(operator_id))
    if action:
        where.append("action = ?")
        params.append(action)

    # 先查总数
    count_sql = f"""SELECT COUNT(*) as cnt FROM operation_logs WHERE {' AND '.join(where)}"""
    total = 0
    try:
        with get_db() as conn:
            total = conn.execute(count_sql, params).fetchone()['cnt']
    except:
        total = 0

    sql = f"""SELECT id, operator_id, username, action, detail, ip, created_at
              FROM operation_logs WHERE {' AND '.join(where)} ORDER BY created_at DESC LIMIT ? OFFSET ?"""
    params.append(int(limit))
    params.append(int(offset))

    try:
        with get_db() as conn:
            rows = conn.execute(sql, params).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                # detail 存的是 JSON 字符串，模板里当 dict 用 → 先解析
                try:
                    d['details'] = json.loads(d.pop('detail') or '{}')
                except (ValueError, TypeError):
                    d['details'] = {}
                # ip 列改名为 ip_address 方便模板统一
                d['ip_address'] = d.pop('ip', '')
                # created_at 格式化
                ts = d.get('created_at', '')
                if ts:
                    try:
                        d['timestamp'] = datetime.strptime(ts, '%Y-%m-%d %H:%M:%S').strftime('%Y-%m-%d %H:%M')
                    except Exception:
                        d['timestamp'] = ts
                result.append(d)
            return {'logs': result, 'total': total, 'limit': limit, 'offset': offset}
    except Exception:
        return {'logs': [], 'total': 0, 'limit': limit, 'offset': offset}


# ============================================================
# 辅助工具
# ============================================================
def get_warehouse_areas():
    return list(WAREHOUSE_STRUCTURE.keys())


def get_warehouse_rooms(area):
    return WAREHOUSE_STRUCTURE.get(area, [])


def init_data():
    """兼容旧入口，直接触发 ensure_init"""
    ensure_init()
