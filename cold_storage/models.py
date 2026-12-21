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

# ============================================================
# 密码工具（v2: PBKDF2-HMAC + 兼容旧 SHA-256）
# 新格式:  pbkdf2_sha256$<iters>$<salt_hex>$<hash_hex>
# 老格式:  64 位十六进制（SHA-256，单固定盐）—— 仍可验证，登录时透明迁移
# ==============================================================
_PBKDF2_ALGO = 'pbkdf2_sha256'
_PBKDF2_ITERS = 200000

def _pbkdf2_hex(password: str, salt: str, iters: int) -> str:
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'),
                               salt.encode('utf-8'), int(iters)).hex()

def _legacy_sha256_hex(password: str) -> str:
    return hashlib.sha256(f"{_PASSWORD_SALT}{password}".encode('utf-8')).hexdigest()

def _ct_eq(a: str, b: str) -> bool:
    from hmac import compare_digest
    return compare_digest(a.encode('utf-8'), b.encode('utf-8'))

def hash_password(password: str) -> str:
    """生成新版 PBKDF2 存储串。"""
    import secrets as _sec
    salt = _sec.token_hex(16)
    h = _pbkdf2_hex(password, salt, _PBKDF2_ITERS)
    return f"{_PBKDF2_ALGO}${_PBKDF2_ITERS}${salt}${h}"

def is_legacy_hash(hashed: str) -> bool:
    """老格式（无新算法前缀）的 64 位 SHA-256 哈希"""
    if not hashed:
        return False
    h = hashed.lower()
    return h not in ('', 'null') and not h.startswith(_PBKDF2_ALGO + '$') and len(h) == 64 and all(c in '0123456789abcdef' for c in h)

def verify_password(password: str, hashed: str) -> bool:
    if not password or not hashed:
        return False
    h = hashed.strip()
    # 新格式: pbkdf2_sha256$iters$salt$hex
    if h.startswith(_PBKDF2_ALGO + '$'):
        try:
            _, iters, salt, expect = h.split('$', 3)
            return _ct_eq(_pbkdf2_hex(password, salt, int(iters)), expect)
        except Exception:
            return False
    # 老格式: 64 位十六进制 SHA-256
    if is_legacy_hash(h):
        return _ct_eq(_legacy_sha256_hex(password), h)
    return False

# ============================================================
# 登录防暴力破解（SQLite 持久化：多 worker 共享、重启不丢）
# ==============================================================
_LOGIN_MAX = 5          # 5 次
_LOGIN_WINDOW = 900     # 15 分钟 内 5 次以上 → 锁定

def _ensure_login_fail_table(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS login_failures ("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                 "ip TEXT NOT NULL,"
                 "account TEXT NOT NULL,"
                 "ts INTEGER NOT NULL)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_login_failures ON login_failures(ip, account, ts)")

def check_login_rate_limit(ip: str, account: str) -> tuple:
    """返回 (是否可尝试, 剩余锁定秒数, 剩余机会). 5 次/15min."""
    ensure_init()
    ip = (ip or '').strip()[:64]
    acct = (account or '').strip().lower()[:64]
    with get_db() as conn:
        _ensure_login_fail_table(conn)
        now = int(time.time())
        cutoff = now - _LOGIN_WINDOW
        conn.execute("DELETE FROM login_failures WHERE ts < ?", (cutoff,))
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM login_failures WHERE ip=? AND account=? AND ts >= ?",
            (ip, acct, cutoff)).fetchone()
        count = row['c'] if row else 0
        if count >= _LOGIN_MAX:
            oldest = conn.execute(
                "SELECT MIN(ts) AS m FROM login_failures WHERE ip=? AND account=? AND ts >= ?",
                (ip, acct, cutoff)).fetchone()['m']
            remaining = max(0, oldest + _LOGIN_WINDOW - now)
            return False, remaining, 0
        return True, 0, max(0, _LOGIN_MAX - count)

def record_login_failure(ip: str, account: str) -> int:
    """记录一次登录失败，返回剩余机会"""
    ensure_init()
    ip = (ip or '').strip()[:64]
    acct = (account or '').strip().lower()[:64]
    with get_db() as conn:
        _ensure_login_fail_table(conn)
        now = int(time.time())
        conn.execute("INSERT INTO login_failures (ip, account, ts) VALUES (?,?,?)",
                     (ip, acct, now))
        cutoff = now - _LOGIN_WINDOW
        conn.execute("DELETE FROM login_failures WHERE ts < ?", (cutoff,))
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM login_failures WHERE ip=? AND account=? AND ts >= ?",
            (ip, acct, cutoff)).fetchone()
        return max(0, _LOGIN_MAX - (row['c'] if row else 0))

def clear_login_failures(ip: str, account: str):
    """登录成功后清账"""
    ensure_init()
    ip = (ip or '').strip()[:64]
    acct = (account or '').strip().lower()[:64]
    with get_db() as conn:
        _ensure_login_fail_table(conn)
        conn.execute("DELETE FROM login_failures WHERE ip=? AND account=?", (ip, acct))

def real_client_ip(request) -> str:
    """取真实客户端 IP：X-Forwarded-For（Cloudflare 透传）首位，fallback REMOTE_ADDR。"""
    xff = (request.META.get('HTTP_X_FORWARDED_FOR') or '').strip()
    if xff:
        first = xff.split(',')[0].strip()
        if first and first not in ('0.0.0.0', ':'):
            return first[:64]
    return (request.META.get('REMOTE_ADDR') or '')[:64]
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


def get_fee_price_options(fee_type=None, active_only=True):
    """读取计费单价档位 (入库/编辑表单"单价"下拉的数据源)。

    返回 [{id, fee_type, price, sort, is_active}]; fee_type=None 返回全部。
    2026-09-16: 取代原先写死在页面 JS 里的 0.0010~0.0030 / 1.0~3.0。
    """
    ensure_init()
    sql = "SELECT * FROM fee_price_options WHERE 1=1"
    args = []
    if fee_type:
        sql += " AND fee_type=?"
        args.append(fee_type)
    if active_only:
        sql += " AND is_active=1"
    sql += " ORDER BY fee_type, sort, price"
    with get_db() as conn:
        return [dict(r) for r in conn.execute(sql, tuple(args)).fetchall()]


def add_fee_price_option(fee_type, price):
    """新增单价档位(幂等: 同类型同价格已存在则仅重新启用)。仅管理员可调用。"""
    ensure_init()
    ft = str(fee_type or '').strip()
    if not ft:
        return None, Exception('计费方式不能为空')
    try:
        pr = round(float(price), 6)
    except (TypeError, ValueError):
        return None, Exception('单价必须是数字')
    if pr <= 0:
        return None, Exception('单价必须大于 0')
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with get_db() as conn:
        row = conn.execute("SELECT id FROM fee_price_options WHERE fee_type=? AND price=?",
                           (ft, pr)).fetchone()
        if row:
            conn.execute("UPDATE fee_price_options SET is_active=1 WHERE id=?", (row['id'],))
            return dict(conn.execute("SELECT * FROM fee_price_options WHERE id=?", (row['id'],)).fetchone()), None
        cur = conn.execute("INSERT INTO fee_price_options (fee_type, price, sort, is_active, created_at) VALUES (?,?,?,1,?)",
                           (ft, pr, int(round(pr * 10000)) if '重量' in ft else int(round(pr * 10)), now))
        rid = cur.lastrowid
        return dict(conn.execute("SELECT * FROM fee_price_options WHERE id=?", (rid,)).fetchone()), None


def toggle_fee_price_option(option_id, is_active=None):
    """启用/停用单价档位 (停用=下拉不再出现, 不删历史单据数据)。"""
    ensure_init()
    with get_db() as conn:
        row = conn.execute("SELECT * FROM fee_price_options WHERE id=?", (int(option_id),)).fetchone()
        if not row:
            return None, Exception('档位不存在')
        newv = (0 if row['is_active'] else 1) if is_active is None else (1 if is_active else 0)
        conn.execute("UPDATE fee_price_options SET is_active=? WHERE id=?", (newv, int(option_id)))
        return dict(conn.execute("SELECT * FROM fee_price_options WHERE id=?", (int(option_id),)).fetchone()), None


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
def get_stock_in_records(include_void=False):
    """入库单列表。默认不含"已作废"单据 (2026-09-16 起为软删除)。"""
    ensure_init()
    where = '' if include_void else 'WHERE IFNULL(is_void,0)=0 '
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM stock_in " + where + "ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def _validate_stock_in_core(payload, is_edit=False):
    """入库单(新建/编辑) 字段校验。
    返回 (errors:list[str], auto_spec:str|None)
    规则:
      - 必填: 客户名称/ID 至少其一; 货品名称; 库区; 库房; 入库日期; 计费方式
      - 数量: 按托计费时必须正整数; 按重量/件数时必须大于 0(允许 1)
      - 单价: 数字且 >= 0
      - 规格: 可留空; 留空且(按重量 or 有weight + 有unit) → 自动生成为 每{unit}{weight}kg
    不阻断: 规格写法、单位、批次、生产日期、到期日期等可选字段。
    """
    errs = []
    s = lambda v: (v if isinstance(v, str) else ('' if v is None else str(v))).strip()

    cust = s(payload.get('customer_id', '')) or s(payload.get('customer_name', ''))
    if not cust:
        errs.append('【客户】未选择或未填写')
    if not s(payload.get('product_name', '')):
        errs.append('【货品名称】未填写')
    if not s(payload.get('warehouse_area', '')):
        errs.append('【库区】未选择')
    if not s(payload.get('warehouse_room', '')):
        errs.append('【库房】未选择')
    if not s(payload.get('in_date', '')):
        errs.append('【入库日期】未选择')
    fee_type = s(payload.get('fee_type', ''))
    if not fee_type:
        errs.append('【计费方式】未选择')
    # 2026-09-18: 按重量计费时【单位】必填(前端已有 required, 此为服务端兜底;
    # 单位+每件重量齐备 → 规格可自动生成, 杜绝空白规格的产生源头)
    if fee_type and '重量' in fee_type and not s(payload.get('product_unit', '')):
        errs.append('【单位】按重量计费时必须选择单位(用于自动生成规格)')

    is_pallet = '托盘' in fee_type
    # 数量
    try:
        q = float(payload.get('quantity', '') or 0)
    except (TypeError, ValueError):
        q = 0
    try:
        p = float(payload.get('pallet_count', '') or 0)
    except (TypeError, ValueError):
        p = 0
    if is_pallet:
        if p <= 0 or int(p) != p:
            errs.append('【托盘数】未填写或必须为正整数(按托盘计费时)')
    else:
        if q <= 0 or int(q) != q:
            errs.append('【数量】未填写或必须为大于0的正整数')
    # 单价
    fp_raw = payload.get('fee_price', '')
    try:
        fp = float(fp_raw)
    except (TypeError, ValueError):
        fp = None
    if fee_type and fp is None:
        errs.append('【费用单价】必须为数字')
    elif fee_type and fp < 0:
        errs.append('【费用单价】不能为负数')

    # 规格
    spec_in = s(payload.get('product_spec', ''))
    unit = s(payload.get('product_unit', ''))
    weight_str = s(payload.get('weight', ''))
    try:
        w = float(weight_str) if weight_str else 0
    except ValueError:
        w = 0
    if spec_in:
        auto_spec = None  # 已填, 不覆盖
    else:
        # 按重量 or 有unit且weight>0 → 生成
        if (fee_type and '重量' in fee_type) or (unit and w > 0):
            if not unit:
                # 单位没填: 若 weight>0 仍允许生成, 但提示
                auto_spec = f'每件{w:g}kg' if w > 0 else None
            else:
                auto_spec = f'每{unit}{w:g}kg'
        else:
            auto_spec = None
    return errs, auto_spec


def _validate_in_date(in_date_raw):
    """F3-2 (2026-09-15): 入库日期服务端校验。
    规则: 必须可解析为 YYYY-MM-DD 真实日期; 2020 ≤ 年份 ≤ 今年; 不得晚于 今天+1 天。
    返回 (error_message or None, normalized 'YYYY-MM-DD' or None)"""
    import datetime as _dt
    s = str(in_date_raw or '').strip()
    if not s:
        return None, None          # 空 → 用 created_at 兜底, 不拦
    if not s[:4].isdigit():
        return '入库日期格式错误, 应为 YYYY-MM-DD', None
    try:
        d = _dt.datetime.strptime(s[:10], '%Y-%m-%d').date()
    except Exception:
        return '入库日期无效, 请检查 (如 2025-13-40)', None
    today = _dt.date.today()
    if d.year < 2020 or d.year > today.year:
        return f'入库日期年份 {d.year} 不合理 (应介于 2020~{today.year}), 请核对', None
    if d > today + _dt.timedelta(days=1):
        return '入库日期不能晚于明天, 请核对', None
    return None, d.strftime('%Y-%m-%d')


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

    # F3-2: 入库日期服务端校验(防 25xx / 未来日期静默入账)
    err_in, norm_in = _validate_in_date(data.get('in_date'))
    if err_in:
        return {'status': 'error', 'message': err_in}
    if norm_in:
        data = dict(data); data['in_date'] = norm_in

    with get_db(immediate=True) as conn:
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

    with get_db(immediate=True) as conn:
        existing = conn.execute(
            "SELECT * FROM stock_in WHERE id=? AND IFNULL(is_void,0)=0", (int(record_id),)
        ).fetchone()
        if not existing:
            return None, Exception("记录不存在或已作废（已作废单据不能再编辑）")

        old = dict(existing)

        # 2026-09-16 保护: 改「品名/库区/库房/批次」= 改库存匹配键, 会重建库存行并抹掉
        # 已发生的出库扣减(已复现: 库存从 50 变回 200)。该批次已有出库记录时直接拒绝。
        _key_fields = ('product_name', 'warehouse_area', 'warehouse_room', 'batch')
        _changed = [f for f in _key_fields
                    if str(updates.get(f, old.get(f, '')) or '') != str(old.get(f, '') or '')]
        if _changed:
            _n_out, _q_out = _stock_out_stats_for_in_record(conn, old)
            if _n_out > 0:
                _cn = {'product_name': '货品名称', 'warehouse_area': '库区',
                       'warehouse_room': '库房', 'batch': '批次号'}
                return None, Exception(
                    "该批次货品已有 %d 笔出库单（合计 %g 件），不能修改 %s。"
                    "（改动这些字段会重建库存记录、抹掉已发生的出库扣减）"
                    "数量 / 每件重量 / 单价 / 规格 / 日期 / 备注仍可正常修改。"
                    % (_n_out, _q_out, '、'.join(_cn[f] for f in _changed)))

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


def _stock_out_stats_for_in_record(conn, rec):
    """统计某入库单对应(客户 + 归一化品名 + 批次)的出库笔数与数量。

    同一批次可能并存多个品名, 因此必须按"批次 + 归一化品名"精确匹配,
    只按批次会在同批次多货品时误判。
    """
    target = _norm_pname(rec.get('product_name'))
    rows = conn.execute(
        "SELECT id, product_name, quantity FROM stock_out "
        "WHERE customer_id=? AND batch=? AND IFNULL(is_void,0)=0",
        (rec.get('customer_id'), rec.get('batch') or '')).fetchall()
    hits = [r for r in rows if _norm_pname(r['product_name']) == target]
    return len(hits), round(sum(float(r['quantity'] or 0) for r in hits), 2)


def delete_stock_in_record(record_id):
    """删除入库单 + 减少库存。

    2026-09-16 用户定的保护规则 (核心要求: 入库/出库/库存/对账单必须对得上):
      (1) 该入库货品已有出库单        → 禁止删除 (否则出库单批次号悬空、库存与单据脱钩)
      (2) 该货品已被调整到其他库区/库房 → 禁止删除
    正常情况下入库单"只允许编辑、不允许删除"。
    """
    ensure_init()
    with get_db(immediate=True) as conn:
        existing = conn.execute(
            "SELECT * FROM stock_in WHERE id=?", (int(record_id),)
        ).fetchone()
        if not existing:
            return Exception("记录不存在")
        old = dict(existing)

        n_out, q_out = _stock_out_stats_for_in_record(conn, old)
        if n_out > 0:
            return Exception(
                "该批次货品已有 %d 笔出库单（合计 %g 件），不能删除入库单。"
                "请改用『编辑入库单』修改：数量 / 每件重量 / 单价 / 规格 / 日期 / 备注都可以改。"
                % (n_out, q_out))

        here = conn.execute("SELECT id FROM inventory WHERE customer_id=? AND product_name=? "
                            "AND warehouse_area=? AND warehouse_room=? AND batch=?",
                            (int(old['customer_id']), old.get('product_name', ''),
                             old.get('warehouse_area', ''), old.get('warehouse_room', ''),
                             old.get('batch') or '')).fetchone()
        other = conn.execute(
            "SELECT DISTINCT warehouse_area, warehouse_room FROM inventory "
            "WHERE customer_id=? AND batch=? AND NOT (warehouse_area=? AND warehouse_room=?)",
            (int(old['customer_id']), old.get('batch') or '',
             old.get('warehouse_area', ''), old.get('warehouse_room', ''))).fetchall()
        if other and not here:
            locs = '、'.join(sorted({"%s-%s" % (r['warehouse_area'], r['warehouse_room']) for r in other}))
            return Exception(
                "该批次货品已调整到其他库区/库房（%s），不能删除入库单。请改用『编辑入库单』。" % locs)

        conn.execute("DELETE FROM stock_in WHERE id=?", (int(record_id),))
        _update_inventory_after_delete(conn, old)
    return None


def void_stock_in_record(record_id, operator_id=None, operator_name='', reason=''):
    """作废入库单 (2026-09-16 用户定: 单据不再物理删除, 改为作废留痕)。

    守卫与删除完全一致 —— 作废的后果等同于原删除:
      (1) 该批次货品已有出库单        → 拒绝
      (2) 该货品已被调整到其他库区/库房 → 拒绝
    通过后: 打 is_void=1 标记 + 同步移除库存行(保证"入库-出库=库存"仍成立)。
    返回 (info|None, err|None)
    """
    ensure_init()
    with get_db(immediate=True) as conn:
        existing = conn.execute(
            "SELECT * FROM stock_in WHERE id=? AND IFNULL(is_void,0)=0", (int(record_id),)
        ).fetchone()
        if not existing:
            return None, Exception("记录不存在或已作废")
        old = dict(existing)

        n_out, q_out = _stock_out_stats_for_in_record(conn, old)
        if n_out > 0:
            return None, Exception(
                "该批次货品已有 %d 笔出库单（合计 %g 件），不能作废入库单。"
                "请改用『编辑入库单』修改：数量 / 每件重量 / 单价 / 规格 / 日期 / 备注都可以改。"
                % (n_out, q_out))

        here = conn.execute("SELECT id FROM inventory WHERE customer_id=? AND product_name=? "
                            "AND warehouse_area=? AND warehouse_room=? AND batch=?",
                            (int(old['customer_id']), old.get('product_name', ''),
                             old.get('warehouse_area', ''), old.get('warehouse_room', ''),
                             old.get('batch') or '')).fetchone()
        other = conn.execute(
            "SELECT DISTINCT warehouse_area, warehouse_room FROM inventory "
            "WHERE customer_id=? AND batch=? AND NOT (warehouse_area=? AND warehouse_room=?)",
            (int(old['customer_id']), old.get('batch') or '',
             old.get('warehouse_area', ''), old.get('warehouse_room', ''))).fetchall()
        if other and not here:
            locs = '、'.join(sorted({"%s-%s" % (r['warehouse_area'], r['warehouse_room']) for r in other}))
            return None, Exception(
                "该批次货品已调整到其他库区/库房（%s），不能作废入库单。请改用『编辑入库单』。" % locs)

        conn.execute(
            "UPDATE stock_in SET is_void=1, voided_at=?, voided_by=?, void_reason=? WHERE id=?",
            (datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
             (operator_name or ('#' + str(operator_id))) if operator_id is not None else '',
             (reason or '')[:200], int(record_id)))
        _update_inventory_after_delete(conn, old)
    return {'id': int(record_id), 'batch': old.get('batch', ''),
            'product_name': old.get('product_name', ''), 'quantity': old.get('quantity')}, None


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
        # 2026-09-18 F5: 同批重复入库时, 规格/单位/重量也要同步(旧实现只更新数量/单价,
        # 入库单改规格后库存行永远停在旧值 → 出库单规格显示不出来)
        conn.execute("""
            UPDATE inventory SET quantity=?, pallet_count=?, weight=?,
                product_spec=?, product_unit=?,
                fee_type=?, fee_price=?, in_date=?, expiry_date=?,
                production_date=?, product_id=?, updated_at=?
            WHERE id=?
        """, (new_qty, new_pallet,
              sf(record.get('weight', 0)),
              record.get('product_spec', ''),
              record.get('product_unit', '件'),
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
                # F5 (2026-09-18): 编辑入库单 → 规格/单位同步库存(修复"入库单补规格后库存行仍是空"的根因)
                conn.execute(
                    "UPDATE inventory SET pallet_count=?, product_spec=?, product_unit=?, weight=?, fee_type=?, fee_price=?, in_date=?, production_date=?, expiry_date=?, updated_at=? WHERE id=?",
                    (new_val, new.get('product_spec', ''), new.get('product_unit', ''),
                     sf(new.get('weight', 0)),
                     fee_type, sf(new.get('fee_price', 0)),
                     new.get('in_date', ''),
                     new.get('production_date', ''), new.get('expiry_date', ''),
                     datetime.now().strftime('%Y-%m-%d %H:%M:%S'), existing['id'])
                )
            else:
                new_val = sf(existing['quantity']) + delta
                # F5 (2026-09-18): 同上
                conn.execute(
                    "UPDATE inventory SET quantity=?, product_spec=?, product_unit=?, weight=?, fee_type=?, fee_price=?, in_date=?, production_date=?, expiry_date=?, updated_at=? WHERE id=?",
                    (new_val, new.get('product_spec', ''), new.get('product_unit', ''),
                     sf(new.get('weight', 0)),
                     fee_type, sf(new.get('fee_price', 0)),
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
def get_stock_out_records(include_void=False):
    """出库单列表。默认不含"已作废"单据 (2026-09-16 起为软删除)。"""
    ensure_init()
    where = '' if include_void else 'WHERE IFNULL(is_void,0)=0 '
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM stock_out " + where + "ORDER BY id DESC"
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

    # 2026-09-18 F5b: 出库单规格/单位为空时, 自动继承同批次入库单的值。
    # 根因: 前端规格是从库存行透传的, 库存行规格为空时(如 9/14 杨喜军批次)
    # 出库单就落空 → 打印空白。入库单才是规格的权威来源。
    if ((not (data.get('product_spec') or '').strip())
            or (not (data.get('product_unit') or '').strip())) and data.get('batch'):
        with get_db() as conn:
            _si = conn.execute(
                "SELECT product_spec, product_unit FROM stock_in "
                "WHERE customer_id=? AND batch=? AND IFNULL(is_void,0)=0 "
                "ORDER BY in_date, id LIMIT 1",
                (data.get('customer_id'), data.get('batch'))).fetchone()
        if _si:
            data = dict(data)
            if not (data.get('product_spec') or '').strip():
                data['product_spec'] = _si['product_spec'] or ''
            if not (data.get('product_unit') or '').strip():
                data['product_unit'] = _si['product_unit'] or ''

    with get_db(immediate=True) as conn:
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

        # 2026-09-16: 原实现"库存不足时静默把出库数量改写为实际可扣减量", 用户无感;
        # 改为明确报错并回滚整个事务(不落出库单), 避免出库单数量与实际库存脱钩。
        if abs(float(actual_qty or 0) - float(request_qty or 0)) > 1e-9:
            raise ValueError(
                '库存可扣减数量为 %g，本次申请出库 %g，库存不足或该批次库存行不匹配，已取消本次出库。'
                % (float(actual_qty or 0), float(request_qty or 0)))

        return record


def update_stock_out(record_id, updates: dict):
    """更新出库单 + 联动库存"""
    ensure_init()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    sf = safe_float

    with get_db(immediate=True) as conn:
        existing = conn.execute(
            "SELECT * FROM stock_out WHERE id=? AND IFNULL(is_void,0)=0", (int(record_id),)
        ).fetchone()
        if not existing:
            return None, Exception("记录不存在或已作废（已作废单据不能再编辑）")

        old = dict(existing)
        new_qty = sf(updates.get('quantity', old['quantity']))

        # 2026-09-17 F1: 编辑出库单的数量校验（9/16 P0-2 只堵了新建，编辑口子还开着）。
        # 旧逻辑: 数量原样落库 → _undo_inventory 加回 new_qty → 重新扣 new_qty,
        # 改成 0/负数会让库存凭空增加且无任何报错（实测 -100 → 库存凭空 +275）。
        if new_qty <= 0:
            raise ValueError('出库数量必须大于 0。如需撤销本单请走【作废】，不要改成 0 或负数。')

        new_area = (updates.get('warehouse_area', old['warehouse_area']) or '').strip()
        new_room = (updates.get('warehouse_room', old['warehouse_room']) or '').strip()
        new_batch = (updates.get('batch', old['batch']) or '').strip()
        new_pname = (updates.get('product_name', old['product_name']) or '').strip()
        loc_same = (new_area, new_room, new_batch) == (
            (old['warehouse_area'] or '').strip(), (old['warehouse_room'] or '').strip(),
            (old['batch'] or '').strip())
        new_fee_type = updates.get('fee_type', old.get('fee_type') or '') or ''
        new_is_pallet = '托盘' in new_fee_type or '托' in new_fee_type
        _row, _cands = _resolve_inventory_row(conn, int(old['customer_id']), new_pname,
                                              new_area, new_room, new_batch)
        if _row:
            _avail = sf(_row['pallet_count'] if new_is_pallet else _row['quantity'])
        else:
            _avail = 0
        if loc_same:
            _avail += sf(old['quantity'])  # 稍后会先把旧单回补，旧单数量算入可用量
        if new_qty > _avail + 1e-9:
            raise ValueError('出库数量 %g 超过可用库存 %g（客户/品名/库区/库房/批次 下的现有库存%s），无法保存。'
                             % (float(new_qty), float(_avail),
                                '，含本单原数量 %g' % float(old['quantity']) if loc_same else ''))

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
    with get_db(immediate=True) as conn:
        existing = conn.execute(
            "SELECT * FROM stock_out WHERE id=?", (int(record_id),)
        ).fetchone()
        if not existing:
            return Exception("记录不存在")
        record = dict(existing)
        conn.execute("DELETE FROM stock_out WHERE id=?", (int(record_id),))
        _undo_inventory(conn, record)
    return None


def void_stock_out_record(record_id, operator_id=None, operator_name='', reason=''):
    """作废出库单 (2026-09-16: 不物理删除, 改为作废留痕 + 回补库存)。

    作废后果等同原删除: 打 is_void=1 标记 + 把该笔货的库存加回去,
    并且该笔不再进计费时间线(仓储费自然重算)。
    返回 (info|None, err|None)
    """
    ensure_init()
    with get_db(immediate=True) as conn:
        existing = conn.execute(
            "SELECT * FROM stock_out WHERE id=? AND IFNULL(is_void,0)=0", (int(record_id),)
        ).fetchone()
        if not existing:
            return None, Exception("记录不存在或已作废")
        record = dict(existing)
        conn.execute(
            "UPDATE stock_out SET is_void=1, voided_at=?, voided_by=?, void_reason=? WHERE id=?",
            (datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
             (operator_name or ('#' + str(operator_id))) if operator_id is not None else '',
             (reason or '')[:200], int(record_id)))
        _undo_inventory(conn, record)
    return {'id': int(record_id), 'batch': record.get('batch', ''),
            'product_name': record.get('product_name', ''),
            'quantity': record.get('quantity')}, None


def _norm_pname(s):
    """品名归一化(仅匹配用): 全角kg记法→半角, 去制表符尾段, 折空白, 小写。"""
    import re
    s = (s or '')
    for k, v in {'\u338f': 'kg', '\uff3b': 'kg'}.items():
        s = s.replace(k, v)
    s = re.sub(r'\t.*$', '', s)
    s = re.sub(r'[\s]+', '', s)
    return s.lower()


def _resolve_inventory_row(conn, cid, pname, area, room, batch):
    """出库扣减定位库存行: 精确→同批次归一化唯一命中→同批次唯一行。
    返回 (row_dict|None, 候选列表)。候选>1且无法唯一判定时返回 None 由 caller 拒绝。"""
    row = conn.execute("""
        SELECT id, quantity, pallet_count, product_name FROM inventory
        WHERE customer_id=? AND product_name=? AND warehouse_area=?
          AND warehouse_room=? AND batch=?
    """, (cid, pname, area, room, batch)).fetchone()
    if row:
        return dict(row), []
    cands = [dict(r) for r in conn.execute("""
        SELECT id, quantity, pallet_count, product_name FROM inventory
        WHERE customer_id=? AND warehouse_area=? AND warehouse_room=? AND batch=?
    """, (cid, area, room, batch))]
    if not cands:
        return None, []
    target = _norm_pname(pname)
    hits = [c for c in cands if _norm_pname(c['product_name']) == target]
    if len(hits) == 1:
        return dict(hits[0]), cands
    if len(cands) == 1:
        return dict(cands[0]), cands
    return None, cands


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

    existing, cands = _resolve_inventory_row(conn, cid, pname, area, room, batch)

    if existing is None and cands:
        names = '、'.join(sorted({c['product_name'] for c in cands}))
        raise ValueError(f'该批次存在多条相近品名记录, 系统无法自动判定要扣哪条, 请先核对或清理库存(候选: {names})')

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
        # 2026-09-16: 扣减不到库存 → 明确报错并回滚(原实现静默记 0)。
        # "出库单已记 / 库存未减"是入/出/库存/对账单对不上的根源之一。
        raise ValueError(
            '未找到对应库存行（客户 / 品名 / 库区 / 库房 / 批次 不匹配），无法扣减库存。'
            '请核对品名与批次号；若该批次货已出清，请先在库存中确认。')

    return actual_qty


def _undo_inventory(conn, record):
    """恢复出库对应的库存（删除/作废出库单、编辑出库单回补旧单时用）。

    2026-09-17 F2: 原实现按 5 元组精确查不到就【直接 INSERT 新建库存行】——
    出库单库区/库房与库存行漂移时（如 9/16 事故遗留的 #2164 B-B2 vs D-D1）,
    作废会在错误位置凭空造出仓库里不存在的幽灵库存（已复现: B-B2 凭空 +100 箱）。
    现改为与扣减侧 _update_inventory_on_stock_out 同款三级定位:
      ① 精确/归一化品名唯一命中 → 回补该行;
      ② 该批次在库存中确实一行都没有 → 原"复活"能力保留(安全 INSERT);
      ③ 库存行存在但在其他位置(或多条无法判定) → 报错回滚, 绝不盲插。
    """
    sf = safe_float

    fee_type = record.get('fee_type', '')
    is_pallet = '托盘' in fee_type or '托' in fee_type
    batch = (record.get('batch') or '').strip()
    cid = int(record['customer_id'])
    pname = (record.get('product_name') or '').strip()
    area = (record.get('warehouse_area') or '').strip()
    room = (record.get('warehouse_room') or '').strip()
    qty = sf(record.get('quantity', 0))

    if qty <= 0:
        # 防御: 数量异常的单不回补(正常单据在保存/作废入口已被 F1 挡住)
        return

    existing, cands = _resolve_inventory_row(conn, cid, pname, area, room, batch)
    if existing is not None:
        if is_pallet:
            new_val = existing['pallet_count'] + int(qty)
            conn.execute(
                "UPDATE inventory SET pallet_count=? WHERE id=?",
                (new_val, existing['id']))
        else:
            new_val = sf(existing['quantity']) + qty
            conn.execute(
                "UPDATE inventory SET quantity=? WHERE id=?",
                (new_val, existing['id']))
        return

    # 三级定位未命中 → 看该批次在库存里是否真的"一行都没有"
    others = [dict(r) for r in conn.execute(
        "SELECT id, quantity, pallet_count, product_name, warehouse_area, warehouse_room, batch "
        "FROM inventory WHERE customer_id=? AND batch=?", (cid, batch))]
    others = [o for o in others
              if (o['batch'] or '').strip() == batch
              and (sf(o['quantity']) > 0 or sf(o['pallet_count']) > 0)]
    if others:
        locs = '、'.join(sorted({(o['warehouse_area'] or '?') + '-' + (o['warehouse_room'] or '?')
                                for o in others}))
        raise ValueError(
            '无法回补库存：本单记录的库位 %s-%s 下没有「%s」批次 %s 的库存行，'
            '但该批次库存存在于其他位置（%s）。请先在库存页核对实际库位，再处理本单。'
            % (area, room, pname, batch, locs))
    if cands:
        names = '、'.join(sorted({c['product_name'] for c in cands}))
        raise ValueError(
            '无法回补库存：%s-%s 批次 %s 下存在多条相近品名记录，无法自动判定回补哪条（候选: %s），'
            '请先核对或清理库存。' % (area, room, batch, names))

    # 批次在库存中确实一行都没有 → 原"复活"分支: 重新插入。
    # 2026-09-17 F2b: 复活前对照该批次的入库单库位 —— 若入库单库位与出库单不一致,
    # 说明出库单位置录错了(如 9/16 事故遗留 #2165: 入 D-D1 / 出 B-B2), 复活会造幽灵行,
    # 必须报错让人工先核对。入库单库位与出库单一致(或无入库单可对照)才允许复活。
    in_locs = set()
    for r in conn.execute(
            "SELECT warehouse_area, warehouse_room FROM stock_in "
            "WHERE customer_id=? AND batch=? AND IFNULL(is_void,0)=0", (cid, batch)):
        in_locs.add(((r['warehouse_area'] or '').strip(), (r['warehouse_room'] or '').strip()))
    if in_locs and (area, room) not in in_locs:
        locs = '、'.join(sorted('%s-%s' % (a, rm) for a, rm in in_locs))
        raise ValueError(
            '无法回补库存：该批次（%s）已无库存行，但其入库记录库位为 %s，与本单库位 %s-%s 不一致。'
            '请先在库存页核对实际库位，再处理本单。' % (batch, locs, area, room))

    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    # 2026-09-18 F5c: 复活库存行时, 规格/单位/重量以同批次入库单为权威来源
    # (出库单自身字段可能为空 → 复活出的库存行规格又空了, 出库单再次空白)。
    _spec = record.get('product_spec') or ''
    _unit = record.get('product_unit') or ''
    _w = 0
    for r in conn.execute(
            "SELECT product_spec, product_unit, weight FROM stock_in "
            "WHERE customer_id=? AND batch=? AND IFNULL(is_void,0)=0 "
            "ORDER BY in_date, id LIMIT 1", (cid, batch)):
        _spec = _spec or (r['product_spec'] or '')
        _unit = _unit or (r['product_unit'] or '')
        _w = sf(record.get('weight', 0)) or sf(r['weight'] or 0)
        break
    conn.execute("""
        INSERT INTO inventory (customer_id, customer_name, product_name,
            product_spec, product_unit, weight, warehouse_area, warehouse_room,
            batch, quantity, pallet_count, in_date, fee_type, fee_price,
            created_at, expiry_date, production_date)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        cid, record.get('customer_name', ''),
        record.get('product_name', ''), _spec,
        _unit or '件',
        _w, area, room,
        batch,
        qty if not is_pallet else 0,
        int(qty) if is_pallet else 0,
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


def get_batch_dropdown_payload():
    """出库表单「批次下拉」数据 (2026-09-16 智能三层展示)

    cleared: 已出清批次(库存行已无) —— 置灰展示, 让仓管看清同品名有几批货、哪批已出清
    hist   : 全部历史(客户+货品) 及批次数/最后入库日 —— 用于"该货品已全部出清"友好提示
    """
    ensure_init()
    with get_db() as conn:
        live = set()
        for r in conn.execute(
                "SELECT customer_id, product_name, batch FROM inventory "
                "WHERE IFNULL(quantity,0) > 0 OR IFNULL(pallet_count,0) > 0"):
            live.add((str(r['customer_id']), _norm_pname(r['product_name']),
                      (r['batch'] or '').strip()))
        hist = {}
        for r in conn.execute(
                "SELECT customer_id, customer_name, product_name, batch, in_date, "
                "       warehouse_area, warehouse_room "
                "FROM stock_in WHERE IFNULL(is_void,0)=0 ORDER BY in_date"):
            k = (str(r['customer_id']), _norm_pname(r['product_name']))
            h = hist.setdefault(k, {
                'customer_id': r['customer_id'],
                'customer_name': r['customer_name'] or '',
                'product_name': r['product_name'],
                'batches': {}, 'loc': {}, 'last_in_date': ''})
            b = (r['batch'] or '').strip()
            d = r['in_date'] or ''
            if d and not h['batches'].get(b):
                h['batches'][b] = d
            if b not in h['loc']:
                h['loc'][b] = (r['warehouse_area'] or '', r['warehouse_room'] or '')
            if d > h['last_in_date']:
                h['last_in_date'] = d

    cleared, hist_list = [], []
    for (cid, _pn), h in hist.items():
        live_b = [b for b in h['batches'] if (cid, _pn, b) in live]
        hist_list.append({
            'customer_id': h['customer_id'], 'customer_name': h['customer_name'],
            'product_name': h['product_name'],
            'batch_count': len(h['batches']), 'live_count': len(live_b),
            'last_in_date': h['last_in_date'],
        })
        # 注意: cleared 要包含"每一个已无库存的批次"(不只是整个货品全出清的),
        # 否则像 0006吕俊杰/带肉前棒骨(5批中3批已出清) 这种部分出清的货品, 下拉里看不到置灰项。
        for b, d in sorted(h['batches'].items()):
            if (cid, _pn, b) in live:
                continue
            _loc = h['loc'].get(b, ('', ''))
            cleared.append({'customer_id': h['customer_id'],
                            'product_name': h['product_name'],
                            'batch': b,
                            'in_date': d or h['last_in_date'],
                            'warehouse_area': _loc[0],
                            'warehouse_room': _loc[1]})
    return {'cleared': cleared, 'hist': hist_list}

# ============================================================
# 费用计算（与原 JSON 版逻辑完全一致，仅数据来源改为 SQLite）
# ============================================================


# ============================================================
# 仓储费（统一计费）
#
# 核心设计：
#   · 全系统只有一种费 —— 仓储费（按天累加），不再拆分"出库费"与"在库费"。
#   · 每个客户、每个货品批次都有唯一的「在库窗口」[in_date, out_date]
#       在库中：out_date = today
#       已出清：out_date = stock_out.out_date 中该批次最早的出清日（FIFO）
#   · 单日费用 = per_day_rate(item) = quantity × weight × fee_price（按重量）
#                                = base × fee_price          （按托盘，base=max(1, pallet or qty)）
#                                = quantity × fee_price      （按件）
#   · 区间总费 = Σ_{day∈[start,end]∩[in,out]} per_day_rate
#   · 天数口径：含首尾(+1)。入库日算 1 天，出清日也算 1 天；仍在库的算到今天。
#
# 调用方（全部）：
#   views.fee_statistics        → 仓储费统计页（管理员）
#   views.generate_statement    → 对账单页（管理员）
#   views.print_statement       → 对账单打印
#   views.portal_statement      → 客户门户对账单
#   views.portal_fee            → 客户门户费用查询
#   stock_out_list 每条出库记录 → _calc_storage_fee_for_record（+1 天，含出清当日）
# ============================================================

def _per_day_rate(item):
    """单日费用（元）。返回 0.0 若未设 fee_price 或数量/托盘为 0。"""
    fee_type = str(item.get('fee_type') or '')
    fee_price = float(item.get('fee_price') or 0)
    quantity = float(item.get('quantity') or 0)
    pallet = float(item.get('pallet_count') or 0)
    if fee_price <= 0:
        return 0.0
    ftl = fee_type.lower()
    if '托' in fee_type or 'pallet' in ftl:
        base = pallet if pallet > 0 else quantity
        base = max(1.0, base)
        return base * fee_price
    if '重量' in fee_type or '千克' in fee_type or 'kg' in ftl:
        weight = float(item.get('weight') or 0)
        return quantity * weight * fee_price
    # 按件/其它
    return quantity * fee_price


def _parse_period(period='本月', start_date_custom=None, end_date_custom=None, today=None):
    """返回 (start_date: date, end_date: date, period_label: str)"""
    import datetime as _dt
    if today is None:
        today = _dt.date.today()
    if start_date_custom and end_date_custom:
        try:
            sd = _dt.datetime.strptime(start_date_custom, '%Y-%m-%d').date()
            ed = _dt.datetime.strptime(end_date_custom, '%Y-%m-%d').date()
            return sd, ed, f'{start_date_custom} 至 {end_date_custom}'
        except Exception:
            pass
    if period == '本月':
        sd = today.replace(day=1)
        if today.month == 12:
            ed = today.replace(year=today.year + 1, month=1, day=1) - _dt.timedelta(days=1)
        else:
            ed = today.replace(month=today.month + 1, day=1) - _dt.timedelta(days=1)
        return sd, ed, '本月'
    if period == '上月':
        ed = today.replace(day=1) - _dt.timedelta(days=1)
        sd = ed.replace(day=1)
        return sd, ed, '上月'
    if period == '本季度':
        q = (today.month - 1) // 3
        sd = today.replace(month=q * 3 + 1, day=1)
        # 2026-09-19 修复: 原公式 (q+1)*3 少算一个月(如 Q3 算成止于 8/31), 应为下一季度首月 = (q+1)*3+1
        q_next = (q + 1) * 3 + 1
        if q_next > 12:
            ed = today.replace(year=today.year + 1, month=q_next - 12, day=1) - _dt.timedelta(days=1)
        else:
            ed = today.replace(month=q_next, day=1) - _dt.timedelta(days=1)
        return sd, ed, '本季度'
    # 兜底：本月至今
    return today.replace(day=1), today, '本月'


def _parse_d(s, fallback=None):
    """Safe date parse; return date or None (never raise)."""
    if not s:
        return fallback
    s = str(s)[:10]
    try:
        import datetime as _dt
        return _dt.datetime.strptime(s, '%Y-%m-%d').date()
    except Exception:
        return fallback


def _match_fifo(in_rows, out_rows, key):
    """
    FIFO-match out_rows against in_rows by (customer, product_name, batch) key.
    Each out gets in_date = the first in-row (by in_date order, not yet fully
    consumed). Returns list of (out_idx, in_idx) pairs.
    """
    # group in_row idx
    in_by_key = {}
    for i, r in enumerate(in_rows):
        k = (str(r.get('customer_id', '')),
             (r.get('product_name') or '').strip(),
             (r.get('batch') or '').strip())
        in_by_key.setdefault(k, []).append(i)
    # sort each in-order by in_date ascending (FIFO)
    for k in in_by_key:
        in_by_key[k].sort(key=lambda i: (str(in_rows[i].get('in_date') or ''), i))
    # per-key remaining quantity (for "fully-depleted" check only)
    remaining = {k: sum(float(in_rows[i].get('quantity') or 0) for i in lst)
                 for k, lst in in_by_key.items()}
    pairs = []
    for j, o in enumerate(out_rows):
        k = (str(o.get('customer_id', '')),
             (o.get('product_name') or '').strip(),
             (o.get('batch') or '').strip())
        lst = in_by_key.get(k, [])
        out_qty = float(o.get('quantity') or 0)
        # consume from earliest in_row
        idx = None
        for i in lst:
            if float(in_rows[i].get('quantity') or 0) > 0:
                idx = i
                break
        if idx is None:
            # fallback: any in_row with matching key
            if lst:
                idx = lst[0]
        if idx is not None:
            pairs.append((j, idx))
            remaining[k] = max(0.0, remaining[k] - out_qty)
        # else: orphan out (no matching in) — no fee contribution
    return pairs, remaining, in_by_key


def _batch_key(customer_id, product_name, batch):
    """计费/匹配键: (客户, 归一化品名, 归一化批次)。

    归一化: 全角 kg(㎏/ｋ)→半角, 去尾部制表符段(录入脏数据如 '... 15\t'),
    折叠全部空白, 小写。与出库扣减定位(_resolve_inventory_row)同款语义。
    """
    import re
    def _norm(s):
        s = (s or '')
        for k_, v_ in {'\u338f': 'kg', '\uff3b': 'kg', '\uff4b': 'L', '\uff4c': 'l'}.items():
            s = s.replace(k_, v_)
        s = re.sub(r'\t.*$', '', s)
        s = re.sub(r'[\s]+', '', s)
        return s.lower()
    return (str(customer_id), _norm(product_name), _norm(batch))


def _rate_for_held(item, held):
    """段内单日费用(元): 持货量 held 计价, 口径与 _per_day_rate 完全一致
    (按托 max(1, 托数)/按件用托数或件数 兜底/按重量 held×每件kg×单价/按件 held×单价)。"""
    fee_type = str(item.get('fee_type') or '')
    fee_price = float(item.get('fee_price') or 0)
    pallet = float(item.get('pallet_count') or 0)
    if fee_price <= 0:
        return 0.0
    held = max(0.0, float(held or 0))
    ftl = fee_type.lower()
    if '托' in fee_type or 'pallet' in ftl:
        base = pallet if pallet > 0 else held
        base = max(1.0, base)
        return base * fee_price
    if '重量' in fee_type or '千克' in fee_type or 'kg' in ftl:
        weight = float(item.get('weight') or 0)
        return held * weight * fee_price
    return held * fee_price


def _process_fees(customer_id, in_rows, out_rows, period_start, period_end,
                  today, inventory_rows):
    """
    F1 重写 (2026-09-15): 批次时间线阶梯计费。

    核心变化(相对上一版):
      · 计费基准 = (客户, 归一化品名, 批次) 的 **全历史时间线**, 不再只看"现存库存行"
        → 已出清批次不再漏计; 部分出库后剩余量按阶梯继续计到出清日(F1 修的两大病灶)
      · 在库中的批次计到 today; 出清批次计到 **最后一次** 出库日(含当天)
      · weight/fee 以入库单为基准; 入库单 weight 缺失时按批次从库存行回填
        → weight=0 库存行不再导致 0 元
      · 段内持货量 held = 当日及此前 Σ入库 − Σ出库(下限 0), 每天按 held 计费率
      · 天数口径保持 含首尾(+1), 费率函数口径与 _per_day_rate 一致

    入参 in_rows/out_rows: 该客户的 **全量** 出入库记录(调用方不再按期裁剪)。
    Returns:
      daily_fees: list[{date, rows:[...], day_fee}]  (按日期升序)
      fee_details: list[每批次一行: {…基准字段…, in_date, out_date, days, unit_rate, fee}]
      total_fee: float (= Σ day_fee, 分位严格相等)
    """
    import datetime as _dt

    # ---- 1) 按 (客户, 归一化品名, 批次) 聚合全量出入库事件 ----
    groups = {}
    for r in in_rows:
        k = _batch_key(r.get('customer_id'), r.get('product_name'), r.get('batch'))
        d = groups.setdefault(k, {'in': {}, 'out': {}, 'base': None})
        dd = _parse_d(r.get('in_date'), None) or _parse_d(r.get('created_at'), period_start)
        if dd is None:
            dd = period_start
        d['in'][dd] = d['in'].get(dd, 0.0) + float(r.get('quantity') or 0)
        if d['base'] is None:
            d['base'] = r
    for r in out_rows:
        k = _batch_key(r.get('customer_id'), r.get('product_name'), r.get('batch'))
        d = groups.setdefault(k, {'in': {}, 'out': {}, 'base': None})
        dd = _parse_d(r.get('out_date'), None) or _parse_d(r.get('created_at'), period_start)
        if dd is None:
            dd = period_start
        d['out'][dd] = d['out'].get(dd, 0.0) + float(r.get('quantity') or 0)

    # 库存行兜底: 该批次没有入库单(只有库存行)时, 库存行作计价基准
    for r in inventory_rows:
        k = _batch_key(r.get('customer_id'), r.get('product_name'), r.get('batch'))
        d = groups.setdefault(k, {'in': {}, 'out': {}, 'base': None})
        if d['base'] is None:
            d['base'] = r
        elif (not d['base'].get('weight')) and float(r.get('weight') or 0) > 0:
            d['base'] = r

    base_by_key = {}   # k -> src 基准行(带 weight 兜底)
    for k, g in groups.items():
        src = dict(g['base']) if g['base'] else None
        if src is None:
            continue
        if float(src.get('weight') or 0) <= 0:   # weight 兜底: 按批次找库存行
            for r in inventory_rows:
                if _batch_key(r.get('customer_id'), r.get('product_name'), r.get('batch')) == k \
                        and float(r.get('weight') or 0) > 0:
                    src['weight'] = r['weight']
                    break
        base_by_key[k] = src

    daily = {}
    fee_details = []

    # ---- 2) 每批次走时间线, 切"持货量恒定段" ----
    for k, g in groups.items():
        src = base_by_key.get(k)
        if src is None:
            continue
        in_ev = g['in']      # {date: qty_in}
        out_ev = g['out']    # {date: qty_out}
        if not in_ev:
            continue        # 无入库事件: 无计费起点(孤批出库单 → 不计费, 与旧"无库存不计"一致)
        total_in = sum(in_ev.values())
        total_out = sum(out_ev.values())
        first_in = min(in_ev)
        if total_in > total_out:
            timeline_end = today                 # 仍有在库 → 计到今天
        else:
            timeline_end = max([first_in] + list(out_ev.keys()))  # 出清/出超 → 最后一次出库日
        if timeline_end < first_in:
            timeline_end = first_in

        event_days = sorted(set(list(in_ev.keys()) + list(out_ev.keys())))
        running = 0.0
        cur_day = first_in
        cur_held = 0.0
        segs = []  # [seg_start, seg_end, held]

        def _close(end_day):
            nonlocal cur_day
            if end_day >= cur_day and cur_held > 0:
                segs.append([cur_day, end_day, cur_held])
            cur_day = end_day

        # 2026-09-16 用户定稿: 天数口径 = **含首尾**
        #   入库日按「入库后的持货量」计, 出库日按「出库前的持货量」计 → 出库当天也算一天
        #   (原实现 _close(day-1) 让出库当天不计, 与本函数的 docstring 自相矛盾)
        for day in event_days:
            if day < first_in:
                continue
            # ① 先把「当日事件之前」的持货量收口到前一日
            if day > cur_day:
                _close(day - _dt.timedelta(days=1))
            # ② 当日先计入库, 再给「当日」单独一段 → 入库当天算
            running = max(0.0, running + in_ev.get(day, 0.0))
            if running > 0:
                segs.append([day, day, running])
            # ③ 当日的出库在计费之后再扣 → 出库当天按出库前的量算
            running = max(0.0, running - out_ev.get(day, 0.0))
            cur_held = running
            cur_day = day + _dt.timedelta(days=1)
        _close(timeline_end)                                # 末段收到出清日/今天
        if event_days and not segs and cur_held > 0:        # 防御: 至少当天有段
            segs.append([first_in, min(event_days[-1], timeline_end), cur_held])

        # ---- 3) 与查询区间求交, 逐日展开 ----
        for seg_start, seg_end, held in segs:
            s = max(seg_start, period_start)
            e = min(seg_end, period_end)
            if s > e or held <= 0:
                continue
            unit_rate = _rate_for_held(src, held)
            if unit_rate <= 0:
                continue
            for d in range((e - s).days + 1):
                day = s + _dt.timedelta(days=d)
                ds = day.strftime('%Y-%m-%d')
                daily.setdefault(ds, {'date': ds, 'rows': [], 'day_fee': 0.0})
                w = float(src.get('weight') or 0)
                daily[ds]['rows'].append({
                    'product_name': (src.get('product_name') or '').strip(),
                    'quantity': held,
                    'weight': w,
                    'weight_kg': round(held * w, 2),
                    'pallet_count': float(src.get('pallet_count') or 0),
                    'unit': (src.get('product_unit') or '').strip(),
                    'fee_type': src.get('fee_type') or '',
                    'fee_price': float(src.get('fee_price') or 0),
                    'warehouse_area': (src.get('warehouse_area') or '').strip(),
                    'warehouse_room': (src.get('warehouse_room') or '').strip(),
                    'batch': (src.get('batch') or '').strip(),
                    'date': ds,
                    'fee': unit_rate,
                })
                daily[ds]['day_fee'] += unit_rate

        # ---- 4) 批次明细行(对账单按货品汇总) ----
        s_all = max(first_in, period_start)
        e_all = min(timeline_end, period_end)
        in_days = 0
        fee_row = 0.0
        for seg_start, seg_end, held in segs:
            s = max(seg_start, period_start)
            e = min(seg_end, period_end)
            if s > e:
                continue
            in_days += (e - s).days + 1
            fee_row += _rate_for_held(src, held) * ((e - s).days + 1)
        fee_row = round(fee_row, 2)
        full_days = (min(timeline_end, _dt.date.today() if total_in > total_out else timeline_end)
                     - first_in).days + 1 if timeline_end >= first_in else 0
        # 2026-10-09 方案A: 仓储费明细表只显示查询期内实际持仓的批次(天数>=1)。
        #   查询期之前就出清、与本期无关的批次(天数=0/区间费=0)不再占行。
        #   total_fee 来自 daily_fees 累加, 此处过滤 fee_details 不影响总额。
        if in_days < 1:
            continue
        # 2026-10-09: 查询期内数量统计(入/出/期末持货量), 供"期间入/出/末"列展示。
        #   与计费时间线同源(in_ev/out_ev 事件), 口径一致。
        in_period = sum(q for d, q in in_ev.items() if period_start <= d <= period_end)
        out_period = sum(q for d, q in out_ev.items() if period_start <= d <= period_end)
        held_before = (sum(q for d, q in in_ev.items() if d < period_start)
                       - sum(q for d, q in out_ev.items() if d < period_start))
        held_end = max(0.0, held_before + in_period - out_period)
        fee_details.append({
            **{kk: src.get(kk, '') for kk in ('product_name', 'product_spec', 'quantity', 'pallet_count',
                                              'weight', 'product_unit', 'fee_type', 'fee_price',
                                              'warehouse_area', 'warehouse_room', 'batch')},
            'unit': (src.get('product_unit') or '').strip(),
            'weight_kg': round(float(src.get('quantity') or 0) * float(src.get('weight') or 0), 2),
            'in_date': str(first_in),
            'out_date': str(timeline_end),
            'days': in_days,
            'unit_rate': round(fee_row / in_days, 6) if in_days else 0.0,
            'fee': fee_row,
            'period_in': in_period,
            'period_out': out_period,
            'period_end': held_end,
            'period_qty_str': "%g / %g / %g" % (in_period, out_period, held_end),
        })

    daily_fees = [daily[k] for k in sorted(daily.keys())]
    # 2026-09-16 (用户口径): 每日保留精确值累加, 最后一次性取整。
    #   d['day_fee']       = 展示值(分位四舍五入)
    #   d['day_fee_exact'] = 精确值(未取整), 供总计与核对
    #   total = round(Σ 精确日额, 2) —— 不再"每天先取整再相加"
    _exact_total = 0.0
    for d in daily_fees:
        _exact_total += float(d['day_fee'])
        d['day_fee_exact'] = round(float(d['day_fee']), 6)
        d['day_fee'] = round(float(d['day_fee']), 2)
    total_fee_final = round(_exact_total, 2)
    return {
        'total_fee': total_fee_final,
        'daily_fees': daily_fees,
        'fee_details': fee_details,
    }


def _daterange(d0, d1):
    """[d0, d1] 逐日(含首尾)。"""
    import datetime as _dt
    d = d0
    while d <= d1:
        yield d
        d = d + _dt.timedelta(days=1)


def batch_fee_attribution(customer_id, today=None):
    """C1 (2026-09-16): 把仓储费归属到该客户的【每一笔出库单】, 与对账单/费用统计同源。

    口径(与 _process_fees / storage_fee_for_period 的逐日阶梯完全一致, 可加总、不重不漏):
      · 同一批 = (客户, 归一化品名, 归一化批次) 的全历史时间线;
        每日按"含首尾"计费 —— 入库日按入库后的量计, 出库日按出库前的量计
        (即: 某笔货从入库日算到出库日当天)。
      · 按 FIFO 把每笔出库量匹配到入库批次(in_date 早的先出),
        该笔出库的仓储费 = Σ(匹配到的数量 × 每件日费率 × 在库天数),
        在库天数 = 出库日 - 入库日 + 1 (含首尾: 出库当天也算一天, 与 _process_fees 一致)。

    恒等式(可验证, 见测试):
      Σ(该批次各笔出库的归属) + (仍在库货的归属) == 对账单上该批次的时间线阶梯总费
      ⇒ 已出清的批次: 各笔出库归属之和 **精确等于** 对账单上该批次全周期仓储费。

    返回: {stock_out_id: 金额(元, 两位小数)}
    """
    import datetime as _dt
    ensure_init()
    if today is None:
        today = _dt.date.today()
    cid = int(customer_id)
    with get_db() as conn:
        # 2026-09-16: 已作废的单据不进计费时间线(作废=这笔业务不存在)
        in_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM stock_in WHERE customer_id=? AND IFNULL(is_void,0)=0 "
            "ORDER BY in_date, created_at", (cid,))]
        out_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM stock_out WHERE customer_id=? AND IFNULL(is_void,0)=0 "
            "ORDER BY out_date, created_at", (cid,))]
        inv_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM inventory WHERE customer_id=? AND (quantity>0 OR pallet_count>0)",
            (cid,))]

    def _key(r):
        return _batch_key(r.get('customer_id'), r.get('product_name'), r.get('batch'))

    groups = {}
    for r in in_rows:
        g = groups.setdefault(_key(r), {'in': [], 'out': [], 'base': None})
        d = _parse_d(r.get('in_date'), None) or _parse_d(r.get('created_at'), None)
        q = float(r.get('quantity') or 0)
        if d is None or q <= 0:
            continue
        g['in'].append((d, q))
        if g['base'] is None:
            g['base'] = r
    for r in out_rows:
        g = groups.setdefault(_key(r), {'in': [], 'out': [], 'base': None})
        d = _parse_d(r.get('out_date'), None) or _parse_d(r.get('created_at'), None)
        g['out'].append((d, float(r.get('quantity') or 0), r.get('id')))
    for r in inv_rows:
        g = groups.setdefault(_key(r), {'in': [], 'out': [], 'base': None})
        if g['base'] is None:
            g['base'] = r
        elif (not g['base'].get('weight')) and float(r.get('weight') or 0) > 0:
            g['base'] = r

    result = {}
    for k, g in groups.items():
        outs = g['out']
        for (_d, _q, oid) in outs:
            if oid is not None:
                result.setdefault(oid, 0.0)
        src = dict(g['base']) if g['base'] else None
        if src is None or not g['in'] or not outs:
            continue                      # 无入库单/无基准 → 不计费(同 _process_fees), 归属 0
        if float(src.get('weight') or 0) <= 0:      # weight 兜底(同 _process_fees)
            for r in inv_rows:
                if _key(r) == k and float(r.get('weight') or 0) > 0:
                    src['weight'] = r['weight']
                    break
        in_lots = sorted(g['in'], key=lambda x: (x[0], x[1]))   # (in_date, qty)
        total_in = sum(q for _d, q in in_lots)
        total_out = sum(q for _d, q, _o in outs if _d is not None)
        first_in = in_lots[0][0]
        if total_in > total_out:
            timeline_end = today
        else:
            out_days = [d for (d, _q, _o) in outs if d is not None]
            timeline_end = max([first_in] + out_days)
        if timeline_end < first_in:
            timeline_end = first_in

        # FIFO: 每笔出库按 in_date 从早到晚消耗入库批次
        left = [q for _d, q in in_lots]            # 各 lot 剩余量
        for (d, q, oid) in sorted(outs, key=lambda x: (x[0] or first_in, x[2] or 0)):
            if oid is None or d is None or q <= 0:
                continue
            if d < first_in or d > timeline_end:
                continue                            # 时间线之外的异常单据 → 0
            need = q
            share = 0.0
            for idx, (lot_day, _lot_q) in enumerate(in_lots):
                if need <= 1e-9:
                    break
                if left[idx] <= 1e-9:
                    continue
                take = min(need, left[idx])
                # 2026-09-16 含首尾: 出库当天该笔货也算一天 → +1
                #   (必须与 _process_fees 的段构造同口径, 否则出库单列表的库费加不出对账单)
                days = (min(d, timeline_end + _dt.timedelta(days=1)) - lot_day).days + 1
                if days < 0:
                    days = 0
                share += _rate_for_held(src, take) * days
                left[idx] -= take
                need -= take
            # need>0 → 出库量超过入库量(超卖/串批), 超出部分无对应入库批次 → 不计费
            result[oid] = round(share, 2)
    # 兜底
    for r in out_rows:
        result.setdefault(r.get('id'), 0.0)
    return result


def storage_fee_for_period(customer_id, start_date=None, end_date=None,
                          use_today_limit=False, period='本月'):
    """
    单一入口：按区间汇总仓储费。
    入参：customer_id, start_date, end_date（均可选；至少给 period 之一）
    出参：{ total_fee, daily_fees, fee_details, total_in, total_out,
             current_inventory_count, in_records, out_records, current_inventory }
    """
    import datetime as _dt
    ensure_init()
    today = _dt.date.today()
    period_label = period or '本月'
    # Accept `start_date`/`end_date` as date objects or 'YYYY-MM-DD' strings.
    # Empty strings are treated as None (no constraint on that side).
    # 2026-09-21 N1修复: 非法日期字符串(如手改URL的 ?start_date=abc)不再抛 ValueError,
    # 视为"未提供", 回退 period 默认值。堵住 4 个视图 500 + fee_statistics 静默空页。
    if start_date is not None and not isinstance(start_date, _dt.date):
        if str(start_date).strip():
            try:
                start_date = _dt.datetime.strptime(str(start_date)[:10], '%Y-%m-%d').date()
            except ValueError:
                start_date = None
        else:
            start_date = None
    if end_date is not None and not isinstance(end_date, _dt.date):
        if str(end_date).strip():
            try:
                end_date = _dt.datetime.strptime(str(end_date)[:10], '%Y-%m-%d').date()
            except ValueError:
                end_date = None
        else:
            end_date = None
    if start_date is None or end_date is None:
        start_date, end_date, period_label = _parse_period(period or '本月', today=today)
    else:
        period_label = f'{start_date} 至 {end_date}'
    if use_today_limit:
        end_date = min(end_date, today)
    with get_db() as conn:
        customer = conn.execute("SELECT * FROM customers WHERE id=?",
                                (int(customer_id),)).fetchone()
        if not customer:
            return {}
        customer = dict(customer)
        start_str = start_date.strftime('%Y-%m-%d')
        end_str = end_date.strftime('%Y-%m-%d')
        # F1 (2026-09-15): 计费基准 = 该客户 **全量** 出入库历史(时间线阶梯),
        # 不再按查询区间裁剪出入库行(否则部分出库后剩余量的时间线断裂)。
        # 页面展示的 total_in/total_out 仍按期间统计(下方 period_in/period_out)。
        # 2026-09-16: 已作废单据不进计费时间线
        all_in_rows = conn.execute(
            "SELECT * FROM stock_in WHERE customer_id=? AND IFNULL(is_void,0)=0 "
            "ORDER BY in_date, created_at",
            (int(customer_id),)).fetchall()
        all_out_rows = conn.execute(
            "SELECT * FROM stock_out WHERE customer_id=? AND IFNULL(is_void,0)=0 "
            "ORDER BY out_date, created_at",
            (int(customer_id),)).fetchall()
        period_in_rows = conn.execute(
            "SELECT * FROM stock_in WHERE customer_id=? AND IFNULL(is_void,0)=0 AND "
            "COALESCE(NULLIF(in_date,''),created_at) >= ? AND COALESCE(NULLIF(in_date,''),created_at) <= ? "
            "ORDER BY in_date, created_at",
            (int(customer_id), start_str, end_str + ' 23:59:59')).fetchall()
        period_out_rows = conn.execute(
            "SELECT * FROM stock_out WHERE customer_id=? AND IFNULL(is_void,0)=0 AND "
            "COALESCE(NULLIF(out_date,''),created_at) >= ? AND COALESCE(NULLIF(out_date,''),created_at) <= ? "
            "ORDER BY out_date, created_at",
            (int(customer_id), start_str, end_str + ' 23:59:59')).fetchall()
        inv_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM inventory WHERE customer_id=? AND (quantity>0 OR pallet_count>0) ORDER BY id DESC",
            (int(customer_id),)).fetchall()]
        # 期间库存（模板 statement.html / print_statement.html 使用）
        inv_period_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM inventory WHERE customer_id=? "
            "AND COALESCE(NULLIF(in_date, ''), created_at) >= ? "
            "AND COALESCE(NULLIF(in_date, ''), created_at) <= ? "
            "ORDER BY COALESCE(NULLIF(in_date, ''), created_at), id",
            (int(customer_id), start_str, end_str + ' 23:59:59')).fetchall()]
        in_dicts = [dict(r) for r in period_in_rows]
        out_dicts = [dict(r) for r in period_out_rows]

    fee = _process_fees(int(customer_id), [dict(r) for r in all_in_rows],
                        [dict(r) for r in all_out_rows],
                        start_date, end_date, today, inv_rows)
    total_in = sum(float(r['quantity'] or 0) for r in in_dicts)
    total_out = sum(float(r['quantity'] or 0) for r in out_dicts)
    return {
        'customer': customer,
        'period': f'{start_str} 至 {end_str}' if period_label not in ('本月', '上月', '本季度') else period_label,
        'start_date': start_str,
        'end_date': end_str,
        'total_in': total_in,
        'total_out': total_out,
        'current_inventory_count': len(inv_rows),
        'total_fee': fee['total_fee'],
        # Back-compat: total_storage_fee == total_fee；出库费并入仓储费（不再单列）
        'total_storage_fee': fee['total_fee'],
        'total_out_fee': 0.0,
        'daily_fees': fee['daily_fees'],
        'fee_details': fee['fee_details'],
        # Old shape (used in templates) — keep alias so no break
        'out_fee_details': [],
        'in_records': in_dicts,
        'out_records': out_dicts,
        'current_inventory': inv_rows,
        'period_inventory': inv_period_rows,
    }


def generate_statement(customer_id, period='本月', use_today_limit=False,
                       start_date_custom=None, end_date_custom=None):
    """
    Unified billing (仓储费 only, per-day breakdown).

    支持 period: '本月'(默认) / '上月' / '本季度' / 自定义 (start_date_custom, end_date_custom)
    use_today_limit=True 时，effective_end = min(end_date, today)（门户对账单用）。
    """
    return storage_fee_for_period(int(customer_id), period=period,
                                  use_today_limit=use_today_limit,
                                  start_date=start_date_custom, end_date=end_date_custom)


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


def upgrade_password(user_id, password, table='operators', column='password'):
    """把老 SHA-256 密码升级成 PBKDF2（登录成功时透明调用）。"""
    ensure_init()
    if table not in ('operators', 'customers'):
        raise ValueError('非法表名')
    if column not in ('password', 'login_password'):
        raise ValueError('非法列名')
    with get_db() as conn:
        conn.execute(f"UPDATE {table} SET {column}=? WHERE id=?",
                     (hash_password(password), int(user_id)))
