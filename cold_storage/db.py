"""
冷库系统 SQLite 数据库层
- 替代 JSON 文件存储，解决并发写入数据覆盖问题
- 使用 WAL 模式提升并发读写性能
- 迁移脚本自动将 JSON 数据导入 SQLite
"""
import sqlite3
import threading
import json
import os
import shutil
from datetime import datetime
from pathlib import Path
from contextlib import contextmanager

BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / 'data'
DB_PATH = DATA_DIR / 'cold_storage.db'
_BACKUP_DIR = DATA_DIR / 'backups'
_MIGRATION_LOCK = threading.Lock()


def _db_path():
    """获取数据库文件路径"""
    return str(DB_PATH)


def _get_connection():
    """获取线程局部的数据库连接（保证每个线程只初始化一次）"""
    thread = threading.current_thread()
    if not hasattr(thread, '_db_conn'):
        conn = sqlite3.connect(
            _db_path(),
            timeout=30.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        # WAL 模式：写不阻塞读，并发读写性能更好
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=30000')
        thread._db_conn = conn
    return thread._db_conn


@contextmanager
def get_db(immediate=False):
    """
    数据库上下文管理器。
    每次调用都有独立的事务生命周期，不嵌套。

    immediate=True: 用 BEGIN IMMEDIATE 立即拿写锁。
    2026-10-11 P1-1 修复: 库存"读-改-写"事务(出入库/作废/编辑/恢复库存)
    必须加写锁, 否则 2 个 gunicorn worker 并发时后到者可能基于陈旧库存值
    写回 → 出库记录与库存脱钩。BEGIN IMMEDIATE 让这类事务跨进程串行化,
    后到者等前者提交后重读最新库存。
    """
    conn = _get_connection()
    # 每次都确保在一个干净的事务中
    try:
        # 若已在事务中（嵌套调用），跳过 BEGIN
        if not conn.in_transaction:
            conn.execute('BEGIN IMMEDIATE' if immediate else 'BEGIN')
        yield conn
        if conn.in_transaction:
            conn.execute('COMMIT')
    except Exception:
        if conn.in_transaction:
            try:
                conn.execute('ROLLBACK')
            except Exception:
                pass
        raise


def close_connection():
    """关闭当前线程的数据库连接"""
    if hasattr(threading.current_thread(), '_db_conn'):
        try:
            threading.current_thread()._db_conn.close()
        except Exception:
            pass
        del threading.current_thread()._db_conn


# ============================================================
# Schema 初始化
# ============================================================

def init_schema():
    """初始化数据库表结构（幂等操作）"""
    schema = """
    CREATE TABLE IF NOT EXISTS customers (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        name            TEXT NOT NULL,
        phone           TEXT,
        address         TEXT,
        remark          TEXT,
        login_account   TEXT,
        login_password  TEXT,
        created_at      TEXT NOT NULL,
        updated_at      TEXT
    );

    CREATE TABLE IF NOT EXISTS operators (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        username   TEXT NOT NULL UNIQUE,
        password   TEXT NOT NULL,
        name       TEXT NOT NULL,
        role       TEXT NOT NULL DEFAULT 'operator',
        created_at TEXT NOT NULL,
        updated_at TEXT,
        last_login TEXT,
        is_active  INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS products (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        name         TEXT NOT NULL,
        spec         TEXT,
        unit         TEXT,
        customer_id  INTEGER,
        created_at   TEXT NOT NULL,
        FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS fee_rules (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        name         TEXT NOT NULL,
        storage_type TEXT,
        fee_type     TEXT NOT NULL,
        fee_period   TEXT,
        unit_price   REAL DEFAULT 0,
        min_unit     TEXT,
        min_charge   REAL DEFAULT 0,
        free_days    INTEGER DEFAULT 0,
        price_per_unit REAL DEFAULT 0,
        created_at   TEXT NOT NULL,
        updated_at   TEXT,
        is_active    INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS stock_in (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_id     INTEGER NOT NULL,
        customer_name   TEXT,
        product_id      INTEGER,
        product_name    TEXT NOT NULL,
        product_spec    TEXT,
        product_unit    TEXT DEFAULT '件',
        quantity        REAL NOT NULL DEFAULT 0,
        weight          REAL DEFAULT 0,
        pallet_count    INTEGER DEFAULT 0,
        warehouse_area  TEXT NOT NULL,
        warehouse_room  TEXT,
        batch           TEXT,
        in_date         TEXT NOT NULL,
        expiry_date     TEXT,
        fee_type        TEXT,
        fee_price       REAL DEFAULT 0,
        remark          TEXT,
        operator_id     INTEGER,
        created_at      TEXT NOT NULL,
        updated_at      TEXT,
        production_date TEXT,
        FOREIGN KEY (customer_id) REFERENCES customers(id),
        FOREIGN KEY (operator_id) REFERENCES operators(id)
    );

    CREATE TABLE IF NOT EXISTS stock_out (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        stock_in_id     INTEGER,
        customer_id     INTEGER NOT NULL,
        customer_name   TEXT,
        product_name    TEXT NOT NULL,
        product_spec    TEXT,
        product_unit    TEXT DEFAULT '件',
        quantity        REAL NOT NULL DEFAULT 0,
        weight          REAL DEFAULT 0,
        pallet_count    INTEGER DEFAULT 0,
        warehouse_area  TEXT NOT NULL,
        warehouse_room  TEXT,
        batch           TEXT,
        out_date        TEXT NOT NULL,
        in_date         TEXT,
        fee_type        TEXT,
        fee_price       REAL DEFAULT 0,
        remark          TEXT,
        operator_id     INTEGER,
        created_at      TEXT NOT NULL,
        updated_at      TEXT,
        FOREIGN KEY (customer_id) REFERENCES customers(id),
        FOREIGN KEY (operator_id) REFERENCES operators(id),
        FOREIGN KEY (stock_in_id) REFERENCES stock_in(id)
    );

    CREATE TABLE IF NOT EXISTS inventory (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_id     INTEGER NOT NULL,
        customer_name   TEXT,
        product_id      INTEGER,
        product_name    TEXT NOT NULL,
        product_spec    TEXT,
        product_unit    TEXT DEFAULT '件',
        weight          REAL DEFAULT 0,
        warehouse_area  TEXT NOT NULL,
        warehouse_room  TEXT,
        batch           TEXT,
        quantity        REAL NOT NULL DEFAULT 0,
        pallet_count    INTEGER DEFAULT 0,
        in_date         TEXT,
        expiry_date     TEXT,
        fee_type        TEXT,
        fee_price       REAL DEFAULT 0,
        created_at      TEXT NOT NULL,
        updated_at      TEXT,
        production_date TEXT,
        UNIQUE(customer_id, product_name, warehouse_area, warehouse_room, batch),
        FOREIGN KEY (customer_id) REFERENCES customers(id)
    );

    CREATE TABLE IF NOT EXISTS operation_logs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        operator_id INTEGER,
        username    TEXT,
        action      TEXT NOT NULL,
        detail      TEXT,
        ip          TEXT,
        created_at  TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS backup_records (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        filename     TEXT NOT NULL,
        size_bytes   INTEGER,
        record_count INTEGER,
        created_at   TEXT NOT NULL,
        note         TEXT
    );

    CREATE TABLE IF NOT EXISTS system_config (
        key         TEXT PRIMARY KEY,
        value       TEXT,
        updated_at  TEXT
    );

    -- 索引（加速查询）
    CREATE INDEX IF NOT EXISTS idx_stock_in_customer ON stock_in(customer_id);
    CREATE INDEX IF NOT EXISTS idx_stock_in_date ON stock_in(in_date);
    CREATE INDEX IF NOT EXISTS idx_stock_out_customer ON stock_out(customer_id);
    CREATE INDEX IF NOT EXISTS idx_stock_out_date ON stock_out(out_date);
    CREATE INDEX IF NOT EXISTS idx_inventory_customer ON inventory(customer_id);
    CREATE INDEX IF NOT EXISTS idx_inventory_area ON inventory(warehouse_area);
    CREATE INDEX IF NOT EXISTS idx_logs_operator ON operation_logs(operator_id);
    CREATE INDEX IF NOT EXISTS idx_logs_date ON operation_logs(created_at);

    -- 计费单价档位 (2026-09-16): 入库/编辑表单的"单价"下拉由本表驱动, 不再写死在页面 JS。
    -- 用户可在「计费规则」页维护档位。
    CREATE TABLE IF NOT EXISTS fee_price_options (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        fee_type    TEXT NOT NULL,
        price       REAL NOT NULL,
        sort        INTEGER DEFAULT 0,
        is_active   INTEGER NOT NULL DEFAULT 1,
        created_at  TEXT NOT NULL,
        UNIQUE(fee_type, price)
    );
    CREATE INDEX IF NOT EXISTS idx_fee_price_type ON fee_price_options(fee_type, is_active);
    """
    with get_db() as conn:
        conn.executescript(schema)
        _seed_fee_price_options(conn)
        _ensure_columns(conn)


def _ensure_columns(conn):
    """幂等补列 (SQLite 不支持 ADD COLUMN IF NOT EXISTS)。

    2026-09-16: stock_in / stock_out 增加"作废"(软删除)四列 —— 单据不再物理删除,
    改为打标记留痕, 以保住入库/出库的完整台账。
    """
    for table, col, decl in (
        ('stock_in',  'is_void',     'INTEGER DEFAULT 0'),
        ('stock_in',  'voided_at',   'TEXT'),
        ('stock_in',  'voided_by',   'TEXT'),
        ('stock_in',  'void_reason', 'TEXT'),
        ('stock_out', 'is_void',     'INTEGER DEFAULT 0'),
        ('stock_out', 'voided_at',   'TEXT'),
        ('stock_out', 'voided_by',   'TEXT'),
        ('stock_out', 'void_reason', 'TEXT'),
    ):
        cols = {r[1] for r in conn.execute('PRAGMA table_info(%s)' % table)}
        if col in cols:
            continue
        try:
            conn.execute('ALTER TABLE %s ADD COLUMN %s %s' % (table, col, decl))
        except Exception:
            # gunicorn 多 worker 并发时, 另一进程可能已加好该列
            # (duplicate column name) —— 这是正常的, 不能让它把 ensure_init 打断。
            pass


# 用户规定好的初始档位 (仅在表为空时灌入一次; 之后用户增删改不会被覆盖)
DEFAULT_FEE_PRICE_OPTIONS = {
    '按重量（元/千克/天）': [round(0.0010 + 0.0001 * i, 4) for i in range(21)],   # 0.0010 ~ 0.0030
    '按托盘（元/托盘/天）': [round(1.0 + 0.1 * i, 1) for i in range(21)],        # 1.0 ~ 3.0
}


def _seed_fee_price_options(conn):
    """首次初始化时灌入默认单价档位 (表非空则不动, 尊重用户维护结果)"""
    try:
        n = conn.execute('SELECT COUNT(*) FROM fee_price_options').fetchone()[0]
        if n:
            return
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        rows = []
        for ft, prices in DEFAULT_FEE_PRICE_OPTIONS.items():
            for i, pr in enumerate(prices):
                rows.append((ft, pr, i, 1, now))
        conn.executemany(
            'INSERT OR IGNORE INTO fee_price_options (fee_type, price, sort, is_active, created_at)'
            ' VALUES (?,?,?,?,?)', rows)
        print(f'✅ 已初始化计费单价档位 {len(rows)} 条')
    except Exception as e:
        print('⚠️ 初始化计费单价档位失败:', e)


# ============================================================
# 迁移工具
# ============================================================

def migrate_json_to_sqlite():
    """
    将现有 JSON 数据迁移到 SQLite（幂等操作）。
    已迁移过的数据不会重复导入。
    """
    with _MIGRATION_LOCK:
        # 读取 JSON 数据
        def load_json(name):
            path = DATA_DIR / f'{name}.json'
            if path.exists():
                try:
                    with open(path, 'r', encoding='utf-8') as f:
                        return json.load(f)
                except Exception:
                    return []
            return []

        # 检查是否已迁移（operators 表已有数据且有时间戳）
        try:
            conn_check = sqlite3.connect(str(DB_PATH), timeout=5)
            conn_check.row_factory = sqlite3.Row
            c = conn_check.execute(
                "SELECT COUNT(*) as cnt FROM customers"
            ).fetchone()
            already = c['cnt'] > 0
            conn_check.close()
            if already:
                print("✅ SQLite 数据库已有数据，跳过迁移")
                return
        except Exception:
            pass

        init_schema()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        def _id_list(items):
            return {item.get('id') for item in items if item.get('id') is not None}

        # 加载所有 JSON
        customers   = load_json('customers')
        operators   = load_json('operators')
        products    = load_json('products')
        fee_rules   = load_json('fee_rules')
        stock_in    = load_json('stock_in')
        stock_out   = load_json('stock_out')
        inventory   = load_json('inventory')

        # 外键映射：customer old_id → new_id
        cust_old_new = {}
        for old_id, c in enumerate(customers, 1):
            cust_old_new[old_id] = c.get('id', old_id)

        with get_db() as conn:
            # 客户
            for c in customers:
                conn.execute("""
                    INSERT OR IGNORE INTO customers (id, name, phone, address, remark,
                        login_account, login_password, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    c.get('id'), c.get('name', ''), c.get('phone', ''),
                    c.get('address', ''), c.get('remark', ''),
                    c.get('login_account', ''), c.get('login_password', ''),
                    c.get('created_at', now)
                ))

            # 操作员
            for o in operators:
                conn.execute("""
                    INSERT OR IGNORE INTO operators (id, username, password, name, role,
                        created_at, is_active)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    o.get('id'), o.get('username', ''), o.get('password', ''),
                    o.get('name', ''), o.get('role', 'operator'),
                    o.get('created_at', now), 1
                ))

            # 货品
            for p in products:
                conn.execute("""
                    INSERT OR IGNORE INTO products (id, name, spec, unit, customer_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    p.get('id'), p.get('name', ''), p.get('spec', ''),
                    p.get('unit', ''), p.get('customer_id'), now
                ))

            # 计费规则
            for r in fee_rules:
                conn.execute("""
                    INSERT OR IGNORE INTO fee_rules (id, name, storage_type, fee_type,
                        fee_period, unit_price, min_unit, min_charge, free_days,
                        price_per_unit, created_at, is_active)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    r.get('id'), r.get('name', ''), r.get('storage_type', ''),
                    r.get('fee_type', ''), r.get('fee_period', ''),
                    float(r.get('unit_price', 0) or 0),
                    r.get('min_unit', ''),
                    float(r.get('min_charge', 0) or 0),
                    int(r.get('free_days', 0) or 0),
                    float(r.get('price_per_unit', 0) or 0),
                    r.get('created_at', now), 1
                ))

            # 入库记录
            for s in stock_in:
                conn.execute("""
                    INSERT OR IGNORE INTO stock_in (id, customer_id, customer_name,
                        product_name, product_spec, product_unit, quantity, weight,
                        pallet_count, warehouse_area, warehouse_room, batch,
                        in_date, expiry_date, fee_type, fee_price, remark, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    s.get('id'), s.get('customer_id'), s.get('customer_name', ''),
                    s.get('product_name', ''), s.get('product_spec', ''),
                    s.get('product_unit', '件'),
                    float(s.get('quantity', 0) or 0),
                    float(s.get('weight', 0) or 0),
                    int(s.get('pallet_count', 0) or 0),
                    s.get('warehouse_area', ''), s.get('warehouse_room', ''),
                    s.get('batch', ''), s.get('in_date', now[:10]),
                    s.get('expiry_date', ''), s.get('fee_type', ''),
                    float(s.get('fee_price', 0) or 0),
                    s.get('remark', ''), s.get('created_at', now)
                ))

            # 出库记录
            for s in stock_out:
                conn.execute("""
                    INSERT OR IGNORE INTO stock_out (id, stock_in_id, customer_id,
                        customer_name, product_name, product_spec, product_unit,
                        quantity, warehouse_area, warehouse_room, batch,
                        out_date, fee_type, fee_price, remark, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    s.get('id'), s.get('stock_in_id'), s.get('customer_id'),
                    s.get('customer_name', ''), s.get('product_name', ''),
                    s.get('product_spec', ''), s.get('product_unit', '件'),
                    float(s.get('quantity', 0) or 0),
                    s.get('warehouse_area', ''), s.get('warehouse_room', ''),
                    s.get('batch', ''), s.get('out_date', now[:10]),
                    s.get('fee_type', ''), float(s.get('fee_price', 0) or 0),
                    s.get('remark', ''), s.get('created_at', now)
                ))

            # 库存
            for i in inventory:
                conn.execute("""
                    INSERT OR IGNORE INTO inventory (id, customer_id, customer_name,
                        product_name, product_spec, product_unit, weight,
                        warehouse_area, warehouse_room, batch, quantity,
                        pallet_count, in_date, expiry_date, fee_type, fee_price, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    i.get('id'), i.get('customer_id'), i.get('customer_name', ''),
                    i.get('product_name', ''), i.get('product_spec', ''),
                    i.get('product_unit', '件'),
                    float(i.get('weight', 0) or 0),
                    i.get('warehouse_area', ''), i.get('warehouse_room', ''),
                    i.get('batch', ''),
                    float(i.get('quantity', 0) or 0),
                    int(i.get('pallet_count', 0) or 0),
                    i.get('in_date', ''), i.get('expiry_date', ''),
                    i.get('fee_type', ''), float(i.get('fee_price', 0) or 0),
                    i.get('created_at', now)
                ))

        print(f"✅ JSON → SQLite 迁移完成: "
              f"客户{len(customers)}条, 操作员{len(operators)}条, "
              f"入库{len(stock_in)}条, 出库{len(stock_out)}条, "
              f"库存{len(inventory)}条, 计费规则{len(fee_rules)}条")

        # 备份原始 JSON（迁移完成后改名，不删除）
        for fn in ['customers', 'operators', 'products', 'fee_rules', 'stock_in', 'stock_out', 'inventory']:
            path = DATA_DIR / f'{fn}.json'
            if path.exists():
                bak = DATA_DIR / f'{fn}.json.migrated'
                shutil.copy2(path, bak)


def backup_to_json():
    """将 SQLite 数据导出为 JSON 备份（用于跨版本迁移）"""
    def _rows(name, conn):
        return [dict(row) for row in conn.execute(f'SELECT * FROM {name}').fetchall()]

    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    now = datetime.now().strftime('%Y-%m-%d_%H%M%S')
    bak_dir = _BACKUP_DIR / f'json_export_{now}'
    bak_dir.mkdir(exist_ok=True)

    for table in ['customers', 'operators', 'products', 'fee_rules',
                  'stock_in', 'stock_out', 'inventory']:
        rows = _rows(table, conn)
        path = bak_dir / f'{table}.json'
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(rows, f, ensure_ascii=False, indent=2)

    conn.close()
    return str(bak_dir)


# ============================================================
# 数据库健康检查
# ============================================================

def db_health_check() -> dict:
    """返回数据库健康状态"""
    try:
        conn = sqlite3.connect(str(DB_PATH), timeout=5)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # 表计数
        tables = ['customers', 'operators', 'fee_rules', 'stock_in', 'stock_out', 'inventory']
        counts = {}
        for t in tables:
            c = cur.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]
            counts[t] = c

        # WAL 检查点
        cur.execute('PRAGMA journal_mode')
        mode = cur.fetchone()[0]

        # 外键是否启用
        cur.execute('PRAGMA foreign_keys')
        fk = cur.fetchone()[0]

        conn.close()
        return {
            'ok': True,
            'journal_mode': mode,
            'foreign_keys': fk == 1,
            'counts': counts,
            'db_size_mb': round(DB_PATH.stat().st_size / 1024 / 1024, 2),
        }
    except Exception as e:
        return {'ok': False, 'error': str(e)}


# ============================================================
# 清除连接（用于重启时）
# ============================================================

def reset_connections():
    """重置所有线程的数据库连接（重启时调用）"""
    close_connection()
