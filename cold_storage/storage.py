"""
冷库系统数据存储层 - JSON文件存储 + 请求级缓存
"""
import json
import hashlib
import os
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from . import models

DATA_DIR = Path(__file__).parent.parent / 'data'
DATA_DIR.mkdir(exist_ok=True)

# 密码哈希盐值（生产环境请通过环境变量设置）
_PASSWORD_SALT = os.environ.get('PASSWORD_HASH_SALT', 'yuhai-cold-storage-salt-2026')


def hash_password(password: str) -> str:
    """对密码进行 SHA-256 哈希（加盐），返回 hex 字符串"""
    return hashlib.sha256(f"{_PASSWORD_SALT}{password}".encode('utf-8')).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    """验证密码是否匹配（兼容新旧格式）"""
    if not password or not hashed:
        return False
    # 新格式：已知哈希，直接比对
    if len(hashed) == 64:  # SHA-256 hex length
        return hash_password(password) == hashed
    # 旧格式：明文密码（首次验证时自动升级为哈希）
    return False


def upgrade_password(operators: list, idx: int, new_password: str = None) -> list:
    """将明文密码升级为哈希格式"""
    operators[idx]['password'] = hash_password(new_password or operators[idx].get('password', ''))
    return operators

# ==================== 请求级缓存 ====================
# 每个请求内同一文件只读一次，写操作后自动失效，无脏读风险
_cache = threading.local()


def _get_cache():
    if not hasattr(_cache, 'data'):
        _cache.data = {}
    return _cache.data


def load_json_file(filename):
    """加载JSON文件（请求级缓存）"""
    cache = _get_cache()
    if filename in cache:
        return cache[filename]
    filepath = DATA_DIR / filename
    if not filepath.exists():
        return []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        cache[filename] = data
        return data
    except Exception:
        return []


def save_json_file(filename, data):
    """保存JSON文件（写后自动清除缓存）"""
    filepath = DATA_DIR / filename
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    _get_cache().pop(filename, None)


# ==================== 常量定义 ====================
WAREHOUSE_STRUCTURE = {
    'A': [f'A{i}' for i in range(1, 10)],
    'B': [f'B{i}' for i in range(1, 9)],
    'C': [f'C{i}' for i in range(1, 7)],
    'D': ['D1'],
}

FEE_TYPES = ['按重量（元/千克/天）', '按托盘（元/托盘/天）']
FEE_PERIODS = ['入库当日计费/出库当日也计费', '入库当日计费/出库当日不计费', '入库当日不计费/出库当日计费', '按自然日全量计费']


# ==================== 客户管理 ====================
def get_customers():
    """从SQLite数据库获取客户列表"""
    from . import models
    try:
        with models.get_db() as db:
            rows = db.execute('''
                SELECT id, name, phone, address, remark, login_account, 
                       login_password, created_at, updated_at
                FROM customers ORDER BY id
            ''').fetchall()
            columns = [desc[0] for desc in db.execute('SELECT * FROM customers LIMIT 0').description]
            return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        print(f"Error loading customers from db: {e}")
        return []


def get_customer_by_id(customer_id):
    customers = get_customers()
    try:
        cid = int(customer_id)
    except Exception:
        return None
    for c in customers:
        try:
            if int(c.get('id', 0)) == cid:
                return c
        except Exception:
            continue
    return None


def save_customer(customer_data):
    customers = get_customers()
    if customers:
        max_id = max((c.get('id', 0) for c in customers if isinstance(c.get('id'), int)), default=0)
        new_id = max_id + 1
    else:
        new_id = 1
    customer_data['id'] = new_id
    customer_data['created_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    # 客户密码哈希
    raw_pwd = customer_data.get('login_password', '')
    if raw_pwd:
        customer_data['login_password'] = hash_password(raw_pwd)
    customers.append(customer_data)
    save_json_file('customers.json', customers)
    return customer_data


def update_customer(customer_id, customer_data):
    customers = get_customers()
    cid = int(customer_id)
    for i, c in enumerate(customers):
        try:
            if int(c.get('id', 0)) == cid:
                # 如果传入了新密码，则哈希；否则保留原密码
                raw_pwd = customer_data.get('login_password', '')
                if raw_pwd:
                    # 只有密码位数不是 64 位 SHA-256 哈希时（说明是用户输入的明文）才哈希
                    # 否则说明是占位提示文字或无效值，直接丢弃，保持原密码
                    if len(raw_pwd) != 64:
                        customer_data['login_password'] = hash_password(raw_pwd)
                    else:
                        customer_data['login_password'] = c.get('login_password', '')
                else:
                    # 没有传密码，保留原密码（从现有数据取）
                    customer_data['login_password'] = c.get('login_password', '')
                customers[i].update(customer_data)
                save_json_file('customers.json', customers)
                return
        except Exception:
            continue
    raise Exception(f"客户ID {customer_id} 不存在")


def delete_customer(customer_id):
    customers = get_customers()
    cid = int(customer_id)
    customers = [c for c in customers if int(c.get('id', 0)) != cid]
    save_json_file('customers.json', customers)


def delete_customer_cascade(customer_id):
    """删除客户及所有关联数据（库存、入库、出库）"""
    cid = int(customer_id)
    delete_customer(cid)
    inventory = get_inventory()
    inventory = [i for i in inventory if i.get('customer_id') != cid]
    save_json_file('inventory.json', inventory)
    stock_in = get_stock_in_records()
    stock_in = [r for r in stock_in if r.get('customer_id') != cid]
    save_json_file('stock_in.json', stock_in)
    stock_out = get_stock_out_records()
    stock_out = [r for r in stock_out if r.get('customer_id') != cid]
    save_json_file('stock_out.json', stock_out)


def verify_customer_password(account, password):
    """验证客户账号密码，账户名大小写不敏感"""
    try:
        with models.get_db() as conn:
            row = conn.execute(
                "SELECT * FROM customers WHERE LOWER(login_account)=LOWER(?)",
                (account,)
            ).fetchone()
            if not row:
                return None
            hashed = row['login_password'] or ''
            # 情况1：64位hex哈希格式，直接比对
            if len(hashed) == 64:
                if hash_password(password) == hashed:
                    return dict(row)
            # 情况2：明文密码
            elif password == hashed:
                return dict(row)
            return None
    except Exception:
        return None


# ==================== 操作员管理 ====================
def get_operators():
    return load_json_file('operators.json')


def get_operator_by_id(operator_id):
    operators = get_operators()
    for o in operators:
        if o.get('id') == operator_id:
            return o
    return None


def save_operator(operator_data):
    operators = get_operators()
    operator_data['id'] = len(operators) + 1
    operator_data['created_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    # 密码哈希
    if operator_data.get('password'):
        operator_data['password'] = hash_password(operator_data['password'])
    operators.append(operator_data)
    save_json_file('operators.json', operators)
    return operator_data


def update_operator(operator_id, operator_data):
    operators = get_operators()
    for i, o in enumerate(operators):
        if o.get('id') == operator_id:
            operator_data['id'] = operator_id
            # 如果传入了新密码，则哈希；否则保留原密码（不传时不修改）
            if operator_data.get('password') and len(operator_data.get('password', '')) != 64:
                operator_data['password'] = hash_password(operator_data['password'])
            operators[i] = operator_data
            save_json_file('operators.json', operators)
            return operator_data
    return None


def delete_operator(operator_id):
    operators = get_operators()
    operators = [o for o in operators if o.get('id') != operator_id]
    save_json_file('operators.json', operators)


def verify_operator(username, password):
    """验证操作员账号密码，账户名大小写不敏感，自动将明文密码升级为哈希"""
    operators = get_operators()
    username_lower = username.lower()
    for i, o in enumerate(operators):
        # 大小写不敏感匹配
        if o.get('username', '').lower() != username_lower:
            continue
        hashed = o.get('password', '')

        # 情况1：已经是哈希格式（64位hex），直接比对
        if len(hashed) == 64:
            if hash_password(password) == hashed:
                return o

        # 情况2：明文格式（旧数据），自动升级为哈希
        elif password == hashed:
            operators[i]['password'] = hash_password(password)
            save_json_file('operators.json', operators)
            return o

    return None


# ==================== 工具函数 ====================
def get_warehouse_areas():
    return list(WAREHOUSE_STRUCTURE.keys())


def get_warehouse_rooms(area):
    return WAREHOUSE_STRUCTURE.get(area, [])


def init_data():
    save_json_file('customers.json', load_json_file('customers.json') or [])
    save_json_file('products.json', load_json_file('products.json') or [])
    save_json_file('stock_in.json', load_json_file('stock_in.json') or [])
    save_json_file('stock_out.json', load_json_file('stock_out.json') or [])
    save_json_file('inventory.json', load_json_file('inventory.json') or [])
    save_json_file('fee_rules.json', load_json_file('fee_rules.json') or [])
    # 确保超级管理员账号存在（密码以哈希形式存储）
    operators = load_json_file('operators.json')
    admin_exists = any(o.get('id') == 1 for o in operators)
    if not admin_exists:
        # 管理员默认密码 admin123，存储时做哈希处理
        admin_entry = {
            'id': 1,
            'username': 'admin',
            'password': hash_password('admin123'),  # 存储哈希而非明文
            'name': '系统管理员',
            'role': 'admin',
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        # 插入到列表开头（避免ID重复）
        if operators:
            operators.insert(0, admin_entry)
        else:
            operators = [admin_entry]
        save_json_file('operators.json', operators)


# ==================== 货品管理 ====================
def get_products():
    return load_json_file('products.json')


def save_product(product_data):
    products = get_products()
    products.append(product_data)
    save_json_file('products.json', products)
    return product_data


# ==================== 入库记录 ====================
def get_stock_in_records():
    """从SQLite数据库获取入库记录"""
    from . import models
    try:
        with models.get_db() as db:
            rows = db.execute('''
                SELECT id, customer_id, customer_name, product_name, product_spec,
                       product_unit, quantity, warehouse_area, warehouse_room, batch,
                       production_date, fee_type, fee_price, remark, operator_id,
                       created_at, updated_at, weight, pallet_count, in_date, product_id,
                       expiry_date, printed
                FROM stock_in ORDER BY id DESC
            ''').fetchall()
            columns = ['id', 'customer_id', 'customer_name', 'product_name', 'product_spec',
                       'product_unit', 'quantity', 'warehouse_area', 'warehouse_room', 'batch',
                       'production_date', 'fee_type', 'fee_price', 'remark', 'operator_id',
                       'created_at', 'updated_at', 'weight', 'pallet_count', 'in_date', 'product_id',
                       'expiry_date', 'printed']
            return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        print(f"Error loading stock_in from db: {e}")
        return []


def save_stock_in(record_data):
    stock_in = get_stock_in_records()
    if stock_in:
        max_id = max((r.get('id', 0) for r in stock_in if r.get('id')), default=0)
        new_id = max_id + 1
    else:
        new_id = 1
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    record_data['id'] = new_id
    record_data['created_at'] = now
    record_data['in_date'] = record_data.get('in_date') or now[:10]
    stock_in.append(record_data)
    save_json_file('stock_in.json', stock_in)
    update_inventory_on_stock_in(record_data)
    return record_data


def update_inventory_on_stock_in(record_data):
    inventory = get_inventory()
    item_batch = record_data.get('batch') or ''
    found = False
    for item in inventory:
        if (str(item.get('customer_id')) == str(record_data.get('customer_id')) and
                item.get('product_name') == record_data.get('product_name') and
                item.get('warehouse_area') == record_data.get('warehouse_area') and
                item.get('warehouse_room') == record_data.get('warehouse_room') and
                (item.get('batch') or '') == item_batch):
            item['quantity'] = float(item.get('quantity', 0)) + float(record_data.get('quantity', 0))
            # 如果有 weight 字段，更新每件重量
            if 'weight' in record_data and record_data.get('weight'):
                item['weight'] = float(record_data.get('weight', 0))
            found = True
            break
    if not found:
        inventory.append({
            'id': len(inventory) + 1,
            'customer_id': record_data.get('customer_id'),
            'customer_name': record_data.get('customer_name'),
            'product_name': record_data.get('product_name'),
            'product_spec': record_data.get('product_spec'),
            'product_unit': record_data.get('product_unit'),
            'weight': float(record_data.get('weight', 0)) if record_data.get('weight') else 0,  # 每件重量
            'warehouse_area': record_data.get('warehouse_area'),
            'warehouse_room': record_data.get('warehouse_room'),
            'batch': item_batch,
            'quantity': float(record_data.get('quantity', 0)),
            'pallet_count': record_data.get('pallet_count', 0),  # 保存托盘数量
            'in_date': record_data.get('in_date') or record_data.get('created_at', '')[:10],
            'production_date': record_data.get('production_date', ''),
            'expiry_date': record_data.get('expiry_date', ''),
            'fee_type': record_data.get('fee_type', ''),
            'fee_price': record_data.get('fee_price', ''),
            'created_at': record_data.get('created_at', '')
        })
    save_json_file('inventory.json', inventory)


def update_stock_in(record_id, updates):
    """更新入库单 + 联动库存"""
    stock_in = get_stock_in_records()
    record = None
    record_idx = -1
    for i, r in enumerate(stock_in):
        if str(r.get('id')) == str(record_id):
            record = r
            record_idx = i
            break
    if not record:
        return None, Exception("记录不存在")
    
    def _float(v, fallback=0.0):
        try:
            s = str(v).strip()
            return float(s) if s else fallback
        except (ValueError, TypeError):
            return fallback

    old_qty = _float(record.get('quantity', 0))
    new_qty = _float(updates.get('quantity', old_qty))
    old_weight = _float(record.get('weight', 0))
    new_weight = _float(updates.get('weight', old_weight))
    old_pallets = _float(record.get('pallet_count', 0))
    new_pallets = _float(updates.get('pallet_count', old_pallets))
    old_area = record.get('warehouse_area', '')
    old_room = record.get('warehouse_room', '')
    new_area = updates.get('warehouse_area', old_area)
    new_room = updates.get('warehouse_room', old_room)
    fee_type = updates.get('fee_type', record.get('fee_type', ''))
    is_pallet = '托盘' in fee_type
    
    stock_in[record_idx].update(updates)
    stock_in[record_idx]['quantity'] = new_qty
    stock_in[record_idx]['weight'] = new_weight
    stock_in[record_idx]['pallet_count'] = new_pallets
    save_json_file('stock_in.json', stock_in)
    
    # 更新库存
    inventory = get_inventory()
    old_item_idx = -1
    new_item_idx = -1
    
    for i, item in enumerate(inventory):
        if (item.get('customer_id') == record.get('customer_id') and
                item.get('product_name') == record.get('product_name')):
            if (item.get('warehouse_area') == old_area and
                    item.get('warehouse_room') == old_room):
                old_item_idx = i
            if (item.get('warehouse_area') == new_area and
                    item.get('warehouse_room') == new_room):
                new_item_idx = i
    
    def _apply_inv_change(inv, idx, delta_qty, delta_pallet):
        if idx < 0:
            return
        if is_pallet:
            inv[idx]['pallet_count'] = _float(inv[idx].get('pallet_count', 0)) + delta_pallet
            if inv[idx]['pallet_count'] <= 0:
                inv.pop(idx)
        else:
            inv[idx]['quantity'] = _float(inv[idx].get('quantity', 0)) + delta_qty
            inv[idx]['weight'] = new_weight
            if inv[idx]['quantity'] <= 0:
                inv.pop(idx)
    
    if old_area != new_area or old_room != new_room:
        _apply_inv_change(inventory, old_item_idx, -old_qty, -old_pallets)
        if old_item_idx >= 0 and new_item_idx > old_item_idx:
            new_item_idx -= 1
        if new_item_idx >= 0:
            inventory[new_item_idx]['pallet_count'] = _float(inventory[new_item_idx].get('pallet_count', 0)) + new_pallets
            inventory[new_item_idx]['quantity'] = _float(inventory[new_item_idx].get('quantity', 0)) + new_qty
            inventory[new_item_idx]['fee_type'] = fee_type
            inventory[new_item_idx]['fee_price'] = updates.get('fee_price', record.get('fee_price', ''))
        else:
            inventory.append({
                'customer_id': record.get('customer_id'),
                'customer_name': record.get('customer_name'),
                'product_name': record.get('product_name'),
                'product_spec': record.get('product_spec', ''),
                'product_unit': record.get('product_unit', '箱'),
                'quantity': new_qty,
                'weight': new_weight,
                'pallet_count': new_pallets,
                'warehouse_area': new_area,
                'warehouse_room': new_room,
                'batch': record.get('batch', ''),
                'in_date': record.get('in_date', ''),
                'production_date': record.get('production_date', ''),
                'expiry_date': record.get('expiry_date', ''),
                'fee_type': fee_type,
                'fee_price': updates.get('fee_price', record.get('fee_price', '')),
            })
    else:
        _apply_inv_change(inventory, old_item_idx, new_qty - old_qty, new_pallets - old_pallets)
        if old_item_idx >= 0:
            inventory[old_item_idx]['fee_type'] = fee_type
            inventory[old_item_idx]['fee_price'] = updates.get('fee_price', record.get('fee_price', ''))
            inventory[old_item_idx]['production_date'] = updates.get('production_date', record.get('production_date', ''))

    save_json_file('inventory.json', inventory)
    return stock_in[record_idx], None


# ==================== 出库记录 ====================
def get_stock_out_records():
    """从SQLite数据库获取出库记录"""
    from . import models
    try:
        with models.get_db() as db:
            rows = db.execute('''
                SELECT id, stock_in_id, customer_id, customer_name, product_name,
                       product_spec, product_unit, quantity, warehouse_area, warehouse_room,
                       batch, out_date, fee_type, fee_price, remark, operator_id,
                       created_at, updated_at, weight, pallet_count, in_date, product_id,
                       printed
                FROM stock_out ORDER BY id DESC
            ''').fetchall()
            columns = ['id', 'stock_in_id', 'customer_id', 'customer_name', 'product_name',
                       'product_spec', 'product_unit', 'quantity', 'warehouse_area', 'warehouse_room',
                       'batch', 'out_date', 'fee_type', 'fee_price', 'remark', 'operator_id',
                       'created_at', 'updated_at', 'weight', 'pallet_count', 'in_date', 'product_id',
                       'printed']
            return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        print(f"Error loading stock_out from db: {e}")
        return []


def save_stock_out(record_data):
    stock_out = get_stock_out_records()
    if stock_out:
        max_id = max((r.get('id', 0) for r in stock_out if r.get('id')), default=0)
        new_id = max_id + 1
    else:
        new_id = 1
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    record_data['id'] = new_id
    record_data['created_at'] = now
    record_data['out_date'] = record_data.get('out_date') or now[:10]
    stock_out.append(record_data)
    save_json_file('stock_out.json', stock_out)
    update_inventory_on_stock_out(record_data)
    return record_data


def update_inventory_on_stock_out(record_data):
    inventory = get_inventory()
    item_batch = record_data.get('batch') or ''
    for item in inventory:
        if (str(item.get('customer_id')) == str(record_data.get('customer_id')) and
                item.get('product_name') == record_data.get('product_name') and
                item.get('warehouse_area') == record_data.get('warehouse_area') and
                item.get('warehouse_room') == record_data.get('warehouse_room') and
                (item.get('batch') or '') == item_batch):
            # 按托盘计费则扣减托盘数，否则扣减数量
            is_pallet = '托盘' in item.get('fee_type', '') or 'pallet' in item.get('fee_type', '').lower()
            record_qty = float(record_data.get('quantity', 0) or 0)
            if is_pallet:
                old_pallets = float(item.get('pallet_count', '') or 0)
                item['pallet_count'] = max(0, old_pallets - record_qty)
            else:
                old_qty = float(item.get('quantity', 0) or 0)
                item['quantity'] = max(0, old_qty - record_qty)
            break
    save_json_file('inventory.json', inventory)


def update_stock_out(record_id, updates):
    """更新出库单 + 联动库存（支持修改客户/货品/批次/数量）"""
    stock_out = get_stock_out_records()
    record = None
    record_idx = -1
    for i, r in enumerate(stock_out):
        if str(r.get('id')) == str(record_id):
            record = r
            record_idx = i
            break
    if not record:
        return None, Exception("记录不存在")

    old_customer_id = str(record.get('customer_id', ''))
    old_product_name = record.get('product_name', '')
    old_warehouse_area = record.get('warehouse_area', '')
    old_warehouse_room = record.get('warehouse_room', '')
    old_batch = record.get('batch', '')
    old_qty = float(record.get('quantity', 0) or 0)

    # 获取新值
    new_customer_id = str(updates.get('customer_id', old_customer_id))
    new_product_name = updates.get('product_name', old_product_name)
    new_warehouse_area = updates.get('warehouse_area', old_warehouse_area)
    new_warehouse_room = updates.get('warehouse_room', old_warehouse_room)
    new_batch = updates.get('batch', old_batch)
    new_qty = float(updates.get('quantity', old_qty) or 0)

    # 判断库存归属是否改变
    same_target = (
        new_customer_id == old_customer_id and
        new_product_name == old_product_name and
        new_warehouse_area == old_warehouse_area and
        new_warehouse_room == old_warehouse_room and
        new_batch == old_batch
    )

    inventory = get_inventory()
    inventory_changed = False

    def _find_inventory_item(inv_list, cust_id, prod, area, room, batch):
        """根据批次精确匹配库存记录"""
        for item in inv_list:
            if (str(item.get('customer_id')) == str(cust_id) and
                    item.get('product_name') == prod and
                    item.get('warehouse_area') == area and
                    item.get('warehouse_room') == room and
                    (item.get('batch') or '') == (batch or '')):
                return item
        return None

    if same_target:
        # 目标相同：只调整数量差
        if old_qty != new_qty:
            item = _find_inventory_item(inventory, old_customer_id, old_product_name, old_warehouse_area, old_warehouse_room, old_batch)
            if item:
                item['quantity'] = float(item.get('quantity', 0) or 0) + old_qty - new_qty
                inventory_changed = True
    else:
        # 目标改变：把旧的加回去，再从新的扣掉
        # 1. 旧记录：数量恢复
        old_item = _find_inventory_item(inventory, old_customer_id, old_product_name, old_warehouse_area, old_warehouse_room, old_batch)
        if old_item:
            old_item['quantity'] = float(old_item.get('quantity', 0) or 0) + old_qty
            inventory_changed = True
        # 2. 新记录：扣掉出库量，同时把新批次的入库日期和计费信息同步过来
        new_item = _find_inventory_item(inventory, new_customer_id, new_product_name, new_warehouse_area, new_warehouse_room, new_batch)
        if new_item:
            new_item['quantity'] = float(new_item.get('quantity', 0) or 0) - new_qty
            inventory_changed = True
            # 切换批次后，同步入库日期和计费信息（用户没传时就用新批次库存里的值）
            if not updates.get('in_date'):
                updates['in_date'] = new_item.get('in_date', '')
            if not updates.get('fee_type'):
                updates['fee_type'] = new_item.get('fee_type', '')
            if not updates.get('fee_price'):
                updates['fee_price'] = new_item.get('fee_price', '')
            if not updates.get('weight'):
                updates['weight'] = new_item.get('weight', 0)
            if not updates.get('pallet_count'):
                updates['pallet_count'] = new_item.get('pallet_count', 0)

    # 更新出库单记录
    stock_out[record_idx].update(updates)
    stock_out[record_idx]['quantity'] = new_qty
    # 确保关键字段同步
    if 'customer_id' in updates:
        stock_out[record_idx]['customer_id'] = new_customer_id
    if 'customer_name' in updates:
        stock_out[record_idx]['customer_name'] = updates['customer_name']
    if 'product_name' in updates:
        stock_out[record_idx]['product_name'] = new_product_name
    if 'warehouse_area' in updates:
        stock_out[record_idx]['warehouse_area'] = new_warehouse_area
    if 'warehouse_room' in updates:
        stock_out[record_idx]['warehouse_room'] = new_warehouse_room
    if 'batch' in updates:
        stock_out[record_idx]['batch'] = new_batch

    save_json_file('stock_out.json', stock_out)
    if inventory_changed:
        save_json_file('inventory.json', inventory)
    return stock_out[record_idx], None


def delete_stock_out_record(record_id):
    """删除出库单 + 恢复库存"""
    stock_out = get_stock_out_records()
    record = None
    record_idx = -1
    for i, r in enumerate(stock_out):
        if str(r.get('id')) == str(record_id):
            record = r
            record_idx = i
            break
    if not record:
        return Exception("记录不存在")
    qty = float(record.get('quantity', 0) or 0)
    inventory = get_inventory()
    for item in inventory:
        if (item.get('customer_id') == record.get('customer_id') and
                item.get('product_name') == record.get('product_name') and
                item.get('warehouse_area') == record.get('warehouse_area') and
                item.get('warehouse_room') == record.get('warehouse_room')):
            item['quantity'] = float(item.get('quantity', 0)) + qty
            break
    save_json_file('inventory.json', inventory)
    stock_out.pop(record_idx)
    save_json_file('stock_out.json', stock_out)
    return None


def delete_stock_in_record(record_id):
    """删除入库单 + 减少库存（数量为0时删除库存记录）"""
    stock_in = get_stock_in_records()
    record = None
    record_idx = -1
    for i, r in enumerate(stock_in):
        if str(r.get('id')) == str(record_id):
            record = r
            record_idx = i
            break
    if not record:
        return Exception("记录不存在")
    qty = float(record.get('quantity', 0) or 0)
    inventory = get_inventory()
    inventory_idx = -1
    for i, item in enumerate(inventory):
        if (item.get('customer_id') == record.get('customer_id') and
                item.get('product_name') == record.get('product_name') and
                item.get('warehouse_area') == record.get('warehouse_area') and
                item.get('warehouse_room') == record.get('warehouse_room') and
                item.get('batch') == record.get('batch')):
            item['quantity'] = float(item.get('quantity', 0)) - qty
            if item['quantity'] <= 0:
                inventory_idx = i  # 标记需要删除
            break
    # 删除数量为0的库存记录
    if inventory_idx >= 0:
        inventory.pop(inventory_idx)
    save_json_file('inventory.json', inventory)
    stock_in.pop(record_idx)
    save_json_file('stock_in.json', stock_in)
    return None


# ==================== 库存管理 ====================
def get_inventory():
    """从SQLite数据库获取库存记录"""
    from . import models
    try:
        with models.get_db() as db:
            rows = db.execute('''
                SELECT id, customer_id, customer_name, product_id, product_name, product_spec,
                       product_unit, quantity, warehouse_area, warehouse_room, batch,
                       production_date, fee_type, fee_price, pallet_count, in_date,
                       created_at, updated_at
                FROM inventory ORDER BY id DESC
            ''').fetchall()
            columns = ['id', 'customer_id', 'customer_name', 'product_id', 'product_name', 'product_spec',
                       'product_unit', 'quantity', 'warehouse_area', 'warehouse_room', 'batch',
                       'production_date', 'fee_type', 'fee_price', 'pallet_count', 'in_date',
                       'created_at', 'updated_at']
            return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        print(f"Error loading inventory from db: {e}")
        return []


# ==================== 计费规则 ====================
def get_fee_rules():
    return load_json_file('fee_rules.json')


def save_fee_rule(fee_rule_data):
    fee_rules = get_fee_rules()
    # 分配自增 id（避免与已有 id 冲突）
    existing_ids = [r.get('id', 0) for r in fee_rules if isinstance(r.get('id'), int)]
    fee_rule_data['id'] = max(existing_ids) + 1 if existing_ids else 1
    fee_rule_data['created_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    fee_rules.append(fee_rule_data)
    save_json_file('fee_rules.json', fee_rules)
    return fee_rule_data


# ==================== 费用计算 ====================
def calculate_storage_fee(customer_id, start_date=None, end_date=None, use_today_limit=True):
    """
    计算指定客户在计费周期内的仓储费用。
    
    参数:
        use_today_limit: 是否限制结束日期为今天(用于实时统计)。账单生成时应设为False。
    
    计费天数 = min(end_date, 今天) - max(start_date, 入库日期)
    计费单位统一为：件（件/个/只等同类单位）、托（托盘）、kg（kg/吨等重量单位）
    """
    import datetime
    today = datetime.date.today()
    
    # 解析期间：默认本月
    if isinstance(start_date, str):
        start_date = datetime.datetime.strptime(start_date, '%Y-%m-%d').date()
    if isinstance(end_date, str):
        end_date = datetime.datetime.strptime(end_date, '%Y-%m-%d').date()
    if end_date is None:
        end_date = today
    if start_date is None:
        start_date = end_date.replace(day=1)
    
    # 有效截止日期 = min(期间结束, 今天)，除非 use_today_limit=False
    if use_today_limit:
        effective_end = min(end_date, today)
    else:
        effective_end = end_date
    
    inventory = get_inventory()
    fee_details = []
    total_fee = 0.0
    
    customer_inventory = [
        item for item in inventory
        if int(item.get('customer_id', 0)) == int(customer_id)
        # 显示所有库存记录（包括数量/托盘数为0的，用于展示空库存状态）
    ]
    
    for item in customer_inventory:
        fee_type = item.get('fee_type', '')
        fee_price = float(item.get('fee_price', 0) or 0)
        quantity = float(item.get('quantity', 0) or 0)
        unit = item.get('product_unit', '').strip()
        pallet_count = float(item.get('pallet_count', 0) or 0)
        in_date_str = item.get('in_date', '')
        
        # 计算实际计费天数
        # 计费起始 = max(期间开始, 入库日期)
        if in_date_str:
            try:
                in_date = datetime.datetime.strptime(in_date_str[:10], '%Y-%m-%d').date()
            except Exception:
                in_date = start_date
        else:
            in_date = start_date
        
        effective_start = max(start_date, in_date)
        
        # 计费天数 = 有效结束 - 有效开始（当天入库当天出库=1天）
        if effective_end >= effective_start:
            days = max(1, (effective_end - effective_start).days)
        else:
            days = 0  # 入库日期在期间之后，不计费
        
        # 跳过不计费的项目
        fee = 0.0
        if days > 0 and fee_price > 0:
            fee_type_lower = fee_type.lower()
            
            # 判断计费方式（按 fee_type 关键字，优先级：托 > 重量 > 件）
            if '托' in fee_type or 'pallet' in fee_type_lower:
                # === 按托盘计费 ===
                # 出库完毕（托数=0 且 件数=0）时不应计费
                if pallet_count <= 0 and quantity <= 0:
                    fee = 0.0
                else:
                    # 费用 = max(1, 托盘数) × 单价 × max(1, 天数) 【不足一天/一托按一天/一托计】
                    base = max(1, pallet_count if pallet_count > 0 else quantity)
                    fee = base * fee_price * max(1, days)
            
            elif '重量' in fee_type or '千克' in fee_type or 'kg' in fee_type_lower:
                # === 按重量计费（新逻辑）===
                # 费用 = 数量 × 每件重量 × 单价 × 天数
                # 示例：100箱 × 10kg/箱 × 0.0015元/kg/天 × 30天 = 45元
                quantity = float(item.get('quantity', 0) or 0)  # 数量（箱/件）
                unit_weight = float(item.get('weight', 0) or 0)  # 每件重量(kg)
                total_weight = quantity * unit_weight  # 总重量 = 数量 × 每件重量
                fee = total_weight * fee_price * max(1, days)
            
            else:
                # === 按件计费（默认）===
                qty = float(item.get('quantity', 0) or 0)
                fee = qty * fee_price * max(1, days)
        
        total_fee += fee
        fee_details.append({
            'product_name': item.get('product_name', ''),
            'product_spec': item.get('product_spec', ''),
            'warehouse_area': item.get('warehouse_area', ''),
            'warehouse_room': item.get('warehouse_room', ''),
            'batch': item.get('batch', ''),
            'quantity': quantity,
            'pallet_count': float(item.get('pallet_count', 0) or 0),
            'weight': float(item.get('weight', 0) or 0),  # 每件重量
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



def generate_statement(customer_id, period='本月', use_today_limit=False):
    """生成对账单（按实际存储天数计费）
    
    参数:
        use_today_limit: 是否限制结束日期为今天。账单生成应为False（使用完整期间）。
    """
    import datetime
    customers = get_customers()
    stock_in = get_stock_in_records()
    stock_out = get_stock_out_records()
    inventory = get_inventory()

    customer = next((c for c in customers if str(c.get('id')) == str(customer_id)), None)
    if not customer:
        return {}

    # 解析期间
    today = datetime.date.today()
    if period == '本月':
        start_date = today.replace(day=1)
        # 本月应计算到月末，而不是今天
        if today.month == 12:
            end_date = today.replace(year=today.year+1, month=1, day=1) - datetime.timedelta(days=1)
        else:
            end_date = today.replace(month=today.month+1, day=1) - datetime.timedelta(days=1)
    elif period == '上月':
        first_this_month = today.replace(day=1)
        end_date = first_this_month - datetime.timedelta(days=1)
        start_date = end_date.replace(day=1)
    elif period == '本季度':
        q = (today.month - 1) // 3
        start_date = today.replace(month=q * 3 + 1, day=1)
        # 本季度应计算到季度末
        quarter_end_month = (q + 1) * 3
        if quarter_end_month > 12:
            end_date = today.replace(year=today.year+1, month=quarter_end_month-12, day=1) - datetime.timedelta(days=1)
        else:
            end_date = today.replace(month=quarter_end_month, day=1) - datetime.timedelta(days=1)
    else:
        start_date = today.replace(day=1)
        end_date = today

    start_str = start_date.strftime('%Y-%m-%d')
    end_str = end_date.strftime('%Y-%m-%d')
    # 账单生成时使用完整期间，不受今天限制
    if use_today_limit:
        effective_end = min(end_date, today)
    else:
        effective_end = end_date

    def parse_dt(s):
        try:
            return datetime.datetime.strptime(s[:10], '%Y-%m-%d')
        except Exception:
            return None

    # 筛选期间内入库/出库记录
    in_records = [r for r in stock_in
                  if str(r.get('customer_id')) == str(customer_id)
                  and parse_dt(r.get('created_at', ''))
                  and start_str <= r.get('created_at', '')[:10] <= end_str]
    out_records = [r for r in stock_out
                   if str(r.get('customer_id')) == str(customer_id)
                   and parse_dt(r.get('created_at', ''))
                   and start_str <= r.get('created_at', '')[:10] <= end_str]

    total_in = sum(float(r.get('quantity', 0) or 0) for r in in_records)
    total_out = sum(float(r.get('quantity', 0) or 0) for r in out_records)

    # === 核心：按实际存储天数计算当前库存的仓储费 ===
    total_storage_fee = 0.0
    fee_details = []
    
    current_inventory = [i for i in inventory
                          if str(i.get('customer_id')) == str(customer_id)
                          and float(i.get('quantity', 0)) > 0]

    for item in current_inventory:
        fee_type = item.get('fee_type', '')
        fee_price = float(item.get('fee_price', 0) or 0)
        quantity = float(item.get('quantity', 0) or 0)
        unit = item.get('product_unit', '').strip()
        pallet_count = float(item.get('pallet_count', 0) or 0)
        in_date_str = item.get('in_date', '')

        # 实际计费起始 = max(期间开始, 入库日期)
        if in_date_str:
            try:
                in_date = datetime.datetime.strptime(in_date_str[:10], '%Y-%m-%d').date()
            except Exception:
                in_date = start_date
        else:
            in_date = start_date

        effective_start = max(start_date, in_date)

        # 计费天数
        if effective_end >= effective_start:
            days = max(1, (effective_end - effective_start).days)
        else:
            days = 0

        fee = 0.0
        if days > 0 and fee_price > 0:
            fee_type_lower = fee_type.lower()
            
            if '托' in fee_type or 'pallet' in fee_type_lower:
                base = max(1, pallet_count if pallet_count > 0 else quantity)
                fee = base * fee_price * max(1, days)
            elif '重量' in fee_type or '吨' in fee_type or 'kg' in fee_type_lower:
                if 'kg' in fee_type_lower or '千克' in fee_type:
                    # 按重量(kg)计费：总重量 = 数量 × 每件重量
                    weight = item.get('weight', 0) or 0
                    total_weight = quantity * weight
                    fee = total_weight * fee_price * max(1, days)
                else:
                    # fee_price 是 元/吨/天，需要统一转为吨
                    weight = item.get('weight', 0) or 0
                    total_weight = quantity * weight  # 转为kg
                    if unit in ('kg', '千克'):
                        base = total_weight * 0.001  # kg → 吨
                    elif unit == '吨':
                        base = total_weight
                    else:
                        base = total_weight * 0.001  # 件/个/袋... 假设 1件=1kg → 吨
                    fee = base * fee_price * max(1, days)
            else:
                fee = quantity * fee_price * max(1, days)

        total_storage_fee += fee
        if fee > 0:
            # 计算估算月费（每日费用 × 30天）
            daily_fee = 0
            if '重量' in fee_type or 'kg' in fee_type_lower or '千克' in fee_type:
                weight = item.get('weight', 0) or 0
                daily_fee = quantity * weight * fee_price
            elif '托' in fee_type or 'pallet' in fee_type_lower:
                base = max(1, pallet_count if pallet_count > 0 else quantity)
                daily_fee = base * fee_price
            else:
                daily_fee = quantity * fee_price
            monthly_estimate = round(daily_fee * 30, 2)
            
            fee_details.append({
                'product_name': item.get('product_name', ''),
                'quantity': quantity,
                'pallet_count': pallet_count,  # 添加托盘数
                'unit': unit,
                'fee_type': fee_type,
                'fee_price': fee_price,
                'in_date': in_date_str[:10] if in_date_str else '',
                'days': days,
                'fee': round(fee, 2),
                'monthly_estimate': monthly_estimate,
            })

    # === 计算出库费用（每条记录的库费 + 合计） ===
    def _calc_out_fee(record):
        fee_type = str(record.get('fee_type', '') or '')
        fee_price = float(record.get('fee_price', 0) or 0)
        if not fee_price:
            return 0.0
        quantity = float(record.get('quantity', 0) or 0)
        pallet_count = float(record.get('pallet_count', 0) or 0)
        in_date_str = record.get('in_date', '') or ''
        out_date_str = record.get('out_date', '') or ''
        days = 1
        if in_date_str and out_date_str:
            try:
                d1 = datetime.datetime.strptime(in_date_str[:10], '%Y-%m-%d').date()
                d2 = datetime.datetime.strptime(out_date_str[:10], '%Y-%m-%d').date()
                days = max(1, (d2 - d1).days)
            except Exception:
                pass
        if '托盘' in fee_type or 'pallet' in fee_type.lower():
            base = max(1, pallet_count if pallet_count > 0 else quantity)
            return round(base * fee_price * max(1, days), 2)
        elif '重量' in fee_type or '千克' in fee_type or 'kg' in fee_type.lower():
            weight = float(record.get('weight', 0) or 0)
            return round(quantity * weight * fee_price * max(1, days), 2)
        else:
            return round(quantity * fee_price * max(1, days), 2)

    # 给每条出库记录补充 in_date 溯源，并计算 storage_fee
    total_out_fee = 0.0
    in_index = {(str(i.get('customer_id','')), i.get('product_name',''), (i.get('batch') or '')): i for i in stock_in}
    processed_out_records = []
    for r in out_records:
        # 溯源缺失的字段（in_date、weight、fee_type、fee_price、pallet_count）
        key = (str(r.get('customer_id','')), r.get('product_name',''), (r.get('batch') or ''))
        if key in in_index:
            src = in_index[key]
            # 只有当出库记录缺少这些字段时才从入库记录溯源
            if not r.get('in_date') or r.get('in_date') in ('None', ''):
                r['in_date'] = src.get('in_date', '')
            if not r.get('weight') or r.get('weight') == 0:
                r['weight'] = src.get('weight', 0)
            if not r.get('fee_type') or r.get('fee_type') in ('None', ''):
                r['fee_type'] = src.get('fee_type', '')
            if not r.get('fee_price') or r.get('fee_price') == 0:
                r['fee_price'] = src.get('fee_price', 0)
            if not r.get('pallet_count') or r.get('pallet_count') == 0:
                r['pallet_count'] = src.get('pallet_count', 0)
        r['storage_fee'] = _calc_out_fee(r)
        total_out_fee += r['storage_fee']
        processed_out_records.append(r)

    # 生成出库费用明细（供模板展示）
    out_fee_details = []
    for r in processed_out_records:
        if r.get('storage_fee', 0) > 0:
            out_fee_details.append({
                'product_name': r.get('product_name', ''),
                'quantity': r.get('quantity', 0),
                'unit': r.get('product_unit', ''),
                'fee_type': r.get('fee_type', ''),
                'fee_price': r.get('fee_price', 0),
                'pallet_count': r.get('pallet_count', 0),
                'weight': r.get('weight', 0),
                'out_date': r.get('out_date', '')[:10] if r.get('out_date') else '',
                'days': max(1, (datetime.datetime.strptime(r.get('out_date', '')[:10], '%Y-%m-%d').date() - datetime.datetime.strptime(r.get('in_date', '')[:10], '%Y-%m-%d').date()).days) if (r.get('out_date') and r.get('in_date') and r.get('in_date') not in ('None', '')) else 1,
                'fee': round(r.get('storage_fee', 0), 2),
            })

    total_fee = round(total_storage_fee + total_out_fee, 2)
    total_storage_fee = round(total_storage_fee, 2)

    return {
        'customer': customer,
        'period': period,
        'start_date': start_str,
        'end_date': end_str,
        'total_in': total_in,
        'total_out': total_out,
        'current_inventory_count': len(current_inventory),
        'total_storage_fee': total_storage_fee,
        'total_out_fee': round(total_out_fee, 2),
        'total_fee': total_fee,
        'fee_details': fee_details,
        'in_records': sorted(in_records, key=lambda x: x.get('created_at', '')),
        'out_records': sorted(processed_out_records, key=lambda x: x.get('created_at', '')),
        'out_fee_details': out_fee_details,
        'current_inventory': current_inventory,
    }



# ==================== 登录防暴力破解 ====================
# 内存存储：{ (ip, account): [timestamp1, timestamp2, ...] }
_login_fail_lock = threading.Lock()
_login_fail_cache = {}   # 内存，进程重启后自动清零
_LOCKOUT_DURATION = 900  # 锁定时间（秒）= 15分钟
_MAX_ATTEMPTS = 5        # 最大失败次数


def check_login_rate_limit(ip: str, account: str) -> tuple:
    """
    检查登录是否被锁定。
    返回 (allowed, seconds_remaining, attempts_left)
    - allowed: bool，是否允许登录
    - seconds_remaining: int，距解锁剩余秒数（0表示未锁定）
    - attempts_left: int，剩余尝试次数
    """
    key = (ip.strip(), account.strip().lower())
    now = time.time()
    cutoff = now - _LOCKOUT_DURATION

    with _login_fail_lock:
        # 清理过期记录
        if key in _login_fail_cache:
            _login_fail_cache[key] = [t for t in _login_fail_cache[key] if t > cutoff]
            if not _login_fail_cache[key]:
                del _login_fail_cache[key]

        if key not in _login_fail_cache:
            return True, 0, _MAX_ATTEMPTS

        attempts = _login_fail_cache[key]
        # 被锁定
        oldest = min(attempts)
        remaining = int(_LOCKOUT_DURATION - (now - oldest))
        if remaining > 0:
            return False, remaining, 0

        # 记录已过期，未锁定
        return True, 0, max(0, _MAX_ATTEMPTS - len(attempts))


def record_login_failure(ip: str, account: str) -> int:
    """
    记录一次登录失败。返回当前剩余尝试次数。
    """
    key = (ip.strip(), account.strip().lower())
    now = time.time()

    with _login_fail_lock:
        if key not in _login_fail_cache:
            _login_fail_cache[key] = []
        _login_fail_cache[key].append(now)
        return max(0, _MAX_ATTEMPTS - len(_login_fail_cache[key]))


def clear_login_failures(ip: str, account: str):
    """登录成功后清除失败记录"""
    key = (ip.strip(), account.strip().lower())
    with _login_fail_lock:
        _login_fail_cache.pop(key, None)
