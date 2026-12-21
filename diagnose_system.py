#!/usr/bin/env python3
"""
冷库管理系统 - 全面检测脚本
检测范围：语法、路由、模板、数据库字段、功能页面
"""
import os
import re
import sys
import sqlite3
import requests
from pathlib import Path

BASE_DIR = Path("/Users/t/Desktop/御海冷库管理系统.app/Contents/Resources")
DB_PATH = BASE_DIR / "data" / "cold_storage.db"
VIEWS_PATH = BASE_DIR / "cold_storage" / "views.py"
URLS_PATH = BASE_DIR / "cold_storage" / "urls.py"
TEMPLATES_DIR = BASE_DIR / "templates"

class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    END = '\033[0m'

def log(msg, status="INFO"):
    icons = {"INFO": "ℹ️", "OK": "✅", "WARN": "⚠️", "FAIL": "❌", "SKIP": "➖"}
    color = {"INFO": Colors.BLUE, "OK": Colors.GREEN, "WARN": Colors.YELLOW, "FAIL": Colors.RED, "SKIP": Colors.YELLOW}.get(status, Colors.BLUE)
    print(f"{color}{icons.get(status, '•')}{Colors.END} {msg}")

# ==================== 1. 语法检测 ====================
def check_syntax():
    log("="*50, "INFO")
    log("1️⃣ 语法检测", "INFO")
    log("="*50, "INFO")
    
    errors = []
    for py_file in (BASE_DIR / "cold_storage").glob("*.py"):
        result = os.system(f"python3 -m py_compile {py_file} 2>/dev/null")
        if result != 0:
            errors.append(py_file.name)
            log(f"语法错误: {py_file.name}", "FAIL")
    
    if not errors:
        log("所有Python文件语法正确", "OK")
    return len(errors) == 0

# ==================== 2. 路由检测 ====================
def check_routes():
    log("="*50, "INFO")
    log("2️⃣ 路由检测", "INFO")
    log("="*50, "INFO")
    
    # 读取urls.py
    with open(URLS_PATH, 'r') as f:
        urls_content = f.read()
    
    # 读取views.py
    with open(VIEWS_PATH, 'r') as f:
        views_content = f.read()
    
    # 提取所有路由
    route_pattern = r"path\(['\"]([^'\"]+)['\"],\s*views\.(\w+)"
    routes = re.findall(route_pattern, urls_content)
    
    errors = []
    for route, view_func in routes:
        # 检查视图函数是否存在
        if f"def {view_func}" not in views_content:
            # 检查是否是lambda或类视图
            if f"@login_required" not in views_content and view_func not in views_content:
                errors.append(f"{route} -> {view_func}")
                log(f"路由缺少视图: {route} -> {view_func}", "FAIL")
    
    if not errors:
        log(f"所有{len(routes)}个路由都有对应视图", "OK")
    return len(errors) == 0, len(routes)

# ==================== 3. 模板检测 ====================
def check_templates():
    log("="*50, "INFO")
    log("3️⃣ 模板检测", "INFO")
    log("="*50, "INFO")
    
    # 从urls.py提取需要渲染模板的视图
    with open(URLS_PATH, 'r') as f:
        urls_content = f.read()
    
    with open(VIEWS_PATH, 'r') as f:
        views_content = f.read()
    
    errors = []
    # 找 render(request, 'xxx.html', ...) 调用
    template_pattern = r"render\(request,\s*['\"]([^'\"]+\.html)['\"]"
    templates_used = set(re.findall(template_pattern, views_content))
    
    for template in templates_used:
        template_path = TEMPLATES_DIR / template
        if not template_path.exists():
            errors.append(template)
            log(f"模板不存在: {template}", "FAIL")
    
    if not errors:
        log(f"所有{templates_used}个模板都存在", "OK")
    return len(errors) == 0

# ==================== 4. 数据库字段检测 ====================
def check_db_fields():
    log("="*50, "INFO")
    log("4️⃣ 数据库字段检测", "INFO")
    log("="*50, "INFO")
    
    if not DB_PATH.exists():
        log("数据库文件不存在", "FAIL")
        return False
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # 获取所有表
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [row[0] for row in cursor.fetchall()]
    
    errors = []
    # 检查关键表是否存在
    required_tables = ['customers', 'products', 'stock_in', 'stock_out', 'inventory', 'operators', 'fee_rules']
    for table in required_tables:
        if table not in tables:
            errors.append(f"表不存在: {table}")
            log(f"表不存在: {table}", "FAIL")
    
    # 检查inventory表关键字段
    if 'inventory' in tables:
        cursor.execute("PRAGMA table_info(inventory)")
        columns = {row[1] for row in cursor.fetchall()}
        required_fields = ['customer_id', 'product_name', 'warehouse_area', 'weight', 'quantity', 'in_date', 'fee_type', 'fee_price']
        for field in required_fields:
            if field not in columns:
                errors.append(f"inventory表缺少字段: {field}")
                log(f"inventory表缺少字段: {field}", "FAIL")
    
    conn.close()
    
    if not errors:
        log("数据库字段检查通过", "OK")
    return len(errors) == 0

# ==================== 5. 功能页面检测 ====================
def check_pages():
    log("="*50, "INFO")
    log("5️⃣ 功能页面检测 (HTTP状态码)", "INFO")
    log("="*50, "INFO")
    
    BASE = "http://localhost:8000"
    
    # 先登录获取session
    try:
        s = requests.Session()
        r = s.get(f"{BASE}/login/")
        if r.status_code != 200:
            log("登录页无法访问", "FAIL")
            return False
        
        csrf_match = re.search(r'csrf.*?value="([^"]+)"', r.text)
        if csrf_match:
            csrf = csrf_match.group(1)
            r = s.post(f"{BASE}/login/", data={"account":"admin","password":"admin123","csrfmiddlewaretoken":csrf})
    except Exception as e:
        log(f"登录失败: {e}", "FAIL")
        return False
    
    # 需要检测的关键页面
    pages = [
        ("/", "首页/登录"),
        ("/home/", "管理主页"),
        ("/customers/", "客户管理"),
        ("/stock-in/", "入库管理"),
        ("/stock-out/", "出库管理"),
        ("/inventory/", "库存管理"),
        ("/products/", "货品管理"),
        ("/fee-rules/", "计费规则"),
        ("/operators/", "操作员管理"),
        ("/stock-in/add/", "入库添加"),
        ("/stock-out/add/", "出库添加"),
    ]
    
    # 打印路由
    print_routes = [
        ("/stock-in/1/print/", "入库打印"),
        ("/stock-out/1/print/", "出库打印"),
        ("/inventory/1/print/", "库存打印"),
    ]
    
    errors = []
    all_pages = pages + print_routes
    
    for url, name in all_pages:
        try:
            r = s.get(f"{BASE}{url}", timeout=10)
            status = "OK" if r.status_code == 200 else "FAIL"
            if r.status_code != 200:
                errors.append(f"{name} ({url}): {r.status_code}")
            log(f"{name}: {r.status_code}", "OK" if r.status_code==200 else "FAIL")
        except Exception as e:
            errors.append(f"{name}: {e}")
            log(f"{name}: 访问异常", "FAIL")
    
    return len(errors) == 0, len(all_pages)

# ==================== 6. API检测 ====================
def check_apis():
    log("="*50, "INFO")
    log("6️⃣ API端点检测", "INFO")
    log("="*50, "INFO")
    
    BASE = "http://localhost:8000"
    
    try:
        s = requests.Session()
        r = s.get(f"{BASE}/login/")
        csrf_match = re.search(r'csrf.*?value="([^"]+)"', r.text)
        if csrf_match:
            csrf = csrf_match.group(1)
            s.post(f"{BASE}/login/", data={"account":"admin","password":"admin123","csrfmiddlewaretoken":csrf})
    except:
        pass
    
    apis = [
        ("/api/products/", "货品API"),
        ("/api/areas/A/rooms/", "库区API"),
    ]
    
    errors = []
    for url, name in apis:
        try:
            r = s.get(f"{BASE}{url}", timeout=10)
            if r.status_code == 200:
                log(f"{name}: 200", "OK")
            else:
                errors.append(f"{name}: {r.status_code}")
                log(f"{name}: {r.status_code}", "FAIL")
        except Exception as e:
            errors.append(f"{name}: {e}")
            log(f"{name}: 异常", "FAIL")
    
    return len(errors) == 0

# ==================== 主程序 ====================
def main():
    print(f"\n{Colors.BLUE}🔍 冷库管理系统 - 全面诊断{Colors.END}\n")
    
    results = {}
    
    # 1. 语法
    results['syntax'] = check_syntax()
    
    # 2. 路由
    results['routes'], route_count = check_routes()
    
    # 3. 模板
    results['templates'] = check_templates()
    
    # 4. 数据库
    results['database'] = check_db_fields()
    
    # 5. 页面
    results['pages'], page_count = check_pages()
    
    # 6. API
    results['apis'] = check_apis()
    
    # 汇总
    print(f"\n{Colors.BLUE}{'='*50}{Colors.END}")
    log("📊 检测结果汇总", "INFO")
    print(f"{Colors.BLUE}{'='*50}{Colors.END}")
    
    passed = sum(1 for v in results.values() if v == True or (isinstance(v, tuple) and v[0]))
    total = len(results)
    
    status = "OK" if passed == total else "FAIL"
    log(f"通过: {passed}/{total} 项", status)
    
    if passed == total:
        print(f"\n{Colors.GREEN}🎉 系统全部检测通过！{Colors.END}")
    else:
        print(f"\n{Colors.RED}⚠️  发现 {total - passed} 项问题，需要修复{Colors.END}")
    
    return passed == total

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
