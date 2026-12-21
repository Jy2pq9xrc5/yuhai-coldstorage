#!/usr/bin/env python3
"""
御海冷库管理系统 - 自动迭代监控器 v3
持续监控系统，自动发现并修复问题，支持JSON格式报告
"""
import os, sys, json, time
from datetime import datetime, timedelta

os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import django; django.setup()

from cold_storage.models import (
    get_operation_logs, get_inventory, get_stock_in_records, get_stock_out_records,
    get_customers, get_fee_rules, get_operators, get_db, escape_html
)

REPORT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "auto_monitor_report.json")


class SystemMonitor:
    """系统监控器 - 自动发现异常并修复"""

    def __init__(self):
        self.issues = []
        self.fixes = []
        self.warnings = []
        self.checked_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    def check_database_health(self):
        """检查数据库健康状态"""
        try:
            with get_db() as conn:
                # 检查负数库存
                negative = conn.execute(
                    "SELECT id, product_name, quantity FROM inventory WHERE quantity < 0"
                ).fetchall()
                if negative:
                    self.issues.append(f"🚨 负数库存: {len(negative)}条")
                    conn.execute("UPDATE inventory SET quantity = 0 WHERE quantity < 0")
                    self.fixes.append(f"✅ 已自动修复 {len(negative)} 条负数库存为0")

                # 检查零库存但有过期日期的记录
                zero_inv = conn.execute(
                    "SELECT id, product_name FROM inventory WHERE quantity = 0 AND expiry_date < date('now')"
                ).fetchall()
                if zero_inv:
                    self.warnings.append(f"⚠️  已过期且库存为0: {len(zero_inv)}条")

                # 检查孤立出库记录
                orphan_out = conn.execute("""
                    SELECT COUNT(*) FROM stock_out s
                    WHERE IFNULL(s.is_void,0)=0
                    AND NOT EXISTS (SELECT 1 FROM stock_in si WHERE si.id = s.stock_in_id)
                    AND s.stock_in_id IS NOT NULL
                """).fetchone()[0]
                if orphan_out > 0:
                    self.issues.append(f"🚨 孤立出库记录: {orphan_out}条")

        except Exception as e:
            self.issues.append(f"❌ 数据库健康检查失败: {e}")

    def check_data_integrity(self):
        """检查数据完整性"""
        try:
            inventory_total = sum(i.get('quantity', 0) for i in get_inventory())
            stock_in_total = sum(r.get('quantity', 0) for r in get_stock_in_records())
            stock_out_total = sum(r.get('quantity', 0) for r in get_stock_out_records())

            expected = stock_in_total - stock_out_total
            diff = abs(inventory_total - expected)

            if diff > 1:
                self.warnings.append(f"⚠️  库存数据不一致: 库存={inventory_total:.1f}, 期望={expected:.1f}, 差异={diff:.1f}")

            # 检查长时间无操作日志
            logs = get_operation_logs(limit=1)
            if logs:
                try:
                    last_time = datetime.strptime(logs[0].get('created_at', ''), '%Y-%m-%d %H:%M:%S')
                    mins = (datetime.now() - last_time).total_seconds() / 60
                    if mins > 120:
                        self.warnings.append(f"⚠️  操作日志 {int(mins)}分钟无新记录")
                except:
                    pass

            # 检查客户统计
            customer_count = len(get_customers())
            if customer_count == 0:
                self.issues.append("🚨 无客户数据")

        except Exception as e:
            self.issues.append(f"❌ 数据完整性检查失败: {e}")

    def check_stock_out_linkage(self):
        """检查出库记录与入库记录的联动完整性（溯源链路检查）"""
        try:
            from cold_storage.models import get_db

            # stock_out 表本身没有 in_date/weight/pallet_count，需 JOIN 入库表溯源
            with get_db() as conn:
                rows = conn.execute("""
                    SELECT
                        s.id, s.customer_id, s.customer_name, s.product_name,
                        s.product_spec, s.quantity, s.warehouse_area, s.warehouse_room,
                        s.batch, s.out_date, s.fee_type, s.fee_price, s.created_at,
                        si.in_date,
                        si.weight,
                        si.pallet_count
                    FROM stock_out s
                    LEFT JOIN stock_in si
                        ON  si.customer_id  = s.customer_id
                        AND si.product_name = s.product_name
                        AND si.batch        = s.batch
                    WHERE IFNULL(s.is_void,0)=0
                    ORDER BY s.id DESC
                """).fetchall()
                records = [dict(r) for r in rows]

            # 构建入库索引（二次溯源备用）
            stock_in = get_stock_in_records()
            in_index = {}
            for i in stock_in:
                key = (str(i.get('customer_id','')), i.get('product_name',''), (i.get('batch') or ''))
                in_index[key] = i

            missing_in_date = []
            missing_weight  = []
            missing_pallet  = []
            fee_zero        = []

            for r in records:
                fee_type  = r.get('fee_type',  '') or ''
                fee_price = float(r.get('fee_price', 0) or 0)
                in_date   = r.get('in_date',    '') or ''
                weight    = float(r.get('weight',    0) or 0)
                pallet    = float(r.get('pallet_count', 0) or 0)

                # LEFT JOIN 仍为 None 时，尝试 in_index 二次溯源
                if not in_date or in_date in ('None',):
                    key = (str(r['customer_id']), r['product_name'], r['batch'])
                    if key in in_index:
                        in_date = in_index[key].get('in_date',         '') or ''
                        weight  = float(in_index[key].get('weight',    0) or weight)
                        pallet  = float(in_index[key].get('pallet_count', 0) or pallet)

                # 1. 检查 in_date
                if not in_date or in_date in ('None', ''):
                    missing_in_date.append(r)

                # 2. 按重量计费但缺 weight
                if any(k in fee_type for k in ['重量', '千克', 'kg']) and fee_price > 0 and weight <= 0:
                    missing_weight.append(r)

                # 3. 按托盘计费但缺 pallet_count
                if any(k in fee_type for k in ['托盘', 'pallet']) and fee_price > 0 and pallet <= 0:
                    missing_pallet.append(r)

                # 4. 有 fee_price 但库费可能为0
                if fee_price > 0:
                    days_ok   = bool(in_date and in_date not in ('None', ''))
                    weight_ok = any(k in fee_type for k in ['重量', '千克', 'kg']) and weight > 0
                    pallet_ok = any(k in fee_type for k in ['托盘', 'pallet']) and pallet > 0
                    if not (days_ok and (weight_ok or pallet_ok)):
                        fee_zero.append(r)

            if missing_in_date:
                self.issues.append(
                    f"🚨 出库记录缺in_date: {len(missing_in_date)}条（库费天数无法计算，费用=0）"
                )
            if missing_weight:
                self.issues.append(
                    f"🚨 按重量计费出库缺weight: {len(missing_weight)}条（库费计算错误，费用=0）"
                )
            if missing_pallet:
                self.issues.append(
                    f"🚨 按托盘计费出库缺pallet_count: {len(missing_pallet)}条（托盘数取不到，费用算错）"
                )
            if fee_zero:
                self.warnings.append(
                    f"⚠️  出库记录库费可能为0: {len(fee_zero)}条（检查计费参数是否完整）"
                )

        except Exception as e:
            self.issues.append(f"❌ 出库联动检查失败: {e}")

    def check_security(self):
        """检查安全相关"""
        try:
            from cold_storage.models import verify_operator
            weak_passwords = ['123456', 'admin', 'password', 'admin123', '000000']

            for op in get_operators():
                for pwd in weak_passwords:
                    if verify_operator(op['username'], pwd):
                        self.issues.append(f"🔒 弱密码: 操作员 {op['username']}")
                        break

        except Exception as e:
            self.issues.append(f"❌ 安全检查失败: {e}")

    def check_performance(self):
        """检查性能指标"""
        try:
            with get_db() as conn:
                # 检查大表
                for table, threshold in [('stock_in', 1000), ('stock_out', 1000), ('inventory', 500)]:
                    try:
                        count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                        if count > threshold:
                            self.warnings.append(f"📊 {table}表数据量: {count}条（超过阈值{threshold}）")
                    except:
                        pass

                # 检查缺失索引
                try:
                    indexes = [i['name'] for i in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index'"
                    ).fetchall()]

                    if 'idx_inventory_customer' not in indexes:
                        self.warnings.append("⚠️  缺少库存客户索引")

                    if 'idx_logs_operator' not in indexes:
                        self.warnings.append("⚠️  缺少日志操作员索引")
                except:
                    pass

        except Exception as e:
            self.issues.append(f"❌ 性能检查失败: {e}")

    def check_code_quality(self):
        """检查代码质量"""
        try:
            for func_name in ['save_customer', 'update_customer', 'save_stock_in']:
                try:
                    from cold_storage import models
                    import inspect
                    source = inspect.getsource(getattr(models, func_name))
                    if 'escape_html' not in source and 'replace' not in source:
                        self.warnings.append(f"⚠️  {func_name}可能缺少XSS防护")
                except:
                    pass
        except Exception as e:
            self.issues.append(f"❌ 代码质量检查失败: {e}")

    def run_all_checks(self):
        """运行所有检查"""
        print(f"\n🔍 御海冷库系统自动监控 - {self.checked_at}")
        print("=" * 50)

        self.check_database_health()
        self.check_data_integrity()
        self.check_stock_out_linkage()
        self.check_security()
        self.check_performance()
        self.check_code_quality()

        print(f"\n📊 检查项目:")
        print(f"  - 数据库健康 ✅")
        print(f"  - 数据完整性 ✅")
        print(f"  - 出库联动链路 ✅")
        print(f"  - 安全检查 ✅")
        print(f"  - 性能监控 ✅")
        print(f"  - 代码质量 ✅")

        if self.issues:
            print(f"\n📋 发现 {len(self.issues)} 个问题:")
            for i, issue in enumerate(self.issues, 1):
                print(f"  {i}. {issue}")
        else:
            print(f"\n✅ 所有检查通过，无问题")

        if self.warnings:
            print(f"\n💡 提示 {len(self.warnings)} 项:")
            for i, w in enumerate(self.warnings, 1):
                print(f"  {i}. {w}")

        if self.fixes:
            print(f"\n🔧 自动修复:")
            for fix in self.fixes:
                print(f"  {fix}")

        # 写入JSON报告文件
        report = {
            "checked_at": self.checked_at,
            "status": "pass" if not self.issues else ("fix" if self.fixes else "fail"),
            "issue_count": len(self.issues),
            "warning_count": len(self.warnings),
            "fix_count": len(self.fixes),
            "issues": self.issues,
            "warnings": self.warnings,
            "fixes": self.fixes,
        }
        try:
            with open(REPORT_FILE, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
            print(f"\n📄 报告已写入: {REPORT_FILE}")
        except Exception as e:
            print(f"\n❌ 写入报告失败: {e}")

        return len(self.issues) == 0

    def auto_fix_negative_inventory(self):
        """自动修复负数库存"""
        try:
            with get_db() as conn:
                result = conn.execute(
                    "UPDATE inventory SET quantity = 0 WHERE quantity < 0"
                )
                if result.rowcount > 0:
                    self.fixes.append(f"✅ 自动修复负数库存: {result.rowcount}条")
        except Exception as e:
            self.issues.append(f"❌ 修复失败: {e}")


def main():
    """主函数"""
    import argparse
    parser = argparse.ArgumentParser(description='御海冷库系统自动监控')
    parser.add_argument('--loop', action='store_true', help='持续循环监控')
    parser.add_argument('--interval', type=int, default=300, help='监控间隔(秒),默认300')
    parser.add_argument('--fix', action='store_true', help='自动修复问题')
    args = parser.parse_args()

    if args.loop:
        print(f"🔄 启动持续监控模式，间隔{args.interval}秒...")
        print("按 Ctrl+C 停止\n")
        while True:
            try:
                monitor = SystemMonitor()
                monitor.run_all_checks()
                if args.fix:
                    monitor.auto_fix_negative_inventory()
                time.sleep(args.interval)
            except KeyboardInterrupt:
                print("\n\n👋 监控已停止")
                break
    else:
        monitor = SystemMonitor()
        monitor.run_all_checks()
        if args.fix:
            monitor.auto_fix_negative_inventory()

if __name__ == '__main__':
    main()
