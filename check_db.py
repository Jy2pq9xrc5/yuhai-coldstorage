import sys
sys.path.insert(0, '.')
from cold_storage.models import ensure_init, get_customers, get_inventory

ensure_init()
customers = get_customers()
inventory = get_inventory()

print('--- Customers ---')
for c in customers:
    print('  id: {}, name: {}'.format(c.get('id'), c.get('name')))

print('')
print('--- Inventory (customer_id type check) ---')
for inv in inventory[:5]:
    cid = inv.get('customer_id')
    print('  customer_id: {}, type: {}, product: {}'.format(cid, type(cid).__name__, inv.get('product_name')))