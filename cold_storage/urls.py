from django.urls import path
from . import views
from . import system_views

urlpatterns = [
    path('', views.login_page, name='index'),  # 根路径重定向到登录页
    path('home/', views.index, name='home'),  # 首页
    
    # 客户管理
    path('customers/', views.customer_list, name='customer_list'),
    path('customers/add/', views.customer_add, name='customer_add'),
    path('customers/<int:customer_id>/edit/', views.customer_edit, name='customer_edit'),
    path('customers/<int:customer_id>/delete/', views.customer_delete, name='customer_delete'),
    
    # 入库管理
    path('stock-in/', views.stock_in_list, name='stock_in_list'),
    path('stock-in/add/', views.stock_in_add, name='stock_in_add'),
    
    # 出库管理
    path('stock-out/', views.stock_out_list, name='stock_out_list'),
    path('stock-out/add/', views.stock_out_add, name='stock_out_add'),
    
    # 库存管理
    path('inventory/', views.inventory_list, name='inventory_list'),
    path('products/', views.product_list, name='product_list'),
    path('expiry-warning/', views.expiry_warning, name='expiry_warning'),
    
    # 计费规则
    path('fee-rules/', views.fee_rule_list, name='fee_rule_list'),
    path('fee-rules/add/', views.fee_rule_add, name='fee_rule_add'),
    path('fee-rules/price-options/add/', views.fee_price_option_add, name='fee_price_option_add'),
    path('fee-rules/price-options/<int:option_id>/toggle/', views.fee_price_option_toggle, name='fee_price_option_toggle'),
    
    # 费用统计
    path('fee-statistics/', views.fee_statistics, name='fee_statistics'),
    path('statement/<int:customer_id>/', views.generate_statement, name='generate_statement'),
    path('statement/<int:customer_id>/print/', views.print_statement, name='print_statement'),
    
    # 操作员管理
    path('operators/', views.operator_list, name='operator_list'),
    path('operators/add/', views.operator_add, name='operator_add'),
    path('operators/<int:operator_id>/edit/', views.operator_edit, name='operator_edit'),
    path('operators/<int:operator_id>/delete/', views.operator_delete, name='operator_delete'),
    path('login/', views.login_page, name='login'),
    path('logout/', views.logout, name='logout'),
    
    # API
    path('api/areas/<str:area>/rooms/', views.api_get_rooms, name='api_get_rooms'),
    path('api/products/', views.api_get_products, name='api_get_products'),
    path('api/customers/<int:customer_id>/inventory/', views.api_get_customer_inventory, name='api_get_customer_inventory'),
    
    # 客户自助查询portal
    path('portal/login/', views.portal_login, name='portal_login'),
    path('portal/logout/', views.portal_logout, name='portal_logout'),
    path('portal/', views.portal_index, name='portal_index'),
    path('portal/inventory/', views.portal_inventory, name='portal_inventory'),
    path('portal/stock-in/', views.portal_stock_in, name='portal_stock_in'),
    path('portal/stock-out/', views.portal_stock_out, name='portal_stock_out'),
    path('portal/fee/', views.portal_fee, name='portal_fee'),
    path('portal/statement/', views.portal_statement, name='portal_statement'),
    path('portal/expiry/', views.portal_expiry, name='portal_expiry'),
    
    # 打印功能
    path('stock-in/<int:record_id>/print/', views.print_stock_in, name='print_stock_in'),
    path('stock-in/print-selected/', views.print_selected_in, name='print_selected_in'),
    path('stock-out/<int:record_id>/print/', views.print_stock_out, name='print_stock_out'),
    path('inventory/<int:record_id>/print/', views.print_inventory, name='print_inventory'),
    path('stock-out/print-selected/', views.print_selected_out, name='print_selected_out'),
    
    # Excel导出功能
    path('stock-in/<int:record_id>/export/', views.export_stock_in_excel, name='export_stock_in'),
    path('stock-out/<int:record_id>/export/', views.export_stock_out_excel, name='export_stock_out'),
    
    # 编辑和删除功能
    path('stock-in/<int:record_id>/edit/', views.edit_stock_in, name='edit_stock_in'),
    path('stock-in/<int:record_id>/delete/', views.delete_stock_in, name='delete_stock_in'),
    path('stock-out/<int:record_id>/edit/', views.edit_stock_out, name='edit_stock_out'),
    path('stock-out/<int:record_id>/delete/', views.delete_stock_out, name='delete_stock_out'),
    
    # 系统管理 - 数据归档、操作日志、自动备份
    path('system/status/', system_views.system_status, name='system_status'),
    path('system/logs/', system_views.operation_logs, name='operation_logs'),
    path('system/backups/', system_views.backup_list, name='backup_list'),
    path('system/archives/', system_views.archive_list, name='archive_list'),
    
    # 系统管理API
    path('api/system/status/', system_views.api_system_status, name='api_system_status'),
    path('api/system/logs/', system_views.api_operation_logs, name='api_operation_logs'),
    path('api/system/logs/delete/', system_views.api_delete_logs, name='api_delete_logs'),
    path('api/system/backup/', system_views.api_create_backup, name='api_create_backup'),
    path('api/system/backup/<str:backup_name>/restore/', system_views.api_restore_backup, name='api_restore_backup'),
    path('api/system/backup/<str:backup_name>/delete/', system_views.api_delete_backup, name='api_delete_backup'),
    path('api/system/backup/export/', system_views.api_export_backup, name='api_export_backup'),
    path('api/system/backup/export-all/', system_views.api_export_all_backups, name='api_export_all_backups'),
    path('api/system/backup/import/', system_views.api_import_backup, name='api_import_backup'),
    path('api/system/archive/', system_views.api_archive_data, name='api_archive_data'),
    path('api/system/archive/<str:archive_filename>/restore/', system_views.api_restore_archive, name='api_restore_archive'),
    path('api/system/maintenance/', system_views.api_run_maintenance, name='api_run_maintenance'),
]