import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# 从环境变量读取密钥，生产环境必须设置
SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', 'django-insecure-cold-storage-2026-local-dev')

# 桌面 App 默认为开发模式（允许局域网访问）
# 生产环境部署时请设置环境变量 DJANGO_DEBUG=False
DEBUG = os.environ.get('DJANGO_DEBUG', 'true').lower() in ('true', '1', 'yes')

# 桌面 App 允许任意 Host（监听 0.0.0.0 会被各类局域网 IP 访问）
# 生产环境请设置环境变量 DJANGO_ALLOWED_HOSTS 为具体域名
ALLOWED_HOSTS = os.environ.get('DJANGO_ALLOWED_HOSTS', '*').split(',')

# 密码哈希 salt（生产环境请通过环境变量设置）
PASSWORD_HASH_SALT = os.environ.get('PASSWORD_HASH_SALT', 'yuhai-cold-storage-salt-2026')

INSTALLED_APPS = [
    'django.contrib.sessions',
    'django.contrib.contenttypes',
    'django.contrib.staticfiles',
    'cold_storage',
]

# ==============================================================================
# 自定义中间件：iOS ITP Cookie 修复
# 当 URL 中有 sid 参数时（POST 登录后的重定向），设置 session cookie
# 这样即使用户的微信浏览器拦截了 Set-Cookie 头，
# JavaScript 也能从 URL 取到 sid 并设置 cookie
# ==============================================================================
class ITPSessionRecoveryMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        sid = request.GET.get('sid')
        if sid:
            # 从 URL 参数恢复 session
            engine = __import__('django.contrib.sessions.backends.db', fromlist=['SessionStore']).SessionStore
            session = engine(sid)
            if session.get('_auth_user_backend') or session.get('login_type'):
                # session 有效，将其复制到当前 request 的 session
                request.session = session
        response = self.get_response(request)
        return response

MIDDLEWARE = [
    'cold_storage.middleware.DbConnectionResetMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'cold_storage.middleware.ITPSessionRecoveryMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
]

# CSRF 白名单：允许这些来源跳过 Referer 检查（兼容 Safari / ITP / 局域网 IP）
CSRF_TRUSTED_ORIGINS = [
    
    'http://localhost',
    'http://127.0.0.1',
    'http://localhost:8000',
    'http://127.0.0.1:8000',
    'https://www.coldstorage-yuhai.com',
    'http://www.coldstorage-yuhai.com',
    'https://coldstorage-yuhai.com',
    'http://coldstorage-yuhai.com',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.template.context_processors.csrf',
            ],
        },
    },
]

STATIC_URL = '/static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'

DATA_DIR = BASE_DIR / 'data'

LANGUAGE_CODE = 'zh-hans'
TIME_ZONE = 'Asia/Shanghai'
USE_I18N = True
USE_TZ = True

DATABASES = {}

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Session 配置
SESSION_ENGINE = 'django.contrib.sessions.backends.file'
SESSION_FILE_PATH = str(BASE_DIR / 'data' / 'sessions')

# Session 过期时间 - 30分钟无操作自动退出
SESSION_COOKIE_AGE = 1800  # 30分钟 = 1800秒
SESSION_SAVE_EVERY_REQUEST = True  # 每次请求刷新过期时间
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

# ========== 安全配置 ==========
# Session Cookie 安全设置
# 2026-10-11 P1-3 修复：生产实际入口是 http://IP 直连 + CF 灵活模式(回源 HTTP)，
# 全程 HTTP。Secure=True 的 cookie 会被浏览器直接拒存 → 一切请求靠 sid 兜底
# （"打印 302"类问题的温床）。改为按是否 HTTPS 服务决定：
#   生产 HTTP 入口 → Secure=False + SameSite=Lax（浏览器正常存 cookie，sid 退为兜底）
#   将来上 HTTPS（CF 改完全模式）→ 设环境变量 DJANGO_HTTPS=true，恢复 Secure=True
# 注意：SameSite=None 必须配 Secure=True，HTTP 下浏览器不接受，故 None 只在 HTTPS 用。
_is_debug = os.environ.get('DJANGO_DEBUG', 'true').lower() in ('true', '1', 'yes')
_is_https = os.environ.get('DJANGO_HTTPS', 'false').lower() in ('true', '1', 'yes')
SESSION_COOKIE_SECURE = _is_https            # HTTP 入口必须 False
SESSION_COOKIE_HTTPONLY = True               # 禁止 JavaScript 读取 Session Cookie
SESSION_COOKIE_SAMESITE = 'None' if _is_https else 'Lax'   # HTTPS→None, HTTP→Lax
CSRF_COOKIE_SAMESITE = 'None' if _is_https else 'Lax'

# 2026-09-18: CSRF 密钥改存 session(不再依赖 csrftoken cookie)。
# 原因: 生产 HTTP 下 csrftoken cookie SameSite=None 无 Secure, iOS ITP 拦截 →
# 列表页 JS 作废(fetch)拿不到 token → 403 全拒(9/17 起 11 次作废全 403)。
# session 方案下密钥随登录会话走, 配合 ?sid= 恢复, iOS/微信也能过 CSRF 校验。
CSRF_USE_SESSIONS = True
X_FRAME_OPTIONS = 'DENY'          # 禁止被 iframe 嵌入
SECURE_CONTENT_TYPE_NOSNIFF = True  # 防止 MIME 类型 sniffing
