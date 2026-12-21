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
# 桌面 App 走 HTTP，Secure=False；生产 HTTPS 环境设为 True
# 局域网 HTTP 环境：SameSite 必须为 Lax（None 要求 Secure=True，HTTP 无法满足）
# HTTPS 生产环境：可改为 None + Secure=True
_is_debug = os.environ.get('DJANGO_DEBUG', 'true').lower() in ('true', '1', 'yes')
SESSION_COOKIE_SECURE = not _is_debug  # HTTP 下必须 False
SESSION_COOKIE_HTTPONLY = True   # 禁止 JavaScript 读取 Session Cookie
SESSION_COOKIE_SAMESITE = 'Lax' if _is_debug else 'None'  # HTTP→Lax, HTTPS→None
CSRF_COOKIE_SAMESITE = 'Lax' if _is_debug else 'None'

# 2026-09-18: CSRF 密钥改存 session(不再依赖 csrftoken cookie)。
# 原因: 生产 HTTP 下 csrftoken cookie SameSite=None 无 Secure, iOS ITP 拦截 →
# 列表页 JS 作废(fetch)拿不到 token → 403 全拒(9/17 起 11 次作废全 403)。
# session 方案下密钥随登录会话走, 配合 ?sid= 恢复, iOS/微信也能过 CSRF 校验。
CSRF_USE_SESSIONS = True
X_FRAME_OPTIONS = 'DENY'          # 禁止被 iframe 嵌入
SECURE_CONTENT_TYPE_NOSNIFF = True  # 防止 MIME 类型 sniffing
