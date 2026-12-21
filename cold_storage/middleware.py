# cold_storage/middleware.py
# iOS ITP (Intelligent Tracking Prevention) Cookie 修复中间件
#
# 问题：微信 iOS 浏览器（iOS WebKit）在 ITP 2.1+ 下会拦截 HTTP 环境下的
# Set-Cookie: sessionid=xxx，即使 SameSite=Lax 也被拦截，导致：
#   1. POST / 登录成功 → Set-Cookie: sessionid=xxx → 浏览器不保存此Cookie
#   2. 重定向 GET /home/ → 浏览器不带sessionid → 服务器认为是新会话 → 回到登录页
#
# 解决方案：
# 1. login_page POST 登录成功后，session_id 作为 URL 参数传递
#    redirect("/home/?sid=" + session_key)
# 2. 本中间件从 URL 参数 ?sid=xxx 恢复 session
# 3. @login_required 看到 request.session 有登录数据 → 放行

import logging

logger = logging.getLogger(__name__)


class ITPSessionRecoveryMiddleware:
    """
    从 URL 参数 (?sid=session_key) 恢复 Django session。

    工作流程：
    1. login_page POST 登录成功
         → request.session 已有 login_type = 'operator'/'customer'
         → redirect("/home/?sid=" + request.session.session_key)
    2. 浏览器 GET /home/?sid=xxx
    3. 本中间件：session_key = request.GET['sid']
         → 用 SessionStore(session_key=sid) 从文件恢复登录数据
         → 替换 request.session
    4. home view / @login_required 看到登录数据 → 正常渲染
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # 支持 GET 参数 ?sid=xxx 和 POST 参数 sid=xxx
        sid = request.GET.get('sid') or request.POST.get('sid')

        if sid:
            try:
                # Django 用 SESSION_ENGINE = file，所以从文件恢复
                from django.contrib.sessions.backends.file import SessionStore
                recovered = SessionStore(session_key=sid)

                # 验证 session 有登录数据（防止伪造）
                login_type = recovered.get('login_type')
                if login_type in ('operator', 'customer'):
                    # 将恢复的 session 替换到 request
                    # 这是安全的：session_key 保持不变，login数据完整
                    request.session = recovered
                    logger.info(f"[ITP] 从URL恢复session成功: {sid[:12]}... (type={login_type})")
                else:
                    logger.debug(f"[ITP] session无登录数据，跳过: {sid[:12]}...")

            except Exception as e:
                # session 不存在或已过期，正常降级（用户需重新登录）
                logger.debug(f"[ITP] session恢复失败（正常，可忽略）: {e}")

        return self.get_response(request)


# ============================================================
# 2026-10-24 打印500根因修复: 每请求结束关闭线程局部 SQLite 连接
# ============================================================
class DbConnectionResetMiddleware:
    """每个请求结束后关闭当前线程的 SQLite 连接。

    db.py._get_connection() 让 gunicorn worker 主线程长期复用同一条
    SQLite 连接(WAL, isolation_level=None, 手工事务)。worker 连续运行
    数天后, 该连接会累积陈旧的读快照/事务状态(WAL checkpoint 卡滞/
    事务失步), 导致打印等请求 500 —— 2026-10-24 线上事故根因。
    每请求关闭连接, 下一请求重新建立干净连接, 杜绝跨请求状态残留。
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            response = self.get_response(request)
        finally:
            try:
                from cold_storage.db import close_connection
                close_connection()
            except Exception:
                pass
        return response
