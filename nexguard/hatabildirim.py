"""İsteğe bağlı hata bildirimi (Sentry). NEXGUARD_SENTRY_DSN verilmedikçe kapalıdır.

Panel IP, parola denemesi ve sunucu ayrıntısı görür. Bu yüzden SDK'nın hazırladığı olay
temizlenmez; yerine yalnız izin verilen alanlardan yeni bir olay kurulur. SDK ileride yeni
bir alan eklerse o da kendiliğinden dışarıda kalır.
"""
import os
import sys
from pathlib import Path

from . import __version__

ENV = "NEXGUARD_SENTRY_DSN"
PACKAGE_DIR = Path(__file__).resolve().parent

# İlk engel: SDK bunları hiç toplamasın. Asıl güvence minimal_event.
NOTHING = {
    "user_info": False,
    "cookies": {"mode": "off"},
    "http_headers": {"request": {"mode": "off"}},
    "http_bodies": [],
    "url_query_params": {"mode": "off"},
    "database_query_data": False,
    "stack_frame_variables": False,
    "frame_context_lines": 0,
}


def _frame(frame: dict) -> dict:
    """Paketin kendi dosyalarında göreli yol, dışarıdakilerde yalnız dosya adı (ev yolu sızmasın)."""
    path = Path(frame.get("abs_path") or frame.get("filename") or "?")
    try:
        name, own = f"nexguard/{path.relative_to(PACKAGE_DIR)}", True
    except ValueError:
        name, own = path.name, False
    return {"filename": name, "function": frame.get("function"),
            "lineno": frame.get("lineno"), "in_app": own}


def minimal_event(event: dict, _hint: dict | None = None) -> dict | None:
    """Hata türü ve satırları dışında her şeyi atar. Hata mesajı da atılır: içinde IP ya da yol olabilir."""
    values = []
    for exc in (event.get("exception") or {}).get("values") or []:
        frames = (exc.get("stacktrace") or {}).get("frames") or []
        values.append({"type": exc.get("type"), "module": exc.get("module"),
                       "stacktrace": {"frames": [_frame(f) for f in frames]}})
    if not values:
        return None
    out = {k: event[k] for k in ("event_id", "timestamp", "platform", "level") if k in event}
    out["release"] = f"nexguard@{__version__}"
    out["exception"] = {"values": values}
    return out


def start(dsn: str | None = None, transport=None) -> bool:
    """Bildirimi açar; açıldıysa True. Hatalı ayar paneli durdurmaz, yalnız uyarı yazar."""
    dsn = (os.environ.get(ENV, "") if dsn is None else dsn).strip()
    if not dsn:
        return False
    try:
        import sentry_sdk
        from sentry_sdk.integrations.excepthook import ExcepthookIntegration
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.starlette import StarletteIntegration
        from sentry_sdk.integrations.threading import ThreadingIntegration
        from sentry_sdk.utils import BadDsn
    except ImportError:
        print(f"{ENV} ayarlı ama sentry-sdk kurulu değil; hata bildirimi kapalı.", file=sys.stderr)
        return False
    try:
        sentry_sdk.init(
            dsn=dsn,
            release=f"nexguard@{__version__}",
            before_send=minimal_event,
            default_integrations=False,
            auto_enabling_integrations=False,
            integrations=[StarletteIntegration(), FastApiIntegration(),
                          ThreadingIntegration(), ExcepthookIntegration()],
            data_collection=NOTHING,
            max_request_body_size="never",
            max_breadcrumbs=0,
            auto_session_tracking=False,
            send_client_reports=False,
            server_name="",
            **({"transport": transport} if transport else {}),
        )
    except BadDsn:
        print(f"{ENV} geçerli bir DSN değil; hata bildirimi kapalı.", file=sys.stderr)
        return False
    return True
