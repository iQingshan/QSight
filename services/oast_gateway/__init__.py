"""Standalone OAST (out-of-band callback) gateway for QSight.

Run locally::

    python -m services.oast_gateway

or with uvicorn::

    uvicorn services.oast_gateway.asgi:app --host 127.0.0.1 --port 8080 --no-access-log

Deployment (Docker + Caddy) lives in ``deploy/oast-gateway/``.
"""

from .app import CALLBACK_METHODS, PIXEL_GIF, PREFLIGHT_MARK, GatewayConfig, create_app
from .store import TOKEN_PREFIX, is_valid_token

__version__ = "0.1.0"

__all__ = [
    "CALLBACK_METHODS",
    "GatewayConfig",
    "PIXEL_GIF",
    "PREFLIGHT_MARK",
    "TOKEN_PREFIX",
    "__version__",
    "create_app",
    "is_valid_token",
]
