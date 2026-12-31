"""CLI entrypoint: ``python -m services.oast_gateway`` (or ``python -m oast_gateway`` in the image).

Reads configuration from the environment, refuses to start without
``OAST_GATEWAY_API_KEY`` and serves the app with uvicorn.  Access logging is
disabled on purpose: callback URLs contain capability tokens and targets'
User-Agents/paths should not end up in the service log.
"""

from __future__ import annotations

import os
import sys

from .app import ENV_API_KEY, ENV_PUBLIC_BASE_URL, create_app

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080


def main(argv: list[str] | None = None) -> int:
    """Start the gateway.  Returns a process exit code (0 only when uvicorn returns)."""
    _ = argv
    api_key = os.environ.get(ENV_API_KEY, "").strip()
    if not api_key:
        print(
            f"OAST Gateway: {ENV_API_KEY} is not configured; refusing to start.\n"
            "Set it in the environment (see deploy/oast-gateway/.env.example) and try again.",
            file=sys.stderr,
        )
        return 2

    host = os.environ.get("OAST_GATEWAY_HOST", "").strip() or DEFAULT_HOST
    raw_port = os.environ.get("OAST_GATEWAY_PORT", "").strip() or str(DEFAULT_PORT)
    try:
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        print(
            f"OAST Gateway: OAST_GATEWAY_PORT must be an integer between 1 and 65535, got {raw_port!r}",
            file=sys.stderr,
        )
        return 2
    log_level = os.environ.get("OAST_GATEWAY_LOG_LEVEL", "").strip().lower() or "info"

    if not os.environ.get(ENV_PUBLIC_BASE_URL, "").strip():
        print(
            f"OAST Gateway: WARNING {ENV_PUBLIC_BASE_URL} is not configured; token URLs will be "
            "derived from the request Host header. Use this for local development only.",
            file=sys.stderr,
        )
    try:
        app = create_app()
    except Exception as exc:  # noqa: BLE001 - report config/storage errors without a traceback
        print(f"OAST Gateway: failed to initialize: {exc}", file=sys.stderr)
        return 2

    try:
        import uvicorn

        uvicorn.run(
            app,
            host=host,
            port=port,
            log_level=log_level,
            access_log=False,  # never log callback paths/UA/token values
            proxy_headers=False,  # no reverse-proxy headers are trusted; Host is not used for auth
            server_header=False,
        )
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        return 0
    except Exception as exc:  # noqa: BLE001 - e.g. port in use / TLS misconfig
        print(f"OAST Gateway: server error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
