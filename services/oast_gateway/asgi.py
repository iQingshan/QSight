"""ASGI entrypoint for a plain uvicorn deployment.

From the repository root::

    uvicorn services.oast_gateway.asgi:app --host 127.0.0.1 --port 8080 --no-access-log

Inside the container the package is installed as top-level ``oast_gateway``::

    uvicorn oast_gateway.asgi:app --host 0.0.0.0 --port 8080 --no-access-log

The app is created at import time from environment variables.  Without
``OAST_GATEWAY_API_KEY`` the lifespan handler raises at server startup (the app
still refuses management API calls with 503).
"""

from .app import create_app

app = create_app()
