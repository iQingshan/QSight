"""QSight 入口：``python -m qsight --host 127.0.0.1 --port 8787``。"""

from __future__ import annotations

import argparse
import logging

import uvicorn

from qsight import __version__
from qsight.config import get_settings


def main() -> None:
    ap = argparse.ArgumentParser(prog="qsight", description="QSight — LangGraph 驱动的自主安全测试平台")
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--reload", action="store_true")
    ap.add_argument("--version", action="version", version=f"qsight {__version__}")
    args = ap.parse_args()

    s = get_settings()
    logging.basicConfig(level=getattr(logging, s.log_level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run("qsight.api.app:app", host=args.host or s.host, port=args.port or s.port,
                reload=args.reload, log_level=s.log_level.lower())


if __name__ == "__main__":
    main()
