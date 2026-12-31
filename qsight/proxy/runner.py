"""记录代理生命周期：mitmproxy 可用则启动，否则降级。"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from qsight.config import Settings
from qsight.proxy.recorder import build_addon

log = logging.getLogger("qsight.proxy")


class ProxyRunner:
    def __init__(self, settings: Settings, store: Any, *, task_id: str = "") -> None:
        self.settings = settings
        self.store = store
        self.task_id = task_id
        self._master: Any = None
        self._task: asyncio.Task | None = None
        self.port = settings.proxy_port

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> str | None:
        if not self.settings.proxy_enabled:
            return None
        addon = build_addon(self.store, self.task_id)
        if addon is None:
            log.warning("mitmproxy 未安装，代理留痕降级为工具内留痕")
            return None
        try:
            from mitmproxy import options as moptions
            from mitmproxy.tools.dump import DumpMaster

            opts = moptions.Options(listen_host="127.0.0.1", listen_port=self.port,
                                    confdir=str(self.settings.data_dir / "mitm"),
                                    ssl_insecure=False)
            self._master = DumpMaster(opts, with_termlog=False, with_dumper=False)
            self._master.addons.add(addon)
            self._task = asyncio.create_task(self._master.run())
            await asyncio.sleep(0.3)
            log.info("mitmproxy listening on %s", self.url)
            return self.url
        except Exception as e:  # pragma: no cover - 依赖外部环境
            log.warning("代理启动失败：%s", e)
            self._master = None
            return None

    async def stop(self) -> None:
        if self._master is not None:
            with contextlib.suppress(Exception):
                self._master.shutdown()
            self._master = None
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            self._task = None
