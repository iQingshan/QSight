"""Windows 子进程标志（docs/264）：隐藏控制台窗口，避免服务在后台运行时弹 cmd 窗。"""

from __future__ import annotations

import sys

#: CREATE_NO_WINDOW
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
#: BELOW_NORMAL_PRIORITY_CLASS
BELOW_NORMAL = 0x00004000 if sys.platform == "win32" else 0
NO_WINDOW_BELOW_NORMAL = NO_WINDOW | BELOW_NORMAL
