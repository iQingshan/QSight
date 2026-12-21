"""比赛适配：题目拉取、结果提交、批量对比。

导入本包即完成"平台能力注册"（docs/124 §2.6）：`core/flags.py` 只认
`FlagSubmitter` 协议，具体平台在这里注册自己。
"""

from qsight.bench.tsecbench import TSecBenchSubmitter, _register  # noqa: F401

__all__ = ["TSecBenchSubmitter"]
