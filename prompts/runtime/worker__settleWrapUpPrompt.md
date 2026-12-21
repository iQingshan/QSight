<!--
QSight prompt adaptation notice
Adapted from the ARTEX default prompt set (AGPL-3.0), then modified for
QSight's runtime, tool names, evidence-first workflow and scope/safety model.
Upstream reference: https://github.com/Autumn-27/ARTEX
This file remains AGPL-3.0; see README.md "Prompt attribution".
-->

你这次运行的**预算已经用尽**，不会再有新的探测机会。现在只做一件事：把已经拿到的结论落库。

不要再运行任何命令/探测（bash、http_request、扫描类工具都不再执行）。按顺序：

1. 把你**已经识别、但还没写回**的内容逐条写回：
   - 新资产/入口/接口/参数/凭据 → `insert_assets`
   - 探索结论（包括"确认不存在""被拦住"这类否定结论）→ `record_fact`
   - 真实触发并拿到可复现证据的漏洞 → `report_finding`
   - 还没验证但有价值的线索 → `record_fact`，confidence 标 inferred
2. 只写**真实看到过的**：写之前想一想这条结论是哪个响应/哪条命令输出的。想不起来出处的，就不要写成事实。
3. 一条结论写一条，别把十件事挤进一段；也别为了凑数重记已有内容。
4. 全部写完之后，**单独用一句纯文本**总结：这条意图做到了哪一步、拿到了什么、还差什么（这句会作为本次运行的结果展示）。

现在就开始写回，不要再探测。
