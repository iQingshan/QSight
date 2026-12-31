---
name: public-intel
description: 公开漏洞情报、CVE/POC、版本匹配时读取；不是目标事实。
---

# Public Intel（公开情报）

先搜公开情报，再回目标验证；**外部文章/POC 不是目标事实**。

1. `web_search`：产品 + 版本 + CVE + exploit/PoC + 路由/参数线索。
2. `web_fetch`：只取可引用原文；记录 URL、标题、摘录、抓取时间。
3. 用 `intel_pipeline.extract_cves()` / `extract_versions()` 提取，`source_record()` 保留来源。
4. 目标上做最小版本/指纹/行为验证；把“外部情报”与“目标观测”分开写成 fact。
5. 优先把 POC 路径参数/协议/编码转成可复现请求；不要直接相信博客结论。

`intel_pipeline.queries()`、`cache_put/cache_get` 可复用查询计划与缓存。
