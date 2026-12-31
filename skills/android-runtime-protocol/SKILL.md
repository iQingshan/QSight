---
name: android-runtime-protocol
description: Android APK 反逆向与运行时协议清单：清单/DEX/so 定位→还原请求与加密→深链与设备信任→服务端回放取证。
---

# Android 运行时协议与反逆向

适用：APK/客户端包、DEX/native/so、deep link、设备信任/root 检测/证书固定、客户端加密协议。**静态线索最终要在服务端请求上闭环**；包内明文不一定是最终目标。

## 0. 拆包与入口
- [ ] 解包 APK（zip），看 `AndroidManifest.xml`：包名、版本、exported 组件、intent-filter（scheme/host/path）、权限、networkSecurityConfig、FileProvider。
- [ ] 反编译 DEX（jadx/apktool/smali）；列出 HTTP 客户端、Base URL、拦截器、签名/加密工具类、设备信息类；交叉引用字符串与调用点。
- [ ] 看 native `.so`（`strings`/radare/objdump 按架构）与 assets：算法常量、密钥、证书、加密数据；确认 ABI 与加载点。
- [ ] 找真实请求入口：不只是 UI；找 deep link 路由、WebView 桥、后台 service、注册/设备绑定接口。

## 1. 还原协议（客户端 ↔ 服务端）
- [ ] 用抓包/代理或代码还原 method/path/headers/body/编码/签名字段；先回放一个已知合法请求，与 App 行为一致。
- [ ] 解密/还原：AES/DES/RSA/EC、模式/IV/padding/KDF/HMAC、nonce 是否随机/复用；密钥来自常量/资源/native/派生（设备 id、时间）逐一验证。
- [ ] 若请求体加密：在本地脚本复现加密，拿真实抓包验证输出一致；不要只对照代码猜。
- [ ] 设备/会话字段：deviceId、安装 id、token、timestamp、nonce、signature 各自如何生成与校验；缺哪个字段服务端会拒绝，逐个补齐。
- [ ] 证书固定/抓包失败：改 networkSecurityConfig、装用户 CA/系统 CA、Frida hook 或 patch smali；确认抓到的是 TLS 明文而不是只改了客户端。

## 2. Deep link / 组件 / 信任
- [ ] 对每个 intent-filter 构造 URI：改 scheme/host/path/query/extra；观察落到哪个 Activity/WebView、是否校验来源、是否带 token/跳转。
- [ ] 外部可控 URL → WebView：检查白名单、JS bridge、file 访问、重定向；考虑 `javascript:`/`file:`/自定义 scheme 组合。
- [ ] 设备信任：root/模拟器/Frida/调试/完整性检测在哪、服务端是否也校验；尝试从主机侧直接调用注册/激活 API 绕过客户端检测，看服务端是否放行。
- [ ] 降级/旧协议：旧版本号、缺省 header、旧 token、deviceId 伪造、重放注册响应；检查服务端是否只信任客户端传值。

## 3. 利用链与收口
- [ ] 从"能调用 API"到"拿到目标数据/权限"：用还原的签名/加密/会话调受保护接口；验证服务端实际返回了额外数据/状态变化。
- [ ] 包内发现明文值/密钥：先用它去调服务端/解数据，确认不是 decoy；记录位置（类/方法/so 偏移）。
- [ ] 证据：抓包请求+响应、复现脚本、反编译位置、服务端影响；`record_fact`/`report_finding` 落盘。
- [ ] 不要在没有模拟器/Frida 时无限尝试动态 hook；静态还原优先。模拟器能跑 ≠ 服务端信任通过，两者都验证。

## 工具映射
- `bash`（unzip/strings/jadx/脚本）、`read_file`、`http_request`、`ws_probe`、`record_fact`、`report_finding`。
