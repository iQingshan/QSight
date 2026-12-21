---
name: android-runtime
description: Android/客户端可信环境：静态还原包/接口/设备检测/证书与协议，再按真实协议重放；纯 Python 动态能力不足时明确标记。
---

# Android / 客户端可信环境

适用：APK/macOS 客户端、可信设备检测、运行环境检测、证书 pinning、native 库、服务端加密数据。

## 步骤

1. **静态画像**：`android_profile`/`apk_inspect` 找入口、URL/API、密钥、证书、设备/环境关键词（Build/root/emulator/attestation/pinning）。
2. **还原协议**：抓真实请求的 method/path/headers/body/签名；确认 TLS/证书与客户端行为。
3. **环境判定**：定位设备属性/指纹/完整性/attestation/调试检测字段，尝试按真实协议构造匹配请求或换环境证据。
4. **服务端验证**：用构造的请求换取正常/可信分支响应；拿到加密数据后解密/换 flag。
5. **边界**：外部动态工具（emulator/Frida/jadx）未启用时，写明“需要动态能力”，不要伪造成功。

## 注意

- 只测试授权 App 与后端；不要攻击用户真实设备。
- 静态字符串只是候选，必须用服务端响应/解密结果验证。
- 记录设备/证书/协议字段与复现步骤，便于后续动态环境接管。
