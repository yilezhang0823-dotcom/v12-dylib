# V12Direct iOS 独立动态库

`V12Direct.dylib` 是不依赖越狱环境的独立 `arm64` iOS 动态库（仅链接苹果原生 `Foundation`、`UIKit`、`Security` 框架），适用于 iOS 15 及更新版本，可直接通过侧载/重签工具（如 Sideloadly、AltStore、TrollStore、insert_dylib 等）注入到目标 IPA 中。

## 核心能力

1. **自动登录弹窗**：App 启动且本机无有效登录态时自动弹出原生登录框；已登录时直接生效；游戏请求返回 `HTTP 401` 时自动清除失效会话并重新弹窗。
2. **记忆服务器地址**：支持填写 `http://` 或 `https://` 地址（带端口），记住上次输入的服务器地址与用户名，Bearer token 与过期时间保存在系统钥匙串中。
3. **网络层自动重定向与鉴权注入**：
   - 自动拦截发往目标域名列表的请求，将请求重定向至登录框填写的服务器地址，并自动注入 `Authorization: Bearer <token>`。
   - 带有 `DxxType` 请求头的游戏包统一重写转发到 `/dispatch`，其余请求保留原路径。
   - 优先使用后端 `POST /api/login` 响应下发的 `target_domains`，本地默认兜底域名为 `*.habby.cn`、`*.danke.habby.cn`、`*.habby.com`。
4. **HTTP 明文与自签名证书兼容**：
   - 对登录框填写的私服 HTTPS 地址自动信任自签名证书。
   - 对 `http://` 明文地址，若目标 App 的 `Info.plist` 未开启 ATS 允许明文（触发 `-1022`），自动回退到内置 HTTP/1.1 Socket 通道完成请求。

## 编译与下载

1. 将本目录文件推送至 GitHub 仓库根目录（包含 `.github/workflows/build.yml`）。
2. 推送后自动在 `macos-latest` 上编译，也可在 **Actions → Build V12Direct iOS Dylib → Run workflow** 手动触发。
3. 在构建成功的页面下载产物 `V12Direct.dylib`。

在装有 Xcode 的 Mac 上本地编译：

```bash
bash scripts/build.sh
```

脚本使用 `xcrun --sdk iphoneos clang` 编译 `arm64` 动态库，校验架构、符号与动态库依赖，输出 `build/V12Direct.dylib`。

## 对接的 v12-direct 接口

| 接口 | 说明 |
| --- | --- |
| `POST /api/login` | JSON `username` 和 `password`。响应读取 `token`、`token_type`、`expires_at`，以及可选的 `target_domains` 列表。 |
| `GET /api/config` | 返回当前后端配置的 `target_domains`。 |
| `POST /dispatch` | 自动携带 `Authorization: Bearer <token>` 和原 `DxxType` 请求头。 |
