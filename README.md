# Go 版 HMAC Auth 中间件（go-zero 集成）

本实现参考 Apache APISIX `hmac-auth` 插件语义，提供：
- 多算法支持：`hmac-sha1` / `hmac-sha256` / `hmac-sha512`
- 可配置允许算法
- 可选请求时间偏移校验（Clock Skew）
- 必须参与签名的 Header 列表校验
- 可选请求体 SHA-256 Digest 校验（`Digest: SHA-256=base64(sha256(body))`）
- 签名字符串规则与 APISIX 兼容（第一行 keyId，后续 headers 顺序连接，结尾换行）
- 支持隐藏凭证传递（移除下游 Authorization）
- 支持匿名 consumer（当认证失败或缺失时回退）

## 目录结构
```
hmacauth/
  config.go
  consumer.go
  errors.go
  signature.go
  utils.go
  middleware.go
  hmacauth_test.go
example/
  main.go         # go-zero 服务
  client.go       # 示例客户端
README.md
```



## 签名步骤（客户端）

1. 选定参与签名的 header 列表（例如：`date @request-target`）
2. 准备请求：
    - `Date` 头（RFC1123 格式）
    - （可选）`Digest` 头（当服务端开启 `ValidateRequestBody`）
3. 计算 signing string：
   ```
   <keyId>
   <date: Date 头的值>
   <METHOD + 空格 + path?query>   (# @request-target)
   ```
   末尾再加一个换行
4. 使用 HMAC(SecretKey) 计算摘要，结果做 base64 编码得到 signature
5. 构造 Authorization 头：
   ```
   Signature keyId="<keyId>",algorithm="hmac-sha256",headers="date @request-target",signature="<base64sig>"
   ```

示例（已封装于 `ClientSign`）：

```go
auth, err := hmacauth.ClientSign("POST", url, "demo-ak", "demo-sk",
  hmacauth.AlgoHmacSHA256, []string{"date","@request-target"}, req.Header)
req.Header.Set("Authorization", auth)
```

## 服务端配置示例（go-zero）

见 `example/main.go`：

```go
store := hmacauth.NewConsumerStore()
store.Add(&hmacauth.Consumer{KeyID: "demo-ak", SecretKey: "demo-sk"})

cfg := hmacauth.DefaultConfig()
cfg.SignedHeaders = []string{"date","@request-target"}
cfg.ValidateRequestBody = true

mw := hmacauth.NewMiddleware(store, cfg)
// 使用 go-zero 添加路由时附加 mw
```

## 请求体校验 Digest

当 `ValidateRequestBody = true` 时必须提供：

```
Digest: SHA-256=<base64(sha256(rawBodyBytes))>
```

服务端会读取请求体计算 SHA-256 后比较。

## 匿名 Consumer

- 设置 `cfg.AnonymousConsumerKey = "anonymous"`
- 同时在 store 中加入对应 consumer
- 当请求缺失/失败认证时自动注入该匿名身份

## 获取认证信息

在 handler 中：

```go
c := hmacauth.FromContext(r.Context())
if c != nil {
   // c.KeyID / c.Metadata
}
```

## 隐藏凭证

设置 `cfg.HideCredentials = true`，认证成功后会删除下游的 `Authorization` 头。

## 测试

运行内置测试：

```bash
go test . -v
```

测试覆盖：
- 成功认证
- 缺失 Authorization
- 签名错误
- 时间偏移超限
- Body Digest 校验成功/失败
- 匿名身份
- 隐藏凭证

## 客户端调用示例

运行服务：

```bash
go run example/main.go
```

再运行客户端：

```bash
go run example/client.go
```

输出示例：

```
Status: 200 OK
Body: {"msg":"hello","ts":123}
```

## 常见问题

1. 403 / 401？
    - 检查 `Date` 是否为 UTC 且在允许偏移内
    - 检查 `headers=` 列表与服务端 `SignedHeaders` 是否一致且包含
    - 检查 `@request-target` 的 URI 是否包含 query
    - 检查使用的算法是否在 AllowedAlgorithms

2. Body 重复读取？
    - 已在中间件内部缓存并重建 `r.Body`，下游可再次读取

3. 多服务共享 consumer？
    - 可自行实现存储接口（换成数据库/缓存），此 demo 仅示例内存 map

## 与 APISIX 差异说明

| 功能 | APISIX hmac-auth | 本实现 |
|------|------------------|--------|
| 多算法 | 支持 | 支持 |
| 签名字符串 | keyId + headers 顺序 + 换行 | 相同 |
| body digest | 可选 | 可选，`SHA-256` 固定 |
| 匿名 consumer | 支持 | 支持 |
| hide_credentials | 支持 | 支持 |
| 动态热更新 | etcd 配置 | 需自行扩展（热加载 store） |

