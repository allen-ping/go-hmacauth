package hmacauth

import "time"

// Algorithm 常量
const (
	AlgoHmacSHA1   = "hmac-sha1"
	AlgoHmacSHA256 = "hmac-sha256"
	AlgoHmacSHA512 = "hmac-sha512"
)

// Config 中间件配置
type Config struct {
	AllowedAlgorithms    []string      // 允许的算法列表
	ClockSkew            time.Duration // 允许的时间偏移（秒级，内部转为 Duration）
	SignedHeaders        []string      // 强制要求出现在签名 headers 列表中的 header 名（小写）
	ValidateRequestBody  bool          // 是否校验请求体
	HideCredentials      bool          // 是否移除下游的 Authorization 头
	AnonymousConsumerKey string        // 匿名 consumer 的 keyId（可选）
}

// DefaultConfig 返回默认配置
func DefaultConfig() Config {
	return Config{
		AllowedAlgorithms: []string{
			AlgoHmacSHA1,
			AlgoHmacSHA256,
			AlgoHmacSHA512,
		},
		ClockSkew:           300 * time.Second,
		SignedHeaders:       nil,
		ValidateRequestBody: false,
		HideCredentials:     false,
	}
}
