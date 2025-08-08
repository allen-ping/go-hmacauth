package hmacauth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// ParsedAuth 保存解析后的 Authorization 字段参数
type ParsedAuth struct {
	KeyID      string
	Algorithm  string
	Signature  string // base64 编码
	Headers    []string
	Date       string
	BodyDigest string
}

func parseAuthorization(h string) (ParsedAuth, error) {
	var res ParsedAuth
	if h == "" {
		return res, ErrMissingAuthorization
	}
	if !strings.HasPrefix(h, "Signature") {
		return res, ErrBadAuthorizationFmt
	}
	// 去掉 "Signature"
	raw := strings.TrimSpace(h[len("Signature"):])
	if strings.HasPrefix(raw, ",") {
		raw = raw[1:]
	}
	parts := splitCommaRespectQuotes(raw)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		v = strings.Trim(v, `"`)
		switch k {
		case "keyId":
			res.KeyID = v
		case "algorithm":
			res.Algorithm = v
		case "signature":
			res.Signature = v
		case "headers":
			if v != "" {
				res.Headers = strings.Split(v, " ")
			}
		}
	}
	return res, nil
}

// 为了更健壮处理逗号分隔的 k="v"
func splitCommaRespectQuotes(s string) []string {
	out := []string{}
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			inQuotes = !inQuotes
			cur.WriteByte(c)
		case ',':
			if inQuotes {
				cur.WriteByte(c)
			} else {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// 构造 signing string 与 APISIX 逻辑保持：
// 第一行: keyId
// 后续: 按 headers 列表顺序将 headerName: value 或 @request-target 处理
// 结尾追加换行
func buildSigningString(r *http.Request, p ParsedAuth) (string, error) {
	var lines []string
	lines = append(lines, p.KeyID)

	if len(p.Headers) > 0 {
		for _, h := range p.Headers {
			hl := strings.ToLower(h)
			if hl == "@request-target" {
				// request-target: method + " " + uri (path + query)
				u := r.URL
				uri := u.EscapedPath()
				if u.RawQuery != "" {
					uri += "?" + u.RawQuery
				}
				line := fmt.Sprintf("%s %s", strings.ToUpper(r.Method), uri)
				lines = append(lines, line)
			} else {
				// 普通 header
				val := r.Header.Get(h)
				if val == "" {
					// 签名时如果 header 不存在，APISIX 会跳过还是生成空？APISIX 是如果不存在除 @request-target 不处理
					// 这里保持一致：不存在则直接写 headerName: <value>? APISIX 逻辑中如果 header 不存在就不追加该行（除非是 @request-target）
					// 为与 APISIX 接近，我们仅在存在时加入
					continue
				}
				line := fmt.Sprintf("%s: %s", h, val)
				lines = append(lines, line)
			}
		}
	}
	signing := strings.Join(lines, "\n") + "\n"
	return signing, nil
}

func generateHMAC(algo, secret, signing string) (rawSignature []byte, err error) {
	switch algo {
	case AlgoHmacSHA1:
		h := hmac.New(sha1.New, []byte(secret))
		h.Write([]byte(signing))
		return h.Sum(nil), nil
	case AlgoHmacSHA256:
		h := hmac.New(sha256.New, []byte(secret))
		h.Write([]byte(signing))
		return h.Sum(nil), nil
	case AlgoHmacSHA512:
		h := hmac.New(sha512.New, []byte(secret))
		h.Write([]byte(signing))
		return h.Sum(nil), nil
	default:
		return nil, ErrInvalidAlgorithm
	}
}

// VerifySignature 验证签名
func VerifySignature(r *http.Request, p ParsedAuth, secret string) error {
	signing, err := buildSigningString(r, p)
	if err != nil {
		return err
	}
	raw, err := generateHMAC(p.Algorithm, secret, signing)
	if err != nil {
		return err
	}
	decoded, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil {
		return ErrInvalidSignature
	}
	// 使用 hmac.Equal 防止时序攻击
	if !hmac.Equal(raw, decoded) {
		return ErrInvalidSignature
	}
	return nil
}

// NormalizeHeaders 小写化要求的 header
func NormalizeHeaders(hs []string) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, strings.ToLower(h))
	}
	// 排序方便测试
	sort.Strings(out)
	return out
}

// ParseDigestHeader 形如: SHA-256=base64digest
func ParseDigestHeader(v string) (algo string, b64 string, ok bool) {
	if v == "" {
		return "", "", false
	}
	parts := strings.SplitN(v, "=", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// BuildRequestTarget 构造用于客户端签名的 @request-target
func BuildRequestTarget(method, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	uri := u.EscapedPath()
	if u.RawQuery != "" {
		uri += "?" + u.RawQuery
	}
	return strings.ToUpper(method) + " " + uri, nil
}
