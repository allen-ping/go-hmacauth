package hmacauth

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"time"
)

type ctxKeyType int

const (
	ctxKeyConsumer ctxKeyType = iota
)

// FromContext 获取消费方
func FromContext(ctx context.Context) *Consumer {
	v := ctx.Value(ctxKeyConsumer)
	if v == nil {
		return nil
	}
	if c, ok := v.(*Consumer); ok {
		return c
	}
	return nil
}

// Middleware go-zero 兼容：func(next http.HandlerFunc) http.HandlerFunc
func NewMiddleware(store *ConsumerStore, cfg Config) func(http.HandlerFunc) http.HandlerFunc {
	allowed := map[string]struct{}{}
	for _, a := range cfg.AllowedAlgorithms {
		allowed[a] = struct{}{}
	}
	requiredHeaders := NormalizeHeaders(cfg.SignedHeaders)

	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var parsed ParsedAuth
			var err error
			// 解析 Authorization
			parsed, err = parseAuthorization(r.Header.Get("Authorization"))
			if err != nil {
				// 尝试匿名
				if cfg.AnonymousConsumerKey != "" {
					if anon, ok := store.Get(cfg.AnonymousConsumerKey); ok {
						ctx := context.WithValue(r.Context(), ctxKeyConsumer, anon)
						next(w, r.WithContext(ctx))
						return
					}
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if parsed.KeyID == "" || parsed.Signature == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if parsed.Algorithm == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if _, ok := allowed[parsed.Algorithm]; !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// clock skew
			if err := ValidateClockSkew(cfg.ClockSkew, r.Header.Get("Date"), time.Now()); err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// required headers
			if err := ValidateSignedHeaders(requiredHeaders, parsed); err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// 查 consumer
			cons, ok := store.Get(parsed.KeyID)
			if !ok {
				// 匿名兜底
				if cfg.AnonymousConsumerKey != "" {
					if anon, ok := store.Get(cfg.AnonymousConsumerKey); ok {
						ctx := context.WithValue(r.Context(), ctxKeyConsumer, anon)
						next(w, r.WithContext(ctx))
						return
					}
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// 校验签名
			if err := VerifySignature(r, parsed, cons.SecretKey); err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// 校验 body digest
			if cfg.ValidateRequestBody {
				digestHeader := r.Header.Get("Digest")
				if digestHeader == "" {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				algo, b64, ok := ParseDigestHeader(digestHeader)
				if !ok || !strings.EqualFold(algo, "SHA-256") {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				bodyBytes, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				_ = r.Body.Close()
				// 还原 body
				r.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))

				expected := ComputeBodyDigest(bodyBytes)
				if expected != "SHA-256="+b64 {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			// 隐藏凭证
			if cfg.HideCredentials {
				r.Header.Del("Authorization")
			}
			// 解析成功，放入 ctx
			ctx := context.WithValue(r.Context(), ctxKeyConsumer, cons)
			next(w, r.WithContext(ctx))
		}
	}
}

// ClientSign 用于客户端生成 Authorization 头
// headersList: 需要参与签名的 header（小写或原样），例如 []string{"date","@request-target","host"}
// 返回 Authorization 头完整值
func ClientSign(method, rawURL, keyID, secret, algo string, headersList []string, hdr http.Header) (string, error) {
	requestTarget, err := BuildRequestTarget(method, rawURL)
	if err != nil {
		return "", err
	}
	var lines []string
	lines = append(lines, keyID)
	for _, h := range headersList {
		hl := strings.ToLower(h)
		if hl == "@request-target" {
			lines = append(lines, requestTarget)
		} else {
			v := hdr.Get(h)
			if v == "" {
				// 不加入
				continue
			}
			lines = append(lines, h+": "+v)
		}
	}
	signing := strings.Join(lines, "\n") + "\n"
	sigRaw, err := generateHMAC(algo, secret, signing)
	if err != nil {
		return "", err
	}
	sig := base64.StdEncoding.EncodeToString(sigRaw)
	// headers 参数要保持原顺序
	return `Signature keyId="` + keyID +
		`",algorithm="` + algo +
		`",headers="` + strings.Join(headersList, " ") +
		`",signature="` + sig + `"`, nil
}
