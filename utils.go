package hmacauth

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

// ExtractGMTDate 取 Date 头部
func ExtractGMTDate(r *http.Request) string {
	return r.Header.Get("Date")
}

// ValidateClockSkew 校验时间偏移
func ValidateClockSkew(clockSkew time.Duration, dateStr string, now time.Time) error {
	if clockSkew <= 0 {
		return nil
	}
	if dateStr == "" {
		return ErrMissingDate
	}
	// 按 RFC1123
	t, err := time.Parse(time.RFC1123, dateStr)
	if err != nil {
		// 再试 RFC1123Z
		t, err = time.Parse(time.RFC1123Z, dateStr)
		if err != nil {
			return ErrInvalidTimeFormat
		}
	}
	if t.After(now.Add(clockSkew)) || t.Before(now.Add(-clockSkew)) {
		return ErrClockSkewExceeded
	}
	return nil
}

// ValidateSignedHeaders 确认要求的 header 在 p.Headers 列表中
func ValidateSignedHeaders(required []string, p ParsedAuth) error {
	if len(required) == 0 {
		return nil
	}
	set := map[string]struct{}{}
	for _, h := range p.Headers {
		set[strings.ToLower(h)] = struct{}{}
	}
	for _, need := range required {
		if _, ok := set[strings.ToLower(need)]; !ok {
			return ErrRequiredHeaderMiss
		}
	}
	return nil
}

// ComputeBodyDigest 计算请求体摘要
func ComputeBodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "SHA-256=" + base64.StdEncoding.EncodeToString(sum[:])
}
