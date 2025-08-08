package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/allen-ping/go-hmacauth"
)

func main() {
	url := "http://127.0.0.1:8080/echo"
	body := []byte(`{"msg":"hello","ts":123}`)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))

	// 必须的 Date
	req.Header.Set("Date", time.Now().UTC().Format(time.RFC1123))
	// Digest（若服务端开启 ValidateRequestBody）
	req.Header.Set("Digest", hmacauth.ComputeBodyDigest(body))

	// 参与签名的 headers
	headersList := []string{"date", "@request-target"}

	auth, err := hmacauth.ClientSign("POST", url, "demo-ak", "demo-sk",
		hmacauth.AlgoHmacSHA256, headersList, req.Header)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", auth)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	fmt.Printf("Status: %s\nBody: %s\n", resp.Status, respBody)
}
