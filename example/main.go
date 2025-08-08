package main

import (
	"fmt"
	"github.com/allen-ping/go-hmacauth"
	"github.com/zeromicro/go-zero/rest"
	"io"
	"log"
	"net/http"
	"time"
)

func main() {
	// 1. 初始化 consumer 存储
	store := hmacauth.NewConsumerStore()
	err := store.Add(&hmacauth.Consumer{
		KeyID:     "demo-ak",
		SecretKey: "demo-sk",
		Metadata:  map[string]any{"owner": "demo-user"},
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. 配置
	cfg := hmacauth.DefaultConfig()
	cfg.SignedHeaders = []string{"date", "@request-target"}
	cfg.ValidateRequestBody = true
	// cfg.HideCredentials = true
	// cfg.AnonymousConsumerKey = "anonymous"  // 若需要匿名回退，记得先 Add 一条 anonymous consumer

	// 3. 创建 go-zero server
	serverCfg := rest.RestConf{
		Host: "0.0.0.0",
		Port: 8080,
	}
	engine := rest.MustNewServer(serverCfg, func(c *rest.Server) {
		// 这里也可以放一些 server 级别定制
	})
	defer engine.Stop()

	// 4. 生成中间件（全局方式）
	authMW := hmacauth.NewMiddleware(store, cfg)
	engine.Use(authMW)

	// 5. 路由
	engine.AddRoute(rest.Route{
		Method:  http.MethodPost,
		Path:    "/echo",
		Handler: echoHandler,
	})
	engine.AddRoute(rest.Route{
		Method:  http.MethodGet,
		Path:    "/whoami",
		Handler: whoAmIHandler,
	})

	fmt.Println("Listening on :8080")
	engine.Start()
}

// echoHandler 回显请求体
func echoHandler(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

// whoAmIHandler 返回认证的 consumer 信息
func whoAmIHandler(w http.ResponseWriter, r *http.Request) {
	c := hmacauth.FromContext(r.Context())
	if c == nil {
		http.Error(w, "no consumer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(fmt.Sprintf(
		"You are: %s (meta=%v) at %s\n",
		c.KeyID, c.Metadata, time.Now().Format(time.RFC3339),
	)))
}
