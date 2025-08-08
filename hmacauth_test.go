package hmacauth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func setup() (*ConsumerStore, Config) {
	store := NewConsumerStore()
	store.Add(&Consumer{KeyID: "ak", SecretKey: "sk"})
	store.Add(&Consumer{KeyID: "anonymous", SecretKey: "anon-sk"})
	cfg := DefaultConfig()
	cfg.SignedHeaders = []string{"date", "@request-target"}
	return store, cfg
}

func TestSuccess(t *testing.T) {
	store, cfg := setup()
	mw := NewMiddleware(store, cfg)

	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := FromContext(r.Context())
		if c == nil || c.KeyID != "ak" {
			t.Errorf("consumer not found in context")
		}
		w.WriteHeader(200)
	})

	srv := httptest.NewServer(mw(final))
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/test?x=1", nil)
	now := time.Now().UTC().Format(time.RFC1123)
	req.Header.Set("Date", now)
	req.Header.Set("Host", "example.com")

	auth, err := ClientSign("GET", srv.URL+"/test?x=1", "ak", "sk", AlgoHmacSHA256,
		[]string{"date", "@request-target"}, req.Header)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
}

func TestMissingAuth(t *testing.T) {
	store, cfg := setup()
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/abc", nil)
	req.Header.Set("Date", time.Now().UTC().Format(time.RFC1123))
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 got %d", resp.StatusCode)
	}
}

func TestInvalidSignature(t *testing.T) {
	store, cfg := setup()
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/abc", nil)
	req.Header.Set("Date", time.Now().UTC().Format(time.RFC1123))
	req.Header.Set("Authorization", `Signature keyId="ak",algorithm="hmac-sha256",headers="date @request-target",signature="AAAA"`)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 got %d", resp.StatusCode)
	}
}

func TestClockSkewExceeded(t *testing.T) {
	store, cfg := setup()
	cfg.ClockSkew = 1 * time.Second
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/abc", nil)
	// 设置很久前
	req.Header.Set("Date", time.Now().Add(-10*time.Minute).UTC().Format(time.RFC1123))
	req.Header.Set("Authorization", `Signature keyId="ak",algorithm="hmac-sha256",headers="date @request-target",signature="AAAA"`)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 got %d", resp.StatusCode)
	}
}

func TestBodyDigest(t *testing.T) {
	store, cfg := setup()
	cfg.ValidateRequestBody = true
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})))
	defer srv.Close()

	body := []byte(`{"a":1}`)
	req, _ := http.NewRequest("POST", srv.URL+"/abc", bytes.NewReader(body))
	date := time.Now().UTC().Format(time.RFC1123)
	req.Header.Set("Date", date)
	digest := ComputeBodyDigest(body)
	req.Header.Set("Digest", digest)

	auth, err := ClientSign("POST", srv.URL+"/abc", "ak", "sk", AlgoHmacSHA256,
		[]string{"date", "@request-target"}, req.Header)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
}

func TestBodyDigestMismatch(t *testing.T) {
	store, cfg := setup()
	cfg.ValidateRequestBody = true
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer srv.Close()

	body := []byte(`{"a":1}`)
	req, _ := http.NewRequest("POST", srv.URL+"/abc", bytes.NewReader(body))
	date := time.Now().UTC().Format(time.RFC1123)
	req.Header.Set("Date", date)
	req.Header.Set("Digest", "SHA-256=WRONG")
	auth, _ := ClientSign("POST", srv.URL+"/abc", "ak", "sk", AlgoHmacSHA256,
		[]string{"date", "@request-target"}, req.Header)
	req.Header.Set("Authorization", auth)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 got %d", resp.StatusCode)
	}
}

func TestAnonymous(t *testing.T) {
	store, cfg := setup()
	cfg.AnonymousConsumerKey = "anonymous"
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := FromContext(r.Context())
		if c == nil || c.KeyID != "anonymous" {
			t.Errorf("expected anonymous consumer")
		}
		w.WriteHeader(200)
	})))
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/x", nil)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
}

func TestHideCredentials(t *testing.T) {
	store, cfg := setup()
	cfg.HideCredentials = true
	mw := NewMiddleware(store, cfg)
	srv := httptest.NewServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("Authorization header should be removed")
		}
		w.WriteHeader(200)
	})))
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/hide", nil)
	date := time.Now().UTC().Format(time.RFC1123)
	req.Header.Set("Date", date)
	auth, err := ClientSign("GET", srv.URL+"/hide", "ak", "sk", AlgoHmacSHA256,
		[]string{"date", "@request-target"}, req.Header)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
}
