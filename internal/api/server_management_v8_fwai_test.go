package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// The fwai self-update route answers the same under v8 as under v0, behind
// the same management key, so the gateway can move off v0 before upstream
// retires it.
func TestFwaiSelfUpdateServedUnderV0AndV8(t *testing.T) {
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("port: 8317\nremote-management: {secret-key: test-password}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Plugins.Dir = filepath.Dir(path)
	h := management.NewHandler(cfg, path, nil)
	h.SetLocalPassword("test-password")
	s := &Server{cfg: cfg, engine: gin.New(), mgmt: h}
	s.managementRoutesEnabled.Store(true)
	s.registerManagementRoutes()

	serve := func(method, route, body string, authorized bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, route, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:1234"
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authorized {
			req.Header.Set("Authorization", "Bearer test-password")
		}
		rec := httptest.NewRecorder()
		s.engine.ServeHTTP(rec, req)
		return rec
	}

	var shapes []map[string]any
	for _, prefix := range []string{"/v0/management", "/v8/management"} {
		route := prefix + "/fwai/self-update"
		if rec := serve(http.MethodGet, route, "", false); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without key: status=%d want 401", route, rec.Code)
		}
		rec := serve(http.MethodGet, route, "", true)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d body=%s", route, rec.Code, rec.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("GET %s: %v", route, err)
		}
		for _, key := range []string{"available", "running", "installed", "image", "arch"} {
			if _, ok := got[key]; !ok {
				t.Fatalf("GET %s: missing %q in %s", route, key, rec.Body.String())
			}
		}
		shapes = append(shapes, got)
		// A body that does not decode is refused before anything is
		// downloaded: enough to show the POST is routed to the handler.
		if rec := serve(http.MethodPost, route, "{", true); rec.Code != http.StatusBadRequest {
			t.Fatalf("POST %s with a bad body: status=%d want 400 body=%s", route, rec.Code, rec.Body.String())
		}
	}
	if len(shapes[0]) != len(shapes[1]) {
		t.Fatalf("v0 and v8 answers differ: %v vs %v", shapes[0], shapes[1])
	}
}
