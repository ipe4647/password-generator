package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestHandlers(t *testing.T) {
	router := setupTestRouter()
	server := httptest.NewServer(router)
	defer server.Close()

	testCases := []struct {
		name         string
		path         string
		expectedCode int
	}{
		{"JSONHandler", "/json", http.StatusOK},
	}

	client := &http.Client{Timeout: 5 * time.Second}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", server.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}

			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != tc.expectedCode {
				t.Errorf("Expected status code %d for %s, got %d", tc.expectedCode, tc.name, resp.StatusCode)
			}
		})
	}
}

func setupTestRouter() *gin.Engine {
	r := gin.New()
	r.Use(PrometheusMiddleware)
	r.Use(gin.Recovery())

	r.Static("/assets", "./assets")

	r.GET("/json", jsonHandler)

	return r
}

func TestGetEnv(t *testing.T) {
	t.Setenv("TEST_ENV_STR", "value")
	if got := getEnv("TEST_ENV_STR", "def"); got != "value" {
		t.Errorf("Got %s", got)
	}
	if got := getEnv("TEST_ENV_UNSET", "def"); got != "def" {
		t.Errorf("Got %s", got)
	}
}

func TestGetEnvAsInt(t *testing.T) {
	t.Setenv("TEST_ENV_INT", "42")
	t.Setenv("TEST_ENV_BAD", "abc")
	if got := getEnvAsInt("TEST_ENV_INT", 1); got != 42 {
		t.Errorf("Got %d", got)
	}
	if got := getEnvAsInt("TEST_ENV_BAD", 7); got != 7 {
		t.Errorf("Got %d", got)
	}
	if got := getEnvAsInt("TEST_ENV_UNSET", 9); got != 9 {
		t.Errorf("Got %d", got)
	}
}

func TestLoadValuesEnvOverride(t *testing.T) {
	t.Setenv("MIN_PASSWORD_LENGTH", "11")
	t.Setenv("BETWEEN_SYMBOLS", "+")
	values, err := loadValues()
	if err != nil {
		t.Fatal(err)
	}
	if values.MIN_PASSWORD_LENGTH != 11 || values.BETWEEN_SYMBOLS != "+" {
		t.Errorf("Env override not applied: %+v", values)
	}
}

func TestJSONHandlerNum(t *testing.T) {
	router := setupTestRouter()
	cases := map[string]int{"": 1, "?num=5": 5, "?num=0": 1, "?num=abc": 1, "?num=1001": 1}
	for q, want := range cases {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "/json"+q, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%q: status %d", q, w.Code)
		}
		var out []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out) != want {
			t.Errorf("%q: expected %d passwords, got %d", q, want, len(out))
		}
	}
}

func TestSetSecurityHeaders(t *testing.T) {
	r := gin.New()
	r.Use(setSecurityHeaders)
	r.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("Missing security headers: %v", w.Header())
	}
}

func TestMCPHTTP(t *testing.T) {
	router := setupRouter()

	tests := []struct {
		name  string
		body  string
		check func(*testing.T, map[string]any)
	}{
		{
			name: "initialize with older version",
			body: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
			check: func(t *testing.T, response map[string]any) {
				result := response["result"].(map[string]any)
				if result["protocolVersion"] != "2025-06-18" {
					t.Errorf("Unexpected protocol version: %v", result["protocolVersion"])
				}
			},
		},
		{
			name: "initialize with supported version",
			body: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
			check: func(t *testing.T, response map[string]any) {
				result := response["result"].(map[string]any)
				if result["protocolVersion"] != "2025-06-18" {
					t.Errorf("Unexpected protocol version: %v", result["protocolVersion"])
				}
			},
		},
		{
			name: "list tools",
			body: `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
			check: func(t *testing.T, response map[string]any) {
				result := response["result"].(map[string]any)
				tools := result["tools"].([]any)
				if len(tools) != 1 {
					t.Fatalf("Expected 1 tool, got %d", len(tools))
				}
				if tools[0].(map[string]any)["name"] != "generate_passwords" {
					t.Errorf("Unexpected tool: %v", tools[0])
				}
			},
		},
		{
			name: "call tool",
			body: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"generate_passwords","arguments":{"num":3}}}`,
			check: func(t *testing.T, response map[string]any) {
				result := response["result"].(map[string]any)
				structured := result["structuredContent"].(map[string]any)
				passwords := structured["passwords"].([]any)
				if len(passwords) != 3 {
					t.Errorf("Expected 3 passwords, got %d", len(passwords))
				}
			},
		},
		{
			name: "invalid count",
			body: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"generate_passwords","arguments":{"num":1001}}}`,
			check: func(t *testing.T, response map[string]any) {
				if response["error"] == nil {
					t.Error("Expected JSON-RPC error")
				}
			},
		},
		{
			name: "string count",
			body: `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"generate_passwords","arguments":{"num":"3"}}}`,
			check: func(t *testing.T, response map[string]any) {
				if response["error"] == nil {
					t.Error("Expected JSON-RPC error")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/mcp", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("Expected status 200, got %d", w.Code)
			}
			var response map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			tc.check(t, response)
		})
	}
}

func TestMCPHTTPValidation(t *testing.T) {
	router := setupRouter()

	t.Run("limits request body size", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
		for _, tc := range []struct {
			name   string
			size   int
			status int
		}{
			{"at limit", maxMCPBodyBytes, http.StatusOK},
			{"over limit", maxMCPBodyBytes + 1, http.StatusRequestEntityTooLarge},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body+strings.Repeat(" ", tc.size-len(body))))
				req.ContentLength = -1
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				if w.Code != tc.status {
					t.Errorf("Expected %d, got %d", tc.status, w.Code)
				}
			})
		}
	})

	t.Run("allows protocol version in CORS preflight", func(t *testing.T) {
		req := httptest.NewRequest("OPTIONS", "http://localhost:8080/mcp", nil)
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "content-type,mcp-protocol-version")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("Expected 204, got %d", w.Code)
		}
		headers := strings.ToLower(w.Header().Get("Access-Control-Allow-Headers"))
		if !strings.Contains(headers, "mcp-protocol-version") || !strings.Contains(headers, "content-type") {
			t.Errorf("Expected allowed headers, got %q", headers)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("Expected wildcard CORS origin, got %q", w.Header().Get("Access-Control-Allow-Origin"))
		}
	})

	t.Run("rejects disallowed origin", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Origin", "https://evil.example")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("Expected 403, got %d", w.Code)
		}
	})

	t.Run("rejects loopback origin with hostile host", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://evil.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Origin", "http://localhost:8080")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("Expected 403, got %d", w.Code)
		}
	})

	t.Run("rejects matching hostile origin and host", func(t *testing.T) {
		req := httptest.NewRequest("POST", "https://evil.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Origin", "https://evil.example")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("Expected 403, got %d", w.Code)
		}
	})

	t.Run("allows explicitly configured origin", func(t *testing.T) {
		t.Setenv("MCP_ALLOWED_ORIGINS", "https://app.example, http://localhost:3000")
		for _, origin := range []string{"https://app.example", "http://localhost:3000"} {
			req := httptest.NewRequest("POST", "https://api.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Header.Set("Origin", origin)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("Origin %q: expected 200, got %d", origin, w.Code)
			}
		}
	})

	t.Run("allows loopback origins on different ports", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://localhost:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Origin", "http://localhost:3000")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("Expected 200, got %d", w.Code)
		}
	})

	for _, tc := range []struct {
		version string
		status  int
	}{
		{"2025-06-18", http.StatusOK},
		{"2025-03-26", http.StatusBadRequest},
		{"2024-11-05", http.StatusBadRequest},
		{"1999-01-01", http.StatusBadRequest},
	} {
		t.Run("protocol header "+tc.version, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Header.Set("MCP-Protocol-Version", tc.version)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Errorf("Expected %d, got %d", tc.status, w.Code)
			}
		})
	}

	t.Run("accepts notification", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusAccepted {
			t.Errorf("Expected 202, got %d", w.Code)
		}
		if w.Body.Len() != 0 {
			t.Errorf("Expected empty notification response, got %q", w.Body.String())
		}
	})

	t.Run("accepts unknown notification without a response", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusAccepted || w.Body.Len() != 0 {
			t.Errorf("Expected empty 202 response, got %d %q", w.Code, w.Body.String())
		}
	})

	t.Run("get is method not allowed", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/mcp", nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("Expected 405, got %d", w.Code)
		}
		if w.Header().Get("Allow") != "POST" {
			t.Errorf("Expected Allow POST, got %q", w.Header().Get("Allow"))
		}
	})

	t.Run("invalid JSON-RPC request", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"1.0","id":1,"method":"ping"}`))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var response map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		errObject, ok := response["error"].(map[string]any)
		if !ok || errObject["code"] != float64(-32600) {
			t.Errorf("Expected Invalid Request error, got %v", response)
		}
	})
}
