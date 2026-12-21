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
	router := setupRouter()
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

func setupRouter() *gin.Engine {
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
	router := setupRouter()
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
