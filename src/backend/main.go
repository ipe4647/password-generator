package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"passgen/passgen"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	jsoniter "github.com/json-iterator/go"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

const (
	defaultNumPasswords = 1
	maxNumPasswords     = 1000
	maxMCPBodyBytes     = 1 << 20
)

var (
	passwordData      []passgen.Password
	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Number of HTTP requests",
		},
		[]string{"path", "method"},
	)
	passwordGenerator *passgen.PasswordGenerator
)

func init() {
	prometheus.MustRegister(httpRequestsTotal)
	values, err := loadValues()
	if err != nil {
		log.Fatal("Error loading values:", err)
	}
	passwordGenerator, err = passgen.NewPasswordGenerator(values)
	if err != nil {
		log.Fatal("Error initiating NewPasswordGenerator:", err)
	}
}

func PrometheusMiddleware(c *gin.Context) {
	path := c.FullPath()
	method := c.Request.Method
	timer := prometheus.NewTimer(prometheus.ObserverFunc(func(v float64) {
		httpRequestsTotal.WithLabelValues(path, method).Inc()
	}))
	defer timer.ObserveDuration()
	c.Next()
}

func setSecurityHeaders(c *gin.Context) {
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Frame-Options", "DENY")
	c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self';")
}

func setupRouter() *gin.Engine {
	r := gin.New()
	r.Use(PrometheusMiddleware)
	r.Use(gin.Recovery())
	corsConfig := cors.DefaultConfig()
	corsConfig.AllowAllOrigins = true
	corsConfig.AddAllowHeaders("MCP-Protocol-Version")
	r.Use(cors.New(corsConfig))
	r.Use(setSecurityHeaders)

	r.Static("/static", "./static")
	r.GET("/json", jsonHandler)
	r.GET("/metrics", gin.WrapH(promhttp.Handler()))
	r.Any("/mcp", gin.WrapH(http.HandlerFunc(mcpHTTPHandler)))
	r.Any("/mcp/*path", gin.WrapH(http.HandlerFunc(mcpHTTPHandler)))

	return r
}

func main() {
	mode := os.Getenv("GIN_MODE")
	if mode == "release" {
		gin.SetMode(gin.ReleaseMode)
	} else {
		gin.SetMode(gin.DebugMode)
	}

	r := setupRouter()
	r.UseH2C = true // Enable HTTP/2

	r.NoRoute(func(c *gin.Context) {
		c.File("./index.html")
	})

	server := &http.Server{
		Addr:         ":8080",
		Handler:      r.Handler(),
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler), 0),
	}

	go func() {
		metricsRouter := gin.New()
		metricsRouter.GET("/metrics", gin.WrapH(promhttp.Handler()))

		fmt.Printf("Serving metrics on :9090/metrics\n")
		metricsRouter.Run(":9090")
	}()

	fmt.Printf("Starting server on :8080\n")
	if err := server.ListenAndServe(); err != nil {
		panic(err)
	}
}

func loadValues() (passgen.Values, error) {
	var values passgen.Values

	yamlFile, err := os.ReadFile("values/values.yaml")
	if err != nil {
		return values, err
	}

	err = yaml.Unmarshal(yamlFile, &values)
	if err != nil {
		return values, err
	}

	// Override with environment variables
	values.MIN_PASSWORD_LENGTH = getEnvAsInt("MIN_PASSWORD_LENGTH", values.MIN_PASSWORD_LENGTH)
	values.MAX_PASSWORD_LENGTH = getEnvAsInt("MAX_PASSWORD_LENGTH", values.MAX_PASSWORD_LENGTH)
	values.BETWEEN_SYMBOLS = getEnv("BETWEEN_SYMBOLS", values.BETWEEN_SYMBOLS)
	values.INSIDE_SYMBOLS = getEnv("INSIDE_SYMBOLS", values.INSIDE_SYMBOLS)
	values.PASSWORD_PER_ROUTINE = getEnvAsInt("PASSWORD_PER_ROUTINE", values.PASSWORD_PER_ROUTINE)
	values.WORDLIST_PATH = getEnv("WORDLIST_PATH", values.WORDLIST_PATH)

	return values, nil
}

func getEnv(key, defaultValue string) string {
	value := os.Getenv(key)
	if len(value) == 0 {
		return defaultValue
	}
	return value
}

func getEnvAsInt(key string, defaultValue int) int {
	valueStr := os.Getenv(key)
	if len(valueStr) == 0 {
		return defaultValue
	}
	value, err := strconv.Atoi(valueStr)
	if err != nil {
		return defaultValue
	}
	return value
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func isSupportedMCPProtocol(protocolVersion string) bool {
	switch protocolVersion {
	case "2025-06-18", "2025-03-26", "2024-11-05":
		return true
	default:
		return false
	}
}

func isAllowedMCPOrigin(origin string, host string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	for _, allowedOrigin := range strings.Split(os.Getenv("MCP_ALLOWED_ORIGINS"), ",") {
		if strings.EqualFold(strings.TrimSpace(allowedOrigin), parsed.Scheme+"://"+parsed.Host) {
			return true
		}
	}
	requestURL, err := url.Parse("//" + host)
	return err == nil && requestURL.Hostname() != "" &&
		isLoopbackHost(parsed.Hostname()) && isLoopbackHost(requestURL.Hostname())
}

func isLoopbackHost(hostname string) bool {
	return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
}

func mcpHTTPHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	if origin := r.Header.Get("Origin"); origin != "" && !isAllowedMCPOrigin(origin, r.Host) {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if accept := r.Header.Get("Accept"); accept != "" &&
		!strings.Contains(accept, "*/*") &&
		!strings.Contains(accept, "application/json") &&
		!strings.Contains(accept, "text/event-stream") {
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}
	if protocolVersion := r.Header.Get("MCP-Protocol-Version"); protocolVersion != "" && !isSupportedMCPProtocol(protocolVersion) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(mcpResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &mcpError{Code: -32600, Message: "Unsupported MCP protocol version"},
		})
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMCPBodyBytes))
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		writeMCPError(w, nil, -32700, "Parse error")
		return
	}

	var request mcpRequest
	if err := json.Unmarshal(body, &request); err != nil {
		writeMCPError(w, nil, -32700, "Parse error")
		return
	}
	if request.JSONRPC != "2.0" {
		writeMCPError(w, request.ID, -32600, "Invalid Request")
		return
	}
	if len(request.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch request.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(request.Params, &params)
		protocolVersion := params.ProtocolVersion
		if !isSupportedMCPProtocol(protocolVersion) {
			protocolVersion = "2025-06-18"
		}
		writeMCPResult(w, request.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "password-generator",
				"version": "1.0.0",
			},
		})
	case "ping":
		writeMCPResult(w, request.ID, map[string]any{})
	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		writeMCPResult(w, request.ID, map[string]any{
			"tools": []map[string]any{
				{
					"name":        "generate_passwords",
					"description": "Generate one or more strong passwords.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"num": map[string]any{
								"type":        "integer",
								"minimum":     1,
								"maximum":     maxNumPasswords,
								"default":     defaultNumPasswords,
								"description": "Number of passwords to generate.",
							},
						},
					},
				},
			},
		})
	case "tools/call":
		handleMCPToolCall(w, request)
	default:
		writeMCPError(w, request.ID, -32601, "Method not found")
	}
}

func handleMCPToolCall(w http.ResponseWriter, request mcpRequest) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(request.Params, &params); err != nil {
		writeMCPError(w, request.ID, -32602, "Invalid params")
		return
	}
	if params.Name != "generate_passwords" {
		writeMCPError(w, request.ID, -32602, "Unknown tool")
		return
	}

	numPasswords := defaultNumPasswords
	if value, ok := params.Arguments["num"]; ok {
		switch value := value.(type) {
		case float64:
			if value < 1 || value > float64(maxNumPasswords) {
				writeMCPError(w, request.ID, -32602, "num must be between 1 and 1000")
				return
			}
			if value != float64(int(value)) {
				writeMCPError(w, request.ID, -32602, "num must be an integer")
				return
			}
			numPasswords = int(value)
		default:
			writeMCPError(w, request.ID, -32602, "num must be an integer")
			return
		}
	}
	if numPasswords < 1 || numPasswords > maxNumPasswords {
		writeMCPError(w, request.ID, -32602, "num must be between 1 and 1000")
		return
	}

	passwords, err := passwordGenerator.GeneratePasswords(numPasswords)
	if err != nil {
		writeMCPResult(w, request.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": err.Error()}},
			"isError": true,
		})
		return
	}

	passwordJSON, err := json.Marshal(passwords)
	if err != nil {
		writeMCPError(w, request.ID, -32603, "Internal error")
		return
	}
	writeMCPResult(w, request.ID, map[string]any{
		"content": []map[string]any{{
			"type": "text",
			"text": string(passwordJSON),
		}},
		"structuredContent": map[string]any{
			"count":     len(passwords),
			"passwords": passwords,
		},
	})
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	response := mcpResponse{JSONRPC: "2.0", ID: id, Result: result}
	if len(id) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	response := mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &mcpError{Code: code, Message: message},
	}
	if len(id) == 0 {
		response.ID = json.RawMessage("null")
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

func jsonHandler(c *gin.Context) {
	numPasswordsStr := c.Query("num")
	numPasswords, err := strconv.Atoi(numPasswordsStr)
	if err != nil || numPasswords < 1 || numPasswords > maxNumPasswords {
		numPasswords = defaultNumPasswords
	}
	passwords, err := passwordGenerator.GeneratePasswords(numPasswords)
	if err != nil {
		c.String(http.StatusInternalServerError, fmt.Sprintf("Error: %s", err.Error()))
		return
	}
	passwordData = passwords
	jsonBytes, err := jsoniter.ConfigCompatibleWithStandardLibrary.Marshal(passwordData)

	if err != nil {
		c.String(http.StatusInternalServerError, fmt.Sprintf("Error: %s", err.Error()))
		return
	}

	c.Data(http.StatusOK, "application/json", jsonBytes)
}
