package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMaxBody       int64 = 1 << 20
	defaultMaxUpstream   int64 = 4 << 20
	defaultMaxConcurrent       = 4
)

type Config struct {
	Listen           string
	APIKey           string
	SessionFile      string
	MaxBodyBytes     int64
	MaxUpstreamBytes int64
	MaxConcurrent    int
}

func LoadConfig(in Config) (Config, error) {
	host, _, err := net.SplitHostPort(in.Listen)
	if err != nil {
		return Config{}, fmt.Errorf("invalid listen address: %w", err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return Config{}, errors.New("listen address must be loopback")
	}
	if len(in.APIKey) < 16 {
		return Config{}, errors.New("API key must contain at least 16 characters")
	}
	if in.MaxBodyBytes == 0 {
		in.MaxBodyBytes = defaultMaxBody
	}
	if in.MaxUpstreamBytes == 0 {
		in.MaxUpstreamBytes = defaultMaxUpstream
	}
	if in.MaxConcurrent == 0 {
		in.MaxConcurrent = defaultMaxConcurrent
	}
	if in.MaxBodyBytes <= 0 || in.MaxBodyBytes > 16<<20 || in.MaxUpstreamBytes <= 0 || in.MaxUpstreamBytes > 64<<20 || in.MaxConcurrent < 1 || in.MaxConcurrent > 64 {
		return Config{}, errors.New("invalid resource limits")
	}
	return in, nil
}

type Server struct {
	cfg      Config
	upstream Upstream
	sem      chan struct{}
}

func NewServer(cfg Config, upstream Upstream) *Server {
	return &Server{cfg: cfg, upstream: upstream, sem: make(chan struct{}, cfg.MaxConcurrent)}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch {
	case r.URL.Path == "/v1/chat/completions" && r.Method == http.MethodPost:
		s.handleChat(w, r)
	case r.URL.Path == "/v1/models" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": []any{}})
	case r.URL.Path == "/health" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) authorized(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" && !sameOrigin(origin, r.Host) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return false
	}
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) || subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, prefix)), []byte(s.cfg.APIKey)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func sameOrigin(origin, host string) bool {
	normalized := strings.ToLower(origin)
	return strings.EqualFold(strings.TrimPrefix(strings.TrimPrefix(normalized, "https://"), "http://"), host)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message, "type": "venice_proxy_error"}})
}

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		writeError(w, http.StatusTooManyRequests, "too many concurrent requests")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	body, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read request")
		return
	}
	if int64(len(body)) > s.cfg.MaxBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	var req ChatRequest
	if err := decodeStrictJSON(body, &req, true); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	upstreamReq, err := BuildUpstreamRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.upstream == nil {
		writeError(w, http.StatusServiceUnavailable, "upstream is not configured")
		return
	}
	stream, err := s.upstream.Chat(ctx, upstreamReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	result, err := CollectStream(ctx, stream, s.cfg.MaxUpstreamBytes)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream stream failed")
		return
	}
	if len(req.Tools) > 0 {
		reply, err := ParseToolReply([]byte(result.Text), req.Tools)
		if err != nil {
			writeError(w, http.StatusBadGateway, "model returned an invalid tool response")
			return
		}
		if err := EnforceToolChoice(req.ToolChoice, reply); err != nil {
			writeError(w, http.StatusBadGateway, "model violated tool_choice")
			return
		}
		writeChatResult(w, req, result, &reply)
		return
	}
	if looksLikeToolEnvelope(result.Text) {
		reply, err := ParseToolReply([]byte(result.Text), nil)
		if err == nil {
			writeChatResult(w, req, result, &reply)
			return
		}
	}
	writeChatResult(w, req, result, nil)
}

func looksLikeToolEnvelope(text string) bool {
	trimmed := strings.TrimSpace(text)
	return strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"tool_calls"`) && strings.Contains(trimmed, `"status"`)
}

func writeChatResult(w http.ResponseWriter, req ChatRequest, result StreamResult, reply *ToolReply) {
	content := result.Text
	finish := "stop"
	calls := []any{}
	if reply != nil {
		content = reply.Content
		if len(reply.ToolCalls) > 0 {
			finish = "tool_calls"
			for _, call := range reply.ToolCalls {
				calls = append(calls, map[string]any{
					"id": call.ID, "type": "function",
					"function": map[string]any{"name": call.Name, "arguments": string(call.Arguments)},
				})
			}
		}
	}
	var messageContent any = content
	if len(calls) > 0 && content == "" {
		messageContent = nil
	}
	message := map[string]any{"role": "assistant", "content": messageContent}
	if len(calls) > 0 {
		message["tool_calls"] = calls
	}
	created := time.Now().Unix()
	if req.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		writeChunk := func(delta map[string]any, finishReason any) {
			chunk := map[string]any{
				"id": "chatcmpl-venice", "object": "chat.completion.chunk", "created": created, "model": req.Model,
				"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finishReason}},
			}
			data, _ := json.Marshal(chunk)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
		}
		if len(calls) > 0 {
			writeChunk(map[string]any{"role": "assistant", "content": ""}, nil)
			for i, call := range calls {
				callMap := call.(map[string]any)
				writeChunk(map[string]any{"tool_calls": []any{map[string]any{
					"index": i, "id": callMap["id"], "type": "function", "function": callMap["function"],
				}}}, nil)
			}
			writeChunk(map[string]any{}, finish)
		} else {
			writeChunk(map[string]any{"role": "assistant", "content": content}, nil)
			writeChunk(map[string]any{}, finish)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": "chatcmpl-venice", "object": "chat.completion", "created": created, "model": req.Model,
		"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}},
	})
}

type Session struct {
	Client     string `json:"client,omitempty"`
	VeniceAuth string `json:"veniceAuth,omitempty"`
	UserAgent  string `json:"userAgent"`
	SessionID  string `json:"sessionId,omitempty"`
	UID        string `json:"uid,omitempty"`
	Email      string `json:"email,omitempty"`
	Access     string `json:"access,omitempty"`
	Expires    int64  `json:"expires,omitempty"`
}

func LoadSession(path string) (Session, error) {
	var s Session
	info, err := os.Lstat(path)
	if err != nil {
		return s, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return s, errors.New("session file must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return s, errors.New("session file is accessible by group or others")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if len(data) > 1<<20 {
		return s, errors.New("session file too large")
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("invalid session: %w", err)
	}
	if s.UserAgent == "" || (s.Client == "" && s.VeniceAuth == "") {
		return s, errors.New("session is incomplete")
	}
	return s, nil
}

type sessionTempFile interface {
	Name() string
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

type saveSessionOps struct {
	marshal    func(any) ([]byte, error)
	mkdirAll   func(string, os.FileMode) error
	createTemp func(dir, pattern string) (sessionTempFile, error)
	remove     func(string) error
	rename     func(oldPath, newPath string) error
}

func defaultSaveSessionOps() saveSessionOps {
	return saveSessionOps{
		marshal:  json.Marshal,
		mkdirAll: os.MkdirAll,
		createTemp: func(dir, pattern string) (sessionTempFile, error) {
			return os.CreateTemp(dir, pattern)
		},
		remove: os.Remove,
		rename: os.Rename,
	}
}

func SaveSession(path string, s Session) error {
	return saveSessionWithOps(path, s, defaultSaveSessionOps())
}

func saveSessionWithOps(path string, s Session, ops saveSessionOps) error {
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("session parent must be a real directory")
		}
		if info.Mode().Perm() != 0o700 {
			return errors.New("session parent has unsafe permissions; expected 0700")
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if err := ops.mkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := ops.marshal(s)
	if err != nil {
		return err
	}
	f, err := ops.createTemp(dir, ".session-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer ops.remove(tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return ops.rename(tmp, path)
}
