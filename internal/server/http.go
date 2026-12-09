package server

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"pe-remote-ssh/internal/common"
)

//go:embed web/index.html
var webFS embed.FS

type HTTPServer struct {
	cfg   Config
	store *Store
	mux   *http.ServeMux
}

func NewHTTPServer(cfg Config, store *Store) *HTTPServer {
	s := &HTTPServer{
		cfg:   cfg,
		store: store,
		mux:   http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *HTTPServer) Handler() http.Handler {
	return s.mux
}

func (s *HTTPServer) routes() {
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/devices/register", s.handleRegister)
	s.mux.HandleFunc("POST /api/devices/{id}/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("GET /api/devices", s.handleListDevices)
	s.mux.HandleFunc("POST /api/devices/{id}/claim", s.handleClaimDevice)
	s.mux.HandleFunc("GET /api/keys/{token}/download", s.handleDownloadKey)
	s.mux.HandleFunc("DELETE /api/keys/{token}", s.handleRevokeKey)
}

func (s *HTTPServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "failed to load UI", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *HTTPServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	avail, claimed := s.store.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"available": avail,
		"claimed":   claimed,
		"time":      time.Now().Format(time.RFC3339),
	})
}

func (s *HTTPServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req common.RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	if strings.TrimSpace(req.IP) == "" {
		req.IP = extractClientIP(r)
	}

	resp, err := s.store.Register(req)
	if err != nil {
		log.Printf("[SERVER] register error: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to generate one-time keypair")
		return
	}

	log.Printf("[SERVER] registered device id=%s host=%s ip=%s:%d env=%s shell=%s expires=%s",
		resp.DeviceID, req.Hostname, req.IP, req.SSHPort, req.OSEnv, req.Shell, resp.ExpiresAt.Format(time.RFC3339))
	writeJSON(w, http.StatusCreated, resp)
}

func (s *HTTPServer) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	var req common.HeartbeatRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)

	if err := s.store.Heartbeat(deviceID, req); err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrExpired) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *HTTPServer) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devices := s.store.ListAvailable()
	avail, claimed := s.store.Stats()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": devices,
		"stats": map[string]int{
			"available": avail,
			"claimed":   claimed,
		},
		"server_time": time.Now(),
	})
}

func (s *HTTPServer) handleClaimDevice(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	clientIP := extractClientIP(r)

	res, err := s.store.Claim(deviceID, clientIP)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "设备不存在或已被清理")
		case errors.Is(err, ErrAlreadyClaimed):
			writeError(w, http.StatusConflict, "该设备已被其他工作机占用")
		case errors.Is(err, ErrExpired):
			writeError(w, http.StatusGone, "该设备一次性密钥已超过24小时有效期")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	baseURL := s.resolveBaseURL(r)
	privateDL := fmt.Sprintf("%s/api/keys/%s/download", baseURL, res.ClaimToken)
	sshCmd, scpUp, scpDown, agentPrompt := BuildSSHCommands(res.Device, res.KeyFilename, privateDL)

	log.Printf("[SERVER] device id=%s (%s) claimed by workstation %s; removed from public pool",
		res.Device.DeviceID, res.Device.IP, clientIP)

	resp := common.ClaimResponse{
		DeviceID:              res.Device.DeviceID,
		Hostname:              res.Device.Hostname,
		DeviceName:            res.Device.DeviceName,
		IP:                    res.Device.IP,
		SSHPort:               res.Device.SSHPort,
		SSHUser:               res.Device.SSHUser,
		OSEnv:                 res.Device.OSEnv,
		Shell:                 res.Device.Shell,
		KeyFilename:           res.KeyFilename,
		KeyFingerprint:        res.Device.KeyFingerprint,
		PublicKey:             res.Device.PublicKey,
		PrivateKeyDownloadURL: privateDL,
		SSHCommand:            sshCmd,
		SCPCommandUpload:      scpUp,
		SCPCommandDownload:    scpDown,
		AgentPrompt:           agentPrompt,
		ClaimToken:            res.ClaimToken,
		ClaimedAt:             res.Device.ClaimedAt,
		ExpiresAt:             res.Device.ExpiresAt,
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

func (s *HTTPServer) handleDownloadKey(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	filename, pemContent, err := s.store.GetPrivateKey(token)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "私钥不存在或已被销毁")
		case errors.Is(err, ErrExpired):
			writeError(w, http.StatusGone, "私钥已超过24小时有效期并已销毁")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(pemContent))
}

func (s *HTTPServer) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if err := s.store.RevokeClaimedKey(token); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "私钥下载链接已不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[SERVER] private key download token manually revoked by %s", extractClientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "destroyed"})
}

func (s *HTTPServer) resolveBaseURL(r *http.Request) string {
	if base := NormalizeBaseURL(s.cfg.PublicBaseURL); base != "" {
		return base
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "127.0.0.1:8080"
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func extractClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
