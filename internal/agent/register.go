package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pe-remote-ssh/internal/common"
)

// DetectOutboundIP finds the local LAN IPv4 address used to reach serverURL and its MAC address.
func DetectOutboundIP(serverURL string) (ip string, mac string) {
	u, err := url.Parse(serverURL)
	if err == nil && u.Host != "" {
		host := u.Host
		if !strings.Contains(host, ":") {
			if u.Scheme == "https" {
				host += ":443"
			} else {
				host += ":80"
			}
		}
		if conn, err := net.DialTimeout("udp", host, 2*time.Second); err == nil {
			defer conn.Close()
			if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
				if v4 := ua.IP.To4(); v4 != nil {
					ip = v4.String()
					mac = findMACForIP(v4)
					return ip, mac
				}
			}
		}
	}

	// Fallback: inspect network interfaces.
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || (v4[0] == 169 && v4[1] == 254) {
				continue
			}
			return v4.String(), iface.HardwareAddr.String()
		}
	}
	return "", ""
}

func findMACForIP(target net.IP) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.Equal(target) {
				return iface.HardwareAddr.String()
			}
		}
	}
	return ""
}

// RegisterAndWriteAuthorizedKeys registers this machine with the LAN server, obtains a
// 24-hour one-time public key, and writes it to the configured authorized_keys file.
func RegisterAndWriteAuthorizedKeys(ctx context.Context, cfg Config, shellKind string) (*common.RegisterResponse, string, error) {
	hostname, _ := os.Hostname()
	ip := strings.TrimSpace(cfg.Device.AdvertiseIP)
	detectedIP, mac := DetectOutboundIP(cfg.ServerURL)
	if ip == "" {
		ip = detectedIP
	}

	reqBody := common.RegisterRequest{
		Hostname:   hostname,
		DeviceName: cfg.Device.Name,
		IP:         ip,
		SSHPort:    cfg.ListenPort(),
		SSHUser:    cfg.SSH.Username,
		OSEnv:      DetectOSEnv(),
		Shell:      shellKind,
		MAC:        mac,
		SSID:       cfg.WiFi.SSID,
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, ip, err
	}

	endpoint := cfg.ServerURL + "/api/devices/register"
	client := &http.Client{Timeout: 10 * time.Second}

	var lastErr error
	for attempt := 1; attempt <= 5; attempt++ {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, ip, err
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(httpReq)
		if err != nil {
			lastErr = err
			log.Printf("[REG] Attempt %d/5 failed contacting %s: %v", attempt, endpoint, err)
			select {
			case <-ctx.Done():
				return nil, ip, ctx.Err()
			case <-time.After(2 * time.Second):
				continue
			}
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("server returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			log.Printf("[REG] Attempt %d/5 rejected: %v", attempt, lastErr)
			select {
			case <-ctx.Done():
				return nil, ip, ctx.Err()
			case <-time.After(2 * time.Second):
				continue
			}
		}

		var regResp common.RegisterResponse
		if err := json.Unmarshal(body, &regResp); err != nil {
			return nil, ip, fmt.Errorf("decode register response: %w", err)
		}
		if strings.TrimSpace(regResp.PublicKey) == "" {
			return nil, ip, fmt.Errorf("server returned empty public key")
		}

		if err := WriteAuthorizedKeys(cfg.SSH.AuthorizedKeysPath, &regResp); err != nil {
			return nil, ip, fmt.Errorf("write authorized_keys: %w", err)
		}
		return &regResp, ip, nil
	}

	return nil, ip, fmt.Errorf("failed to register after 5 attempts: %w", lastErr)
}

// WriteAuthorizedKeys writes the one-time public key to authorized_keys.
func WriteAuthorizedKeys(path string, reg *common.RegisterResponse) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	content := fmt.Sprintf("# PE Remote SSH one-time key | device_id=%s | expires_at=%s\n%s\n",
		reg.DeviceID, reg.ExpiresAt.Format(time.RFC3339), strings.TrimSpace(reg.PublicKey))
	return os.WriteFile(path, []byte(content), 0o600)
}

// StartHeartbeatLoop periodically notifies the server that this device is still alive.
func StartHeartbeatLoop(ctx context.Context, cfg Config, deviceID string, activeSessionsFn func() int) {
	interval := time.Duration(cfg.HeartbeatIntervalSeconds) * time.Second
	ticker := time.NewTicker(interval)
	client := &http.Client{Timeout: 5 * time.Second}
	endpoint := fmt.Sprintf("%s/api/devices/%s/heartbeat", cfg.ServerURL, deviceID)

	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ip := strings.TrimSpace(cfg.Device.AdvertiseIP)
				if ip == "" {
					ip, _ = DetectOutboundIP(cfg.ServerURL)
				}
				hb := common.HeartbeatRequest{
					IP:             ip,
					ActiveSessions: activeSessionsFn(),
				}
				data, _ := json.Marshal(hb)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
				if err != nil {
					continue
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
				}
			}
		}
	}()
}
