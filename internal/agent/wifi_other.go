//go:build !windows

package agent

import (
	"log"
	"strings"
)

// ConnectWiFi is a no-op stub on non-Windows platforms (for local Linux testing).
func ConnectWiFi(cfg Config) error {
	if cfg.WiFi.Enabled && strings.TrimSpace(cfg.WiFi.SSID) != "" {
		log.Printf("[WIFI] Non-Windows platform detected; skipping netsh wlan connect for SSID %q", cfg.WiFi.SSID)
	}
	return nil
}

func MaybeDisableWinPEFirewall(cfg Config) {}
