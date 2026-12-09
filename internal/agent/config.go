package agent

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type WiFiConfig struct {
	Enabled               bool   `yaml:"enabled"`
	SSID                  string `yaml:"ssid"`
	Password              string `yaml:"password"`
	Auth                  string `yaml:"auth"`   // open, WPA2PSK, WPA3SAE
	Cipher                string `yaml:"cipher"` // none, AES, TKIP
	Interface             string `yaml:"interface"`
	TimeoutSeconds        int    `yaml:"timeout_seconds"`
	SkipIfServerReachable bool   `yaml:"skip_if_server_reachable"`
}

type SSHConfig struct {
	ListenAddr           string `yaml:"listen_addr"`
	Username             string `yaml:"username"`
	Shell                string `yaml:"shell"`
	AuthorizedKeysPath   string `yaml:"authorized_keys_path"`
	HostKeyPath          string `yaml:"host_key_path"`
	DisableWinPEFirewall bool   `yaml:"disable_winpe_firewall"`
}

type DeviceConfig struct {
	Name        string `yaml:"name"`
	AdvertiseIP string `yaml:"advertise_ip"`
}

type NotifyConfig struct {
	ConsoleBeep     bool `yaml:"console_beep"`
	WindowsPopup    bool `yaml:"windows_popup"`
	OncePerIP       bool `yaml:"once_per_ip"`
	CooldownSeconds int  `yaml:"cooldown_seconds"`
}

type Config struct {
	ServerURL                string       `yaml:"server_url"`
	WiFi                     WiFiConfig   `yaml:"wifi"`
	SSH                      SSHConfig    `yaml:"ssh"`
	Device                   DeviceConfig `yaml:"device"`
	Notify                   NotifyConfig `yaml:"notify"`
	HeartbeatIntervalSeconds int          `yaml:"heartbeat_interval_seconds"`
}

func DefaultConfig() Config {
	return Config{
		ServerURL: "http://192.168.1.10:8080",
		WiFi: WiFiConfig{
			Enabled:        true,
			Auth:           "WPA2PSK",
			Cipher:         "AES",
			TimeoutSeconds: 30,
		},
		SSH: SSHConfig{
			ListenAddr:         "0.0.0.0:22",
			Username:           "peadmin",
			AuthorizedKeysPath: "authorized_keys",
			HostKeyPath:        "ssh_host_ed25519_key",
		},
		Notify: NotifyConfig{
			ConsoleBeep:     true,
			WindowsPopup:    true,
			OncePerIP:       true,
			CooldownSeconds: 300,
		},
		HeartbeatIntervalSeconds: 30,
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read agent config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse agent config %q: %w", path, err)
	}

	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if cfg.ServerURL == "" {
		return cfg, fmt.Errorf("server_url is required in config")
	}
	if cfg.SSH.ListenAddr == "" {
		cfg.SSH.ListenAddr = "0.0.0.0:22"
	}
	if cfg.SSH.Username == "" {
		cfg.SSH.Username = "peadmin"
	}
	if cfg.SSH.AuthorizedKeysPath == "" {
		cfg.SSH.AuthorizedKeysPath = "authorized_keys"
	}
	if cfg.SSH.HostKeyPath == "" {
		cfg.SSH.HostKeyPath = "ssh_host_ed25519_key"
	}
	if cfg.WiFi.TimeoutSeconds <= 0 {
		cfg.WiFi.TimeoutSeconds = 30
	}
	if cfg.WiFi.Auth == "" {
		if cfg.WiFi.Password == "" {
			cfg.WiFi.Auth = "open"
		} else {
			cfg.WiFi.Auth = "WPA2PSK"
		}
	}
	if cfg.WiFi.Cipher == "" {
		if strings.EqualFold(cfg.WiFi.Auth, "open") {
			cfg.WiFi.Cipher = "none"
		} else {
			cfg.WiFi.Cipher = "AES"
		}
	}
	if cfg.Notify.CooldownSeconds <= 0 {
		cfg.Notify.CooldownSeconds = 300
	}
	if cfg.HeartbeatIntervalSeconds <= 0 {
		cfg.HeartbeatIntervalSeconds = 30
	}
	return cfg, nil
}

// ListenPort extracts the numeric port from SSH.ListenAddr.
func (c Config) ListenPort() int {
	_, portStr, err := net.SplitHostPort(c.SSH.ListenAddr)
	if err != nil {
		return 22
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 {
		return 22
	}
	return p
}

// ResolveShell finds the best available shell, preferring portable pwsh next to the executable or in PATH.
func ResolveShell(configured string) (shellPath string, shellKind string) {
	if strings.TrimSpace(configured) != "" {
		p := strings.TrimSpace(configured)
		if !filepath.IsAbs(p) {
			if _, err := os.Stat(p); err != nil {
				if exe, err := os.Executable(); err == nil {
					cand := filepath.Join(filepath.Dir(exe), p)
					if _, err := os.Stat(cand); err == nil {
						p = cand
					}
				}
			}
		}
		return p, classifyShell(p)
	}

	if runtime.GOOS == "windows" {
		// Check portable pwsh placed next to pe-agent.exe (e.g. .\pwsh\pwsh.exe)
		if exe, err := os.Executable(); err == nil {
			exeDir := filepath.Dir(exe)
			for _, rel := range []string{
				filepath.Join(exeDir, "pwsh", "pwsh.exe"),
				filepath.Join(exeDir, "pwsh.exe"),
			} {
				if _, err := os.Stat(rel); err == nil {
					return rel, "pwsh"
				}
			}
		}
	}

	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{"pwsh.exe", "powershell.exe", "cmd.exe"}
	} else {
		candidates = []string{"pwsh", "bash", "sh"}
	}

	for _, name := range candidates {
		if p, err := exec.LookPath(name); err == nil {
			return p, classifyShell(p)
		}
	}

	if runtime.GOOS == "windows" {
		return "powershell.exe", "powershell"
	}
	return "/bin/sh", "sh"
}

func classifyShell(path string) string {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasPrefix(base, "pwsh"):
		return "pwsh"
	case strings.HasPrefix(base, "powershell"):
		return "powershell"
	case strings.HasPrefix(base, "cmd"):
		return "cmd"
	case strings.HasPrefix(base, "bash"):
		return "bash"
	default:
		return "sh"
	}
}
