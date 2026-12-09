package server

import (
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config defines settings for the LAN coordination web server.
type Config struct {
	ListenAddr             string `yaml:"listen_addr"`
	PublicBaseURL          string `yaml:"public_base_url"`
	KeyTTLHours            int    `yaml:"key_ttl_hours"`
	StateFile              string `yaml:"state_file"`
	CleanupIntervalSeconds int    `yaml:"cleanup_interval_seconds"`
	OnlineTimeoutSeconds   int    `yaml:"online_timeout_seconds"`
}

func DefaultConfig() Config {
	return Config{
		ListenAddr:             ":8080",
		PublicBaseURL:          "",
		KeyTTLHours:            24,
		StateFile:              "data/state.json",
		CleanupIntervalSeconds: 60,
		OnlineTimeoutSeconds:   90,
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.KeyTTLHours <= 0 {
		cfg.KeyTTLHours = 24
	}
	if cfg.CleanupIntervalSeconds <= 0 {
		cfg.CleanupIntervalSeconds = 60
	}
	if cfg.OnlineTimeoutSeconds <= 0 {
		cfg.OnlineTimeoutSeconds = 90
	}
	return cfg, nil
}

func (c Config) KeyTTL() time.Duration {
	return time.Duration(c.KeyTTLHours) * time.Hour
}
