package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"pe-remote-ssh/internal/server"
)

func main() {
	configPath := flag.String("config", "", "path to server YAML config file (optional)")
	listenOverride := flag.String("listen", "", "override listen address (e.g. :8080)")
	flag.Parse()

	cfgPath := *configPath
	if cfgPath == "" {
		if _, err := os.Stat("server.yaml"); err == nil {
			cfgPath = "server.yaml"
		} else if exe, err := os.Executable(); err == nil {
			candidate := filepath.Join(filepath.Dir(exe), "server.yaml")
			if _, err := os.Stat(candidate); err == nil {
				cfgPath = candidate
			}
		}
	}

	cfg, err := server.LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("Failed to load server config: %v", err)
	}
	if *listenOverride != "" {
		cfg.ListenAddr = *listenOverride
	}

	store, err := server.NewStore(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize state store: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Background cleanup for expired 24h keys & devices.
	go func() {
		ticker := time.NewTicker(time.Duration(cfg.CleanupIntervalSeconds) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if removed := store.CleanupExpired(); removed > 0 {
					log.Printf("[SERVER] Purged %d expired device/key records", removed)
				}
			}
		}
	}()

	httpHandler := server.NewHTTPServer(cfg, store).Handler()
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		log.Printf("[SERVER] Shutting down...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Printf("============================================================")
	log.Printf("  PE Remote SSH Coordination Server")
	log.Printf("  Listening on: %s", cfg.ListenAddr)
	log.Printf("  Key TTL:      %d hours", cfg.KeyTTLHours)
	if cfg.PublicBaseURL != "" {
		log.Printf("  Public URL:   %s", cfg.PublicBaseURL)
	} else {
		log.Printf("  Public URL:   (auto-detected from request Host)")
	}
	log.Printf("============================================================")

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
}
