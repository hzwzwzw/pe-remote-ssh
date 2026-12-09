package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"pe-remote-ssh/internal/agent"
)

func main() {
	agent.InitConsoleUTF8()

	configPath := flag.String("config", "", "path to agent YAML config file (default: agent.yaml)")
	flag.Parse()

	cfgPath := resolveConfigPath(*configPath)
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("[AGENT] Failed to load config (%s): %v", cfgPath, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Step 1: Connect to the configured Wi-Fi SSID (Windows/WinPE).
	if err := agent.ConnectWiFi(cfg); err != nil {
		log.Fatalf("[AGENT] Wi-Fi connection failed: %v", err)
	}

	// Optional: disable WinPE firewall if configured.
	agent.MaybeDisableWinPEFirewall(cfg)

	// Step 2: Detect pwsh (or fallback shell) and register with server to get one-time public key.
	shellPath, shellKind := agent.ResolveShell(cfg.SSH.Shell)
	if shellKind != "pwsh" {
		log.Printf("[AGENT] Notice: pwsh not found in PATH, using fallback shell: %s (%s)", shellPath, shellKind)
	} else {
		log.Printf("[AGENT] Using PowerShell 7: %s", shellPath)
	}

	regResp, detectedIP, err := agent.RegisterAndWriteAuthorizedKeys(ctx, cfg, shellKind)
	if err != nil {
		log.Fatalf("[AGENT] Failed to register with server %s: %v", cfg.ServerURL, err)
	}

	log.Printf("[AGENT] One-time public key written to %s", cfg.SSH.AuthorizedKeysPath)

	// Step 3: Start pwsh-based SSH server (with SFTP + legacy SCP support & new-connection alerts).
	sshSrv, err := agent.NewSSHServer(cfg, shellPath, shellKind, regResp.ExpiresAt)
	if err != nil {
		log.Fatalf("[AGENT] Failed to initialize SSH server: %v", err)
	}

	agent.StartHeartbeatLoop(ctx, cfg, regResp.DeviceID, sshSrv.ActiveConnections)

	fmt.Println("============================================================")
	fmt.Println("  PE 受控端已就绪，等待工程师工作机连接")
	fmt.Printf("  设备 ID:     %s\n", regResp.DeviceID)
	fmt.Printf("  本机 IP:     %s\n", detectedIP)
	fmt.Printf("  SSH 监听:    %s (用户: %s)\n", cfg.SSH.ListenAddr, cfg.SSH.Username)
	fmt.Printf("  Shell 环境:  %s (%s)\n", shellKind, shellPath)
	fmt.Printf("  SCP / SFTP:  已启用\n")
	fmt.Printf("  公钥文件:    %s\n", cfg.SSH.AuthorizedKeysPath)
	fmt.Printf("  密钥指纹:    %s\n", regResp.KeyFingerprint)
	fmt.Printf("  有效期至:    %s\n", regResp.ExpiresAt.Local().Format("2006-01-02 15:04:05"))
	fmt.Println("============================================================")

	if err := sshSrv.ListenAndServe(ctx); err != nil {
		log.Fatalf("[AGENT] SSH server error: %v", err)
	}
	log.Printf("[AGENT] Stopped cleanly.")
}

func resolveConfigPath(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	if _, err := os.Stat("agent.yaml"); err == nil {
		return "agent.yaml"
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "agent.yaml")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "agent.yaml"
}
