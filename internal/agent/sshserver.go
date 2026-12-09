package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type SSHServer struct {
	cfg           Config
	shellPath     string
	shellKind     string
	expiresAt     time.Time
	sshConfig     *ssh.ServerConfig
	listener      net.Listener
	activeConns   atomic.Int32
	notifier      *ConnectionNotifier
	onNewConnHook func(remoteAddr, username string, active int)
	mu            sync.Mutex
}

func NewSSHServer(cfg Config, shellPath, shellKind string, expiresAt time.Time) (*SSHServer, error) {
	hostSigner, err := loadOrCreateHostKey(cfg.SSH.HostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("prepare host key: %w", err)
	}

	srv := &SSHServer{
		cfg:       cfg,
		shellPath: shellPath,
		shellKind: shellKind,
		expiresAt: expiresAt,
		notifier:  NewConnectionNotifier(cfg.Notify),
	}

	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !srv.expiresAt.IsZero() && time.Now().After(srv.expiresAt) {
				log.Printf("[SSH] Rejected %s from %s: one-time key expired at %s",
					conn.User(), conn.RemoteAddr(), srv.expiresAt.Format(time.RFC3339))
				return nil, fmt.Errorf("one-time key expired")
			}
			if srv.cfg.SSH.Username != "" && conn.User() != srv.cfg.SSH.Username {
				log.Printf("[SSH] Rejected unknown user %q from %s (expected %q)",
					conn.User(), conn.RemoteAddr(), srv.cfg.SSH.Username)
				return nil, fmt.Errorf("invalid username")
			}
			if !srv.isAuthorizedKey(key) {
				log.Printf("[SSH] Rejected unauthorized public key for %s from %s", conn.User(), conn.RemoteAddr())
				return nil, fmt.Errorf("unauthorized public key")
			}
			return &ssh.Permissions{
				Extensions: map[string]string{
					"pubkey-fp": ssh.FingerprintSHA256(key),
				},
			}, nil
		},
	}
	sshCfg.AddHostKey(hostSigner)
	srv.sshConfig = sshCfg
	return srv, nil
}

// SetNewConnectionHook allows overriding or observing new connection alerts (useful in tests).
func (s *SSHServer) SetNewConnectionHook(fn func(remoteAddr, username string, active int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onNewConnHook = fn
}

func (s *SSHServer) ActiveConnections() int {
	return int(s.activeConns.Load())
}

func (s *SSHServer) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return s.cfg.SSH.ListenAddr
	}
	return s.listener.Addr().String()
}

func (s *SSHServer) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.SSH.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.SSH.ListenAddr, err)
	}
	return s.Serve(ctx, ln)
}

func (s *SSHServer) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("[SSH] Server listening on %s (shell=%s [%s], user=%s, sftp/scp=enabled)",
		ln.Addr().String(), s.shellPath, s.shellKind, s.cfg.SSH.Username)

	for {
		tcpConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("[SSH] Accept error: %v", err)
			continue
		}
		go s.handleConn(ctx, tcpConn)
	}
}

func (s *SSHServer) handleConn(ctx context.Context, netConn net.Conn) {
	sshConn, chans, reqs, err := ssh.NewServerConn(netConn, s.sshConfig)
	if err != nil {
		log.Printf("[SSH] Handshake failed from %s: %v", netConn.RemoteAddr(), err)
		return
	}
	defer sshConn.Close()

	active := int(s.activeConns.Add(1))
	defer func() {
		rem := int(s.activeConns.Add(-1))
		s.notifier.OnDisconnect(sshConn.RemoteAddr().String(), rem)
	}()

	// Notify operator on new workstation connection (deduplicated per client IP so
	// repeated `ssh exec` calls from an AI Agent do not flood popups or alerts).
	s.mu.Lock()
	hook := s.onNewConnHook
	s.mu.Unlock()
	if hook != nil {
		hook(sshConn.RemoteAddr().String(), sshConn.User(), active)
	} else {
		s.notifier.OnConnect(sshConn.RemoteAddr().String(), sshConn.User(), active)
	}

	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Printf("[SSH] Failed to accept channel: %v", err)
			continue
		}
		go s.handleSession(ctx, sshConn.RemoteAddr().String(), channel, requests)
	}

	log.Printf("[SSH] Connection closed from %s", sshConn.RemoteAddr())
}

func (s *SSHServer) handleSession(ctx context.Context, remoteAddr string, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()

	var envVars []string

	for req := range requests {
		switch req.Type {
		case "env":
			var kv struct {
				Name  string
				Value string
			}
			if err := ssh.Unmarshal(req.Payload, &kv); err == nil && kv.Name != "" {
				envVars = append(envVars, kv.Name+"="+kv.Value)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "pty-req":
			// Accept PTY requests cleanly so interactive ssh clients do not fail.
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "window-change":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "subsystem":
			var sub struct {
				Name string
			}
			if err := ssh.Unmarshal(req.Payload, &sub); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if sub.Name == "sftp" {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				log.Printf("[SSH] [%s] SFTP/SCP subsystem session started", remoteAddr)
				s.handleSFTP(ch)
				return
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return

		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

			if IsLegacySCPCommand(payload.Command) {
				log.Printf("[SSH] [%s] Legacy SCP command: %s", remoteAddr, payload.Command)
				err := HandleLegacySCP(payload.Command, ch)
				exitCode := uint32(0)
				if err != nil {
					log.Printf("[SSH] [%s] Legacy SCP error: %v", remoteAddr, err)
					exitCode = 1
				}
				sendExitStatus(ch, exitCode)
				return
			}

			log.Printf("[SSH] [%s] Exec (%s): %s", remoteAddr, s.shellKind, truncateLog(payload.Command, 160))
			exitCode := s.runExecCommand(ctx, payload.Command, envVars, ch)
			sendExitStatus(ch, exitCode)
			return

		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			log.Printf("[SSH] [%s] Interactive shell (%s) started", remoteAddr, s.shellKind)
			exitCode := s.runInteractiveShell(ctx, envVars, ch)
			sendExitStatus(ch, exitCode)
			return

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *SSHServer) handleSFTP(ch ssh.Channel) {
	server, err := sftp.NewServer(ch)
	if err != nil {
		log.Printf("[SFTP] init error: %v", err)
		sendExitStatus(ch, 1)
		return
	}
	err = server.Serve()
	exitCode := uint32(0)
	if err != nil && !errors.Is(err, io.EOF) {
		log.Printf("[SFTP] serve error: %v", err)
		exitCode = 1
	}
	// Send SSH exit-status BEFORE closing the channel so OpenSSH scp/sftp sees exit status 0.
	sendExitStatus(ch, exitCode)
	_ = server.Close()
}

func (s *SSHServer) runExecCommand(ctx context.Context, command string, envVars []string, ch ssh.Channel) uint32 {
	cmd := s.buildExecCmd(ctx, command)
	cmd.Env = append(os.Environ(), envVars...)
	stdoutW := NewUTF8ConvertingWriter(ch)
	stderrW := NewUTF8ConvertingWriter(ch.Stderr())
	cmd.Stdin = ch
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	err := cmd.Run()
	_ = stdoutW.Flush()
	_ = stderrW.Flush()

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return uint32(exitErr.ExitCode())
		}
		_, _ = fmt.Fprintf(ch.Stderr(), "failed to execute command with %s: %v\n", s.shellPath, err)
		return 1
	}
	return 0
}

func (s *SSHServer) runInteractiveShell(ctx context.Context, envVars []string, ch ssh.Channel) uint32 {
	var cmd *exec.Cmd
	switch s.shellKind {
	case "pwsh", "powershell":
		cmd = exec.CommandContext(ctx, s.shellPath, "-NoLogo", "-NoExit", "-Command", pwshEncodingPreamble())
	case "cmd":
		cmd = exec.CommandContext(ctx, s.shellPath, "/K", "chcp 65001 >nul")
	default:
		cmd = exec.CommandContext(ctx, s.shellPath)
	}
	cmd.Env = append(os.Environ(), envVars...)
	stdoutW := NewUTF8ConvertingWriter(ch)
	stderrW := NewUTF8ConvertingWriter(ch.Stderr())
	cmd.Stdin = ch
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	err := cmd.Run()
	_ = stdoutW.Flush()
	_ = stderrW.Flush()

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return uint32(exitErr.ExitCode())
		}
		_, _ = fmt.Fprintf(ch.Stderr(), "failed to start interactive shell %s: %v\n", s.shellPath, err)
		return 1
	}
	return 0
}

func pwshEncodingPreamble() string {
	// On Simplified Chinese Windows/WinPE (OEM CP 936), native commands like netsh/ipconfig/diskpart
	// emit GBK when stdout is piped. Keep pwsh aligned with CP936 so pwsh doesn't corrupt GBK into U+FFFD,
	// and let pe-agent's UTF8ConvertingWriter transcode GB18030 -> UTF-8 cleanly over SSH.
	if SystemOEMCodePage() == 936 {
		return "try { [System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance); $e = [System.Text.Encoding]::GetEncoding(936); $OutputEncoding = $e; [Console]::OutputEncoding = $e; [Console]::InputEncoding = $e } catch { $u = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = $u; [Console]::OutputEncoding = $u; [Console]::InputEncoding = $u }"
	}
	return "$u = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = $u; [Console]::OutputEncoding = $u; [Console]::InputEncoding = $u"
}

func (s *SSHServer) buildExecCmd(ctx context.Context, command string) *exec.Cmd {
	switch s.shellKind {
	case "pwsh", "powershell":
		// Use -EncodedCommand (UTF-16LE base64) to avoid quoting issues on Windows.
		script := pwshEncodingPreamble() + "\n" + command
		encoded := encodePowerShellUTF16LE(script)
		return exec.CommandContext(ctx, s.shellPath, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
	case "cmd":
		return exec.CommandContext(ctx, s.shellPath, "/C", command)
	default:
		return exec.CommandContext(ctx, s.shellPath, "-c", command)
	}
}

func encodePowerShellUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	payload := struct {
		Status uint32
	}{Status: code}
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(&payload))
}

func (s *SSHServer) isAuthorizedKey(candidate ssh.PublicKey) bool {
	data, err := os.ReadFile(s.cfg.SSH.AuthorizedKeysPath)
	if err != nil {
		log.Printf("[SSH] Failed to read authorized_keys (%s): %v", s.cfg.SSH.AuthorizedKeysPath, err)
		return false
	}
	candBytes := candidate.Marshal()
	rest := data
	for len(rest) > 0 {
		pubKey, _, _, remaining, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			// Skip comments or blank lines.
			idx := bytes.IndexByte(rest, '\n')
			if idx < 0 {
				break
			}
			rest = rest[idx+1:]
			continue
		}
		if bytes.Equal(pubKey.Marshal(), candBytes) {
			return true
		}
		rest = remaining
	}
	return false
}

func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		if signer, err := ssh.ParsePrivateKey(data); err == nil {
			return signer, nil
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "pe-ssh-host-key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(pemBlock)

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	_ = os.WriteFile(path, pemBytes, 0o600)

	return ssh.NewSignerFromKey(priv)
}

func truncateLog(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
