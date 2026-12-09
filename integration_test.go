package main_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"pe-remote-ssh/internal/agent"
	"pe-remote-ssh/internal/common"
	"pe-remote-ssh/internal/server"
)

func TestFullEndToEndWorkflow(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Start coordination server
	srvCfg := server.DefaultConfig()
	srvCfg.StateFile = filepath.Join(tmpDir, "state.json")
	store, err := server.NewStore(srvCfg)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	httpSrv := httptest.NewServer(server.NewHTTPServer(srvCfg, store).Handler())
	defer httpSrv.Close()

	// 2. Prepare agent config & start listener on ephemeral port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	sshPort := ln.Addr().(*net.TCPAddr).Port

	authKeysPath := filepath.Join(tmpDir, "authorized_keys")
	hostKeyPath := filepath.Join(tmpDir, "host_ed25519_key")

	agentCfg := agent.DefaultConfig()
	agentCfg.ServerURL = httpSrv.URL
	agentCfg.WiFi.Enabled = false
	agentCfg.SSH.ListenAddr = ln.Addr().String()
	agentCfg.SSH.Username = "peadmin"
	agentCfg.SSH.AuthorizedKeysPath = authKeysPath
	agentCfg.SSH.HostKeyPath = hostKeyPath
	agentCfg.Device.AdvertiseIP = "127.0.0.1"
	agentCfg.Device.Name = "Bench-01"

	shellPath, shellKind := agent.ResolveShell("")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 3. Agent registers with server & writes authorized_keys
	regResp, _, err := agent.RegisterAndWriteAuthorizedKeys(ctx, agentCfg, shellKind)
	if err != nil {
		t.Fatalf("RegisterAndWriteAuthorizedKeys: %v", err)
	}
	if regResp.DeviceID == "" || !strings.HasPrefix(regResp.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected register response: %+v", regResp)
	}
	ttl := time.Until(regResp.ExpiresAt)
	if ttl < 23*time.Hour || ttl > 25*time.Hour {
		t.Fatalf("expected ~24h TTL, got %v", ttl)
	}
	if _, err := os.Stat(authKeysPath); err != nil {
		t.Fatalf("authorized_keys file was not created: %v", err)
	}

	// 4. Verify web dashboard lists device with masked key info
	listResp, err := http.Get(httpSrv.URL + "/api/devices")
	if err != nil {
		t.Fatalf("GET /api/devices: %v", err)
	}
	defer listResp.Body.Close()
	var listPayload struct {
		Devices []common.DevicePublicView `json:"devices"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listPayload); err != nil {
		t.Fatalf("decode devices: %v", err)
	}
	if len(listPayload.Devices) != 1 {
		t.Fatalf("expected 1 available device, got %d", len(listPayload.Devices))
	}
	dev := listPayload.Devices[0]
	if !strings.Contains(dev.MaskedPublicKey, "••••") || dev.MaskedPublicKey == regResp.PublicKey {
		t.Fatalf("expected masked public key, got %q", dev.MaskedPublicKey)
	}
	if !strings.Contains(dev.MaskedFingerprint, "••••") {
		t.Fatalf("expected masked fingerprint, got %q", dev.MaskedFingerprint)
	}

	// 5. Concurrent claim race test: 5 workstations click "Connect" at once -> only 1 succeeds!
	var wg sync.WaitGroup
	var successCount atomic.Int32
	var conflictCount atomic.Int32
	var claimResp common.ClaimResponse
	var claimMu sync.Mutex

	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/devices/"+regResp.DeviceID+"/claim", nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("claim request failed: %v", err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var c common.ClaimResponse
				if err := json.NewDecoder(resp.Body).Decode(&c); err == nil {
					claimMu.Lock()
					claimResp = c
					claimMu.Unlock()
				}
				successCount.Add(1)
			} else if resp.StatusCode == http.StatusConflict {
				conflictCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if successCount.Load() != 1 || conflictCount.Load() != 4 {
		t.Fatalf("expected 1 claim success and 4 conflicts, got success=%d conflict=%d",
			successCount.Load(), conflictCount.Load())
	}

	// Verify claimed device is immediately destroyed from public list
	listResp2, err := http.Get(httpSrv.URL + "/api/devices")
	if err != nil {
		t.Fatalf("GET /api/devices after claim: %v", err)
	}
	defer listResp2.Body.Close()
	var listPayload2 struct {
		Devices []common.DevicePublicView `json:"devices"`
	}
	_ = json.NewDecoder(listResp2.Body).Decode(&listPayload2)
	if len(listPayload2.Devices) != 0 {
		t.Fatalf("expected 0 available devices after claim, got %d", len(listPayload2.Devices))
	}

	// Verify exact prompt format requested by user
	expectedPrompt := fmt.Sprintf(
		"使用ssh连接到设备：%s，其中私钥的获取地址为：%s。这是一台正在进行维护的设备，运行完整Windows或微型PE系统，环境为pwsh。根据我接下来给出的指令需求进行故障问题排查，重要操作前必须备份，严禁随意修改删除设备上的数据。",
		claimResp.SSHCommand,
		claimResp.PrivateKeyDownloadURL,
	)
	if claimResp.AgentPrompt != expectedPrompt {
		t.Fatalf("agent prompt mismatch!\ngot:  %s\nwant: %s", claimResp.AgentPrompt, expectedPrompt)
	}

	// 6. Download private key from {private_dl}
	keyResp, err := http.Get(claimResp.PrivateKeyDownloadURL)
	if err != nil {
		t.Fatalf("download private key: %v", err)
	}
	privKeyBytes, _ := io.ReadAll(keyResp.Body)
	keyResp.Body.Close()
	if keyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 downloading private key, got %d", keyResp.StatusCode)
	}
	signer, err := ssh.ParsePrivateKey(privKeyBytes)
	if err != nil {
		t.Fatalf("parse downloaded private key: %v", err)
	}

	// 7. Start Agent SSH Server and hook connection notification
	sshSrv, err := agent.NewSSHServer(agentCfg, shellPath, shellKind, regResp.ExpiresAt)
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}
	var notified atomic.Int32
	sshSrv.SetNewConnectionHook(func(remoteAddr, username string, active int) {
		notified.Add(1)
		t.Logf("Notification triggered: remote=%s user=%s active=%d", remoteAddr, username, active)
	})
	go func() {
		_ = sshSrv.Serve(ctx, ln)
	}()

	// 7a. Unauthorized key must be rejected
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongSigner, _ := ssh.NewSignerFromKey(wrongPriv)
	_, err = ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), &ssh.ClientConfig{
		User:            "peadmin",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(wrongSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected unauthorized key to be rejected")
	}

	// 7b. Authorized one-time key succeeds and triggers notification
	client, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), &ssh.ClientConfig{
		User:            "peadmin",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial with one-time key failed: %v", err)
	}
	defer client.Close()

	if notified.Load() < 1 {
		t.Fatalf("expected new connection notification to fire")
	}

	// 7c. Test SSH exec command
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	out, err := sess.CombinedOutput("echo PE_SSH_OK_12345")
	sess.Close()
	if err != nil {
		t.Fatalf("SSH exec failed: %v (output=%q)", err, string(out))
	}
	if !strings.Contains(string(out), "PE_SSH_OK_12345") {
		t.Fatalf("unexpected SSH exec output: %q", string(out))
	}

	// 7d. Test SFTP subsystem (used by modern OpenSSH scp)
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		t.Fatalf("sftp.NewClient failed: %v", err)
	}
	sftpTarget := filepath.Join(tmpDir, "sftp_uploaded.txt")
	f, err := sftpClient.Create(sftpTarget)
	if err != nil {
		t.Fatalf("sftp Create failed: %v", err)
	}
	_, _ = f.Write([]byte("hello via sftp"))
	f.Close()

	rf, err := sftpClient.Open(sftpTarget)
	if err != nil {
		t.Fatalf("sftp Open failed: %v", err)
	}
	gotSFTP, _ := io.ReadAll(rf)
	rf.Close()
	sftpClient.Close()
	if string(gotSFTP) != "hello via sftp" {
		t.Fatalf("sftp content mismatch: %q", string(gotSFTP))
	}

	// 7e. Test real system `scp` (both default SFTP mode and legacy `-O` mode if available)
	if scpBin, err := exec.LookPath("scp"); err == nil {
		privKeyFile := filepath.Join(tmpDir, claimResp.KeyFilename)
		if err := os.WriteFile(privKeyFile, privKeyBytes, 0o600); err != nil {
			t.Fatalf("write privKeyFile: %v", err)
		}
		srcFile := filepath.Join(tmpDir, "local_upload.txt")
		_ = os.WriteFile(srcFile, []byte("hello from real scp binary!"), 0o644)
		remoteDest := filepath.Join(tmpDir, "remote_received.txt")
		localDownload := filepath.Join(tmpDir, "local_downloaded.txt")

		// Upload via scp (default mode)
		upCmd := exec.Command(scpBin,
			"-i", privKeyFile,
			"-P", fmt.Sprintf("%d", sshPort),
			"-o", "IdentitiesOnly=yes",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			srcFile,
			fmt.Sprintf("peadmin@127.0.0.1:%s", remoteDest),
		)
		if out, err := upCmd.CombinedOutput(); err != nil {
			t.Fatalf("real scp upload failed: %v\noutput: %s", err, string(out))
		}
		gotUp, err := os.ReadFile(remoteDest)
		if err != nil || string(gotUp) != "hello from real scp binary!" {
			t.Fatalf("scp uploaded file mismatch: err=%v content=%q", err, string(gotUp))
		}

		// Download via legacy scp -O (exercises native Go SCP protocol handler)
		downCmd := exec.Command(scpBin,
			"-O",
			"-i", privKeyFile,
			"-P", fmt.Sprintf("%d", sshPort),
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			fmt.Sprintf("peadmin@127.0.0.1:%s", remoteDest),
			localDownload,
		)
		if out, err := downCmd.CombinedOutput(); err != nil {
			t.Fatalf("legacy scp -O download failed: %v\noutput: %s", err, string(out))
		}
		gotDown, err := os.ReadFile(localDownload)
		if err != nil || !bytes.Equal(gotDown, gotUp) {
			t.Fatalf("legacy scp -O downloaded content mismatch: err=%v content=%q", err, string(gotDown))
		}
	}

	// 8. Test manual destruction of private key download URL
	delReq, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/keys/"+claimResp.ClaimToken, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 revoking key, err=%v status=%v", err, delResp)
	}
	delResp.Body.Close()

	afterDel, err := http.Get(claimResp.PrivateKeyDownloadURL)
	if err != nil {
		t.Fatalf("GET after revoke: %v", err)
	}
	afterDel.Body.Close()
	if afterDel.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after revoking private key URL, got %d", afterDel.StatusCode)
	}
}

func TestExpiredKeyRejectedBySSHServer(t *testing.T) {
	tmpDir := t.TempDir()
	pubLine, privPEM, _, err := server.GenerateOneTimeKeyPair("expired-test")
	if err != nil {
		t.Fatalf("GenerateOneTimeKeyPair: %v", err)
	}

	authKeysPath := filepath.Join(tmpDir, "authorized_keys")
	if err := os.WriteFile(authKeysPath, []byte(pubLine+"\n"), 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	cfg := agent.DefaultConfig()
	cfg.SSH.ListenAddr = ln.Addr().String()
	cfg.SSH.Username = "peadmin"
	cfg.SSH.AuthorizedKeysPath = authKeysPath
	cfg.SSH.HostKeyPath = filepath.Join(tmpDir, "host_key")

	shellPath, shellKind := agent.ResolveShell("")
	// Set expiresAt in the past to simulate >24h expiration
	srv, err := agent.NewSSHServer(cfg, shellPath, shellKind, time.Now().Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = srv.Serve(ctx, ln)
	}()

	signer, err := ssh.ParsePrivateKey([]byte(privPEM))
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}

	_, err = ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "peadmin",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected expired key to be rejected by SSH server")
	}
}

