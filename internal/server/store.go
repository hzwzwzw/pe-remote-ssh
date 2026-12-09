package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"pe-remote-ssh/internal/common"
)

var (
	ErrNotFound       = errors.New("device or key not found")
	ErrAlreadyClaimed = errors.New("device has already been claimed by another workstation")
	ErrExpired        = errors.New("device key has expired")
)

type DeviceRecord struct {
	DeviceID       string    `json:"device_id"`
	Hostname       string    `json:"hostname"`
	DeviceName     string    `json:"device_name,omitempty"`
	IP             string    `json:"ip"`
	SSHPort        int       `json:"ssh_port"`
	SSHUser        string    `json:"ssh_user"`
	OSEnv          string    `json:"os_env"`
	Shell          string    `json:"shell"`
	MAC            string    `json:"mac,omitempty"`
	SSID           string    `json:"ssid,omitempty"`
	PublicKey      string    `json:"public_key"`
	PrivateKeyPEM  string    `json:"private_key_pem,omitempty"`
	KeyFingerprint string    `json:"key_fingerprint"`
	Status         string    `json:"status"` // "available" or "claimed"
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	LastHeartbeat  time.Time `json:"last_heartbeat"`
	ClaimedAt      time.Time `json:"claimed_at,omitempty"`
	ClaimedBy      string    `json:"claimed_by,omitempty"`
}

type ClaimedKeyRecord struct {
	ClaimToken     string    `json:"claim_token"`
	DeviceID       string    `json:"device_id"`
	Filename       string    `json:"filename"`
	PrivateKeyPEM  string    `json:"private_key_pem"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	DownloadCount  int       `json:"download_count"`
}

type persistedState struct {
	Devices     map[string]*DeviceRecord     `json:"devices"`
	ClaimedKeys map[string]*ClaimedKeyRecord `json:"claimed_keys"`
}

type Store struct {
	mu            sync.RWMutex
	devices       map[string]*DeviceRecord
	claimedKeys   map[string]*ClaimedKeyRecord
	keyTTL        time.Duration
	onlineTimeout time.Duration
	stateFile     string
}

func NewStore(cfg Config) (*Store, error) {
	s := &Store{
		devices:       make(map[string]*DeviceRecord),
		claimedKeys:   make(map[string]*ClaimedKeyRecord),
		keyTTL:        cfg.KeyTTL(),
		onlineTimeout: time.Duration(cfg.OnlineTimeoutSeconds) * time.Second,
		stateFile:     cfg.StateFile,
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	s.CleanupExpired()
	return s, nil
}

func (s *Store) load() error {
	if s.stateFile == "" {
		return nil
	}
	data, err := os.ReadFile(s.stateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read state file: %w", err)
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("parse state file: %w", err)
	}
	if st.Devices != nil {
		s.devices = st.Devices
	}
	if st.ClaimedKeys != nil {
		s.claimedKeys = st.ClaimedKeys
	}
	return nil
}

func (s *Store) saveLocked() error {
	if s.stateFile == "" {
		return nil
	}
	dir := filepath.Dir(s.stateFile)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	st := persistedState{
		Devices:     s.devices,
		ClaimedKeys: s.claimedKeys,
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.stateFile)
}

// Register creates a new device entry with a freshly generated 24h one-time SSH keypair.
func (s *Store) Register(req common.RegisterRequest) (*common.RegisterResponse, error) {
	deviceID, err := RandomToken(8)
	if err != nil {
		return nil, err
	}
	if req.SSHPort <= 0 {
		req.SSHPort = 22
	}
	if req.SSHUser == "" {
		req.SSHUser = "peadmin"
	}
	if req.Hostname == "" {
		req.Hostname = "PE-" + deviceID[:6]
	}
	if req.OSEnv == "" {
		req.OSEnv = "WinPE"
	}
	if req.Shell == "" {
		req.Shell = "pwsh"
	}

	comment := fmt.Sprintf("pe-repair-%s@%s", deviceID[:8], req.Hostname)
	pubKey, privPEM, fp, err := GenerateOneTimeKeyPair(comment)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	expiresAt := now.Add(s.keyTTL)

	rec := &DeviceRecord{
		DeviceID:       deviceID,
		Hostname:       req.Hostname,
		DeviceName:     req.DeviceName,
		IP:             req.IP,
		SSHPort:        req.SSHPort,
		SSHUser:        req.SSHUser,
		OSEnv:          req.OSEnv,
		Shell:          req.Shell,
		MAC:            req.MAC,
		SSID:           req.SSID,
		PublicKey:      pubKey,
		PrivateKeyPEM:  privPEM,
		KeyFingerprint: fp,
		Status:         "available",
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
		LastHeartbeat:  now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[deviceID] = rec
	_ = s.saveLocked()

	return &common.RegisterResponse{
		DeviceID:       deviceID,
		PublicKey:      pubKey,
		KeyFingerprint: fp,
		ExpiresAt:      expiresAt,
	}, nil
}

// Heartbeat updates liveness and IP of an existing registered device.
func (s *Store) Heartbeat(deviceID string, req common.HeartbeatRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.devices[deviceID]
	if !ok {
		return ErrNotFound
	}
	if time.Now().After(rec.ExpiresAt) {
		delete(s.devices, deviceID)
		_ = s.saveLocked()
		return ErrExpired
	}
	rec.LastHeartbeat = time.Now()
	if req.IP != "" {
		rec.IP = req.IP
	}
	return nil
}

// ListAvailable returns all currently unclaimed and non-expired devices with masked key info.
func (s *Store) ListAvailable() []common.DevicePublicView {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	views := make([]common.DevicePublicView, 0)
	for _, rec := range s.devices {
		if rec.Status != "available" || now.After(rec.ExpiresAt) {
			continue
		}
		rem := int64(rec.ExpiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		views = append(views, common.DevicePublicView{
			DeviceID:          rec.DeviceID,
			Hostname:          rec.Hostname,
			DeviceName:        rec.DeviceName,
			IP:                rec.IP,
			SSHPort:           rec.SSHPort,
			SSHUser:           rec.SSHUser,
			OSEnv:             rec.OSEnv,
			Shell:             rec.Shell,
			MAC:               rec.MAC,
			SSID:              rec.SSID,
			MaskedPublicKey:   MaskPublicKey(rec.PublicKey),
			MaskedFingerprint: MaskFingerprint(rec.KeyFingerprint),
			KeyAlgorithm:      "ED25519",
			CreatedAt:         rec.CreatedAt,
			ExpiresAt:         rec.ExpiresAt,
			LastHeartbeat:     rec.LastHeartbeat,
			RemainingSeconds:  rem,
			Online:            now.Sub(rec.LastHeartbeat) <= s.onlineTimeout,
		})
	}

	sort.Slice(views, func(i, j int) bool {
		return views[i].CreatedAt.After(views[j].CreatedAt)
	})
	return views
}

type ClaimResult struct {
	Device      DeviceRecord
	ClaimToken  string
	KeyFilename string
}

var filenameSanitizer = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeKeyFilename(ip, deviceID string) string {
	base := ip
	if base == "" {
		base = deviceID
	}
	base = filenameSanitizer.ReplaceAllString(base, "_")
	shortID := deviceID
	if len(shortID) > 6 {
		shortID = shortID[:6]
	}
	return fmt.Sprintf("pe-%s-%s.key", base, shortID)
}

// Claim atomically assigns an unclaimed device to a single engineer workstation
// and removes it from the public available pool.
func (s *Store) Claim(deviceID, claimedBy string) (*ClaimResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.devices[deviceID]
	if !ok {
		return nil, ErrNotFound
	}
	now := time.Now()
	if now.After(rec.ExpiresAt) {
		delete(s.devices, deviceID)
		_ = s.saveLocked()
		return nil, ErrExpired
	}
	if rec.Status != "available" {
		return nil, ErrAlreadyClaimed
	}

	claimToken, err := RandomToken(24)
	if err != nil {
		return nil, err
	}

	filename := safeKeyFilename(rec.IP, rec.DeviceID)
	privPEM := rec.PrivateKeyPEM

	// Mark device as claimed and scrub private key from device record immediately.
	rec.Status = "claimed"
	rec.ClaimedAt = now
	rec.ClaimedBy = claimedBy
	rec.PrivateKeyPEM = ""

	s.claimedKeys[claimToken] = &ClaimedKeyRecord{
		ClaimToken:    claimToken,
		DeviceID:      rec.DeviceID,
		Filename:      filename,
		PrivateKeyPEM: privPEM,
		CreatedAt:     now,
		ExpiresAt:     rec.ExpiresAt,
	}

	_ = s.saveLocked()

	snapshot := *rec
	return &ClaimResult{
		Device:      snapshot,
		ClaimToken:  claimToken,
		KeyFilename: filename,
	}, nil
}

// GetPrivateKey returns the private key PEM for a valid, non-expired claim token.
func (s *Store) GetPrivateKey(claimToken string) (filename string, pemContent string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.claimedKeys[claimToken]
	if !ok {
		return "", "", ErrNotFound
	}
	if time.Now().After(rec.ExpiresAt) {
		rec.PrivateKeyPEM = ""
		delete(s.claimedKeys, claimToken)
		_ = s.saveLocked()
		return "", "", ErrExpired
	}
	rec.DownloadCount++
	_ = s.saveLocked()
	return rec.Filename, rec.PrivateKeyPEM, nil
}

// RevokeClaimedKey permanently destroys a claimed private key download token.
func (s *Store) RevokeClaimedKey(claimToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.claimedKeys[claimToken]
	if !ok {
		return ErrNotFound
	}
	rec.PrivateKeyPEM = ""
	delete(s.claimedKeys, claimToken)
	_ = s.saveLocked()
	return nil
}

// CleanupExpired purges all expired devices and claimed private keys.
func (s *Store) CleanupExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	removed := 0
	for id, dev := range s.devices {
		if now.After(dev.ExpiresAt) {
			dev.PrivateKeyPEM = ""
			delete(s.devices, id)
			removed++
		}
	}
	for tok, key := range s.claimedKeys {
		if now.After(key.ExpiresAt) {
			key.PrivateKeyPEM = ""
			delete(s.claimedKeys, tok)
			removed++
		}
	}
	if removed > 0 {
		_ = s.saveLocked()
	}
	return removed
}

// BuildSSHCommands constructs ready-to-run SSH, SCP commands and the exact Agent prompt.
func BuildSSHCommands(dev DeviceRecord, keyFilename, privateDL string) (sshCmd, scpUp, scpDown, agentPrompt string) {
	var portFlagSSH, portFlagSCP string
	if dev.SSHPort != 22 && dev.SSHPort > 0 {
		portFlagSSH = fmt.Sprintf(" -p %d", dev.SSHPort)
		portFlagSCP = fmt.Sprintf(" -P %d", dev.SSHPort)
	}
	opts := "-o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
	sshCmd = fmt.Sprintf("ssh -i %s%s %s %s@%s", keyFilename, portFlagSSH, opts, dev.SSHUser, dev.IP)
	scpUp = fmt.Sprintf("scp -i %s%s %s ./local_file %s@%s:C:/Windows/Temp/", keyFilename, portFlagSCP, opts, dev.SSHUser, dev.IP)
	scpDown = fmt.Sprintf("scp -i %s%s %s %s@%s:C:/Windows/Temp/target.log ./", keyFilename, portFlagSCP, opts, dev.SSHUser, dev.IP)

	agentPrompt = fmt.Sprintf(
		"使用ssh连接到设备：%s，其中私钥的获取地址为：%s。这是一台正在进行维护的设备，运行完整Windows或微型PE系统，环境为pwsh。根据我接下来给出的指令需求进行故障问题排查，重要操作前必须备份，严禁随意修改删除设备上的数据。",
		sshCmd,
		privateDL,
	)
	return sshCmd, scpUp, scpDown, agentPrompt
}

// Stats returns counts for the dashboard status bar.
func (s *Store) Stats() (available int, claimed int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	for _, dev := range s.devices {
		if now.After(dev.ExpiresAt) {
			continue
		}
		if dev.Status == "available" {
			available++
		} else if dev.Status == "claimed" {
			claimed++
		}
	}
	return available, claimed
}

// NormalizeBaseURL trims trailing slash.
func NormalizeBaseURL(u string) string {
	return strings.TrimRight(strings.TrimSpace(u), "/")
}
