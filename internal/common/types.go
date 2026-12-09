package common

import "time"

// RegisterRequest is sent by the controlled PE agent to request a one-time SSH keypair.
type RegisterRequest struct {
	Hostname   string `json:"hostname"`
	DeviceName string `json:"device_name,omitempty"`
	IP         string `json:"ip"`
	SSHPort    int    `json:"ssh_port"`
	SSHUser    string `json:"ssh_user"`
	OSEnv      string `json:"os_env"`
	Shell      string `json:"shell"`
	MAC        string `json:"mac,omitempty"`
	SSID       string `json:"ssid,omitempty"`
}

// RegisterResponse returns the generated one-time public key to the PE agent.
type RegisterResponse struct {
	DeviceID       string    `json:"device_id"`
	PublicKey      string    `json:"public_key"`
	KeyFingerprint string    `json:"key_fingerprint"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// HeartbeatRequest updates device liveness on the server.
type HeartbeatRequest struct {
	IP             string `json:"ip,omitempty"`
	ActiveSessions int    `json:"active_sessions"`
}

// DevicePublicView represents an unclaimed device displayed on the web dashboard
// with sensitive key details partially masked.
type DevicePublicView struct {
	DeviceID          string    `json:"device_id"`
	Hostname          string    `json:"hostname"`
	DeviceName        string    `json:"device_name,omitempty"`
	IP                string    `json:"ip"`
	SSHPort           int       `json:"ssh_port"`
	SSHUser           string    `json:"ssh_user"`
	OSEnv             string    `json:"os_env"`
	Shell             string    `json:"shell"`
	MAC               string    `json:"mac,omitempty"`
	SSID              string    `json:"ssid,omitempty"`
	MaskedPublicKey   string    `json:"masked_public_key"`
	MaskedFingerprint string    `json:"masked_fingerprint"`
	KeyAlgorithm      string    `json:"key_algorithm"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	LastHeartbeat     time.Time `json:"last_heartbeat"`
	RemainingSeconds  int64     `json:"remaining_seconds"`
	Online            bool      `json:"online"`
}

// ClaimResponse is returned exclusively to the workstation that claims a device.
type ClaimResponse struct {
	DeviceID              string    `json:"device_id"`
	Hostname              string    `json:"hostname"`
	DeviceName            string    `json:"device_name,omitempty"`
	IP                    string    `json:"ip"`
	SSHPort               int       `json:"ssh_port"`
	SSHUser               string    `json:"ssh_user"`
	OSEnv                 string    `json:"os_env"`
	Shell                 string    `json:"shell"`
	KeyFilename           string    `json:"key_filename"`
	KeyFingerprint        string    `json:"key_fingerprint"`
	PublicKey             string    `json:"public_key"`
	PrivateKeyDownloadURL string    `json:"private_key_download_url"`
	SSHCommand            string    `json:"ssh_command"`
	SCPCommandUpload      string    `json:"scp_command_upload"`
	SCPCommandDownload    string    `json:"scp_command_download"`
	AgentPrompt           string    `json:"agent_prompt"`
	ClaimToken            string    `json:"claim_token"`
	ClaimedAt             time.Time `json:"claimed_at"`
	ExpiresAt             time.Time `json:"expires_at"`
}
