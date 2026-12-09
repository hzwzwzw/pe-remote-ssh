package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// GenerateOneTimeKeyPair generates a fresh Ed25519 SSH keypair in standard OpenSSH formats.
func GenerateOneTimeKeyPair(comment string) (pubAuthorized string, privPEM string, fingerprint string, err error) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ed25519 key: %w", err)
	}

	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return "", "", "", fmt.Errorf("convert ssh public key: %w", err)
	}

	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		pubLine = pubLine + " " + comment
	}

	pemBlock, err := ssh.MarshalPrivateKey(privKey, comment)
	if err != nil {
		return "", "", "", fmt.Errorf("marshal openssh private key: %w", err)
	}
	privBytes := pem.EncodeToMemory(pemBlock)
	fp := ssh.FingerprintSHA256(sshPub)

	return pubLine, string(privBytes), fp, nil
}

// MaskPublicKey partially hides the public key material for display on the public dashboard.
func MaskPublicKey(pubKey string) string {
	parts := strings.Fields(pubKey)
	if len(parts) < 2 {
		return "••••••••"
	}
	alg := parts[0]
	body := parts[1]
	if len(body) <= 16 {
		return alg + " ••••••••"
	}
	return fmt.Sprintf("%s %s••••••••%s", alg, body[:10], body[len(body)-6:])
}

// MaskFingerprint partially masks an SSH SHA256 fingerprint.
func MaskFingerprint(fp string) string {
	const prefix = "SHA256:"
	if strings.HasPrefix(fp, prefix) {
		body := strings.TrimPrefix(fp, prefix)
		if len(body) > 10 {
			return prefix + body[:5] + "••••••••" + body[len(body)-4:]
		}
	}
	if len(fp) > 10 {
		return fp[:5] + "••••••••" + fp[len(fp)-4:]
	}
	return "••••••••"
}

// RandomToken creates a cryptographically random hex string of 2*byteLen characters.
func RandomToken(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
