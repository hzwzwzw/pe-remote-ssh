//go:build windows

package agent

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	wlanClientVersionVista = 2

	wlanInterfaceStateConnected = 1

	wlanConnectionModeProfile = 0
	dot11BSSTypeInfrastructure = 1

	errServiceNotActive = 1062
)

var (
	wlanapi                = syscall.NewLazyDLL("wlanapi.dll")
	procWlanOpenHandle     = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = wlanapi.NewProc("WlanCloseHandle")
	procWlanFreeMemory     = wlanapi.NewProc("WlanFreeMemory")
	procWlanEnumInterfaces = wlanapi.NewProc("WlanEnumInterfaces")
	procWlanSetProfile     = wlanapi.NewProc("WlanSetProfile")
	procWlanConnect        = wlanapi.NewProc("WlanConnect")
	procWlanReasonToString = wlanapi.NewProc("WlanReasonCodeToString")
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type wlanInterfaceInfo struct {
	InterfaceGuid           winGUID
	strInterfaceDescription [256]uint16
	isState                 uint32
}

type wlanInterfaceInfoList struct {
	dwNumberOfItems uint32
	dwIndex         uint32
	InterfaceInfo   [1]wlanInterfaceInfo
}

type wlanConnectionParameters struct {
	wlanConnectionMode uint32
	strProfile         *uint16
	pDot11Ssid         uintptr
	pDesiredBssidList  uintptr
	dot11BssType       uint32
	dwFlags            uint32
}

func buildWLANProfileXML(cfg WiFiConfig) (string, error) {
	var ssidEsc bytes.Buffer
	if err := xml.EscapeText(&ssidEsc, []byte(cfg.SSID)); err != nil {
		return "", err
	}
	ssidHex := strings.ToUpper(hex.EncodeToString([]byte(cfg.SSID)))

	auth := cfg.Auth
	cipher := cfg.Cipher
	sharedKeySection := ""
	if !strings.EqualFold(auth, "open") && cfg.Password != "" {
		var passEsc bytes.Buffer
		if err := xml.EscapeText(&passEsc, []byte(cfg.Password)); err != nil {
			return "", err
		}
		sharedKeySection = fmt.Sprintf(`
			<sharedKey>
				<keyType>passPhrase</keyType>
				<protected>false</protected>
				<keyMaterial>%s</keyMaterial>
			</sharedKey>`, passEsc.String())
	} else {
		auth = "open"
		cipher = "none"
	}

	return fmt.Sprintf(`<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>%s</name>
	<SSIDConfig>
		<SSID>
			<hex>%s</hex>
			<name>%s</name>
		</SSID>
	</SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>auto</connectionMode>
	<MSM>
		<security>
			<authEncryption>
				<authentication>%s</authentication>
				<encryption>%s</encryption>
				<useOneX>false</useOneX>
			</authEncryption>%s
		</security>
	</MSM>
</WLANProfile>`, ssidEsc.String(), ssidHex, ssidEsc.String(), auth, cipher, sharedKeySection), nil
}

// ConnectWiFi connects Windows / WinPE to the configured Wi-Fi SSID.
// It uses native Win32 wlanapi.dll directly (bypassing netsh & wlancfg.dll completely),
// falling back to netsh only if wlanapi.dll is unavailable.
func ConnectWiFi(cfg Config) error {
	if !cfg.WiFi.Enabled || strings.TrimSpace(cfg.WiFi.SSID) == "" {
		log.Printf("[WIFI] Wi-Fi connection skipped (disabled or empty SSID)")
		return nil
	}

	if cfg.WiFi.SkipIfServerReachable && isServerReachable(cfg.ServerURL, 2*time.Second) {
		log.Printf("[WIFI] Server %s is already reachable; skipping Wi-Fi connect", cfg.ServerURL)
		return nil
	}

	log.Printf("[WIFI] Preparing to connect to SSID %q ...", cfg.WiFi.SSID)

	profileXML, err := buildWLANProfileXML(cfg.WiFi)
	if err != nil {
		return fmt.Errorf("build WLAN profile XML: %w", err)
	}

	// Prefer native wlanapi.dll — works in WinPE even when netsh's wlancfg.dll is missing!
	if err := wlanapi.Load(); err == nil {
		log.Printf("[WIFI] Using native Win32 wlanapi.dll (bypassing netsh/wlancfg.dll)")
		return connectWiFiNative(cfg, profileXML)
	}

	log.Printf("[WIFI] wlanapi.dll not available, falling back to netsh wlan")
	return connectWiFiNetsh(cfg, profileXML)
}

func connectWiFiNative(cfg Config, profileXML string) error {
	var negotiated uint32
	var handle uintptr

	r1, _, _ := procWlanOpenHandle.Call(
		uintptr(wlanClientVersionVista),
		0,
		uintptr(unsafe.Pointer(&negotiated)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 == errServiceNotActive {
		log.Printf("[WIFI] Wlansvc is not running yet, starting Wlansvc...")
		_ = exec.Command("net", "start", "Wlansvc").Run()
		time.Sleep(1500 * time.Millisecond)
		r1, _, _ = procWlanOpenHandle.Call(
			uintptr(wlanClientVersionVista),
			0,
			uintptr(unsafe.Pointer(&negotiated)),
			uintptr(unsafe.Pointer(&handle)),
		)
	}
	if r1 != 0 {
		return fmt.Errorf("WlanOpenHandle failed (code=%d: %v) — 请确认 Wlansvc 服务已启动", r1, syscall.Errno(r1))
	}
	defer procWlanCloseHandle.Call(handle, 0)

	ifaces, err := enumWlanInterfaces(handle)
	if err != nil {
		return err
	}
	if len(ifaces) == 0 {
		return fmt.Errorf("未检测到可用无线网卡，请确认 WinPE 已加载无线网卡驱动")
	}

	// Select target wireless interface(s).
	var targets []wlanInterfaceInfo
	wantIface := strings.ToLower(strings.TrimSpace(cfg.WiFi.Interface))
	for _, item := range ifaces {
		desc := syscall.UTF16ToString(item.strInterfaceDescription[:])
		log.Printf("[WIFI] Found wireless adapter: %q (state=%d)", desc, item.isState)
		if wantIface == "" || strings.Contains(strings.ToLower(desc), wantIface) {
			targets = append(targets, item)
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("未找到匹配 %q 的无线网卡", cfg.WiFi.Interface)
	}

	xmlPtr, err := syscall.UTF16PtrFromString(profileXML)
	if err != nil {
		return fmt.Errorf("encode profile XML to UTF-16: %w", err)
	}
	ssidPtr, err := syscall.UTF16PtrFromString(cfg.WiFi.SSID)
	if err != nil {
		return fmt.Errorf("encode SSID to UTF-16: %w", err)
	}

	connectedAny := false
	var lastErr error
	for i := range targets {
		iface := targets[i]
		desc := syscall.UTF16ToString(iface.strInterfaceDescription[:])

		var reasonCode uint32
		rSet, _, _ := procWlanSetProfile.Call(
			handle,
			uintptr(unsafe.Pointer(&iface.InterfaceGuid)),
			0, // all-user profile
			uintptr(unsafe.Pointer(xmlPtr)),
			0, // default security
			1, // bOverwrite = TRUE
			0, // pReserved
			uintptr(unsafe.Pointer(&reasonCode)),
		)
		if rSet != 0 {
			reasonStr := wlanReasonString(reasonCode)
			lastErr = fmt.Errorf("WlanSetProfile(%s) failed: code=%d (%v), reason=%d (%s)",
				desc, rSet, syscall.Errno(rSet), reasonCode, reasonStr)
			log.Printf("[WIFI] %v", lastErr)
			continue
		}

		params := wlanConnectionParameters{
			wlanConnectionMode: wlanConnectionModeProfile,
			strProfile:         ssidPtr,
			pDot11Ssid:         0,
			pDesiredBssidList:  0,
			dot11BssType:       dot11BSSTypeInfrastructure,
			dwFlags:            0,
		}
		rConn, _, _ := procWlanConnect.Call(
			handle,
			uintptr(unsafe.Pointer(&iface.InterfaceGuid)),
			uintptr(unsafe.Pointer(&params)),
			0,
		)
		if rConn != 0 {
			lastErr = fmt.Errorf("WlanConnect(%s) failed: code=%d (%v)", desc, rConn, syscall.Errno(rConn))
			log.Printf("[WIFI] %v", lastErr)
			continue
		}

		log.Printf("[WIFI] Connection request sent on %q for SSID %q, waiting for DHCP/network...", desc, cfg.WiFi.SSID)
		connectedAny = true
		break
	}

	if !connectedAny {
		return fmt.Errorf("failed to initiate Wi-Fi connection: %w", lastErr)
	}

	deadline := time.Now().Add(time.Duration(cfg.WiFi.TimeoutSeconds) * time.Second)
	for time.Now().Before(deadline) {
		if isServerReachable(cfg.ServerURL, 2*time.Second) {
			log.Printf("[WIFI] Connected to SSID %q and server %s is reachable!", cfg.WiFi.SSID, cfg.ServerURL)
			return nil
		}
		if hasValidIPv4() && isAnyWlanConnected(handle) {
			log.Printf("[WIFI] Connected to SSID %q and obtained IPv4 address.", cfg.WiFi.SSID)
			return nil
		}
		time.Sleep(1500 * time.Millisecond)
	}

	return fmt.Errorf("timed out after %ds waiting for SSID %q / network connectivity", cfg.WiFi.TimeoutSeconds, cfg.WiFi.SSID)
}

func enumWlanInterfaces(handle uintptr) ([]wlanInterfaceInfo, error) {
	var list *wlanInterfaceInfoList
	r1, _, _ := procWlanEnumInterfaces.Call(
		handle,
		0,
		uintptr(unsafe.Pointer(&list)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("WlanEnumInterfaces failed (code=%d: %v)", r1, syscall.Errno(r1))
	}
	if list == nil {
		return nil, nil
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(list)))

	if list.dwNumberOfItems == 0 {
		return nil, nil
	}
	src := unsafe.Slice(&list.InterfaceInfo[0], list.dwNumberOfItems)
	out := make([]wlanInterfaceInfo, len(src))
	copy(out, src)
	return out, nil
}

func isAnyWlanConnected(handle uintptr) bool {
	ifaces, err := enumWlanInterfaces(handle)
	if err != nil {
		return false
	}
	for _, it := range ifaces {
		if it.isState == wlanInterfaceStateConnected {
			return true
		}
	}
	return false
}

func wlanReasonString(code uint32) string {
	if code == 0 {
		return "OK"
	}
	buf := make([]uint16, 256)
	r1, _, _ := procWlanReasonToString.Call(
		uintptr(code),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&buf[0])),
		0,
	)
	if r1 != 0 {
		return fmt.Sprintf("0x%x", code)
	}
	return syscall.UTF16ToString(buf)
}

func connectWiFiNetsh(cfg Config, profileXML string) error {
	tmpFile, err := os.CreateTemp("", "pe-wlan-*.xml")
	if err != nil {
		return fmt.Errorf("create temp WLAN profile: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.WriteString(profileXML); err != nil {
		tmpFile.Close()
		return fmt.Errorf("write temp WLAN profile: %w", err)
	}
	tmpFile.Close()

	_ = exec.Command("net", "start", "Wlansvc").Run()

	addArgs := []string{"wlan", "add", "profile", "filename=" + tmpPath}
	if cfg.WiFi.Interface != "" {
		addArgs = append(addArgs, "interface="+cfg.WiFi.Interface)
	}
	if out, err := exec.Command("netsh", addArgs...).CombinedOutput(); err != nil {
		msg := formatNetshOutput(out)
		return fmt.Errorf("netsh wlan add profile failed: %w (output: %s)", err, msg)
	}

	connectArgs := []string{"wlan", "connect", "name=" + cfg.WiFi.SSID, "ssid=" + cfg.WiFi.SSID}
	if cfg.WiFi.Interface != "" {
		connectArgs = append(connectArgs, "interface="+cfg.WiFi.Interface)
	}
	if out, err := exec.Command("netsh", connectArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("netsh wlan connect failed: %w (output: %s)", err, formatNetshOutput(out))
	}

	deadline := time.Now().Add(time.Duration(cfg.WiFi.TimeoutSeconds) * time.Second)
	for time.Now().Before(deadline) {
		if isServerReachable(cfg.ServerURL, 2*time.Second) {
			log.Printf("[WIFI] Connected to SSID %q and server %s is reachable!", cfg.WiFi.SSID, cfg.ServerURL)
			return nil
		}
		if hasValidIPv4() && isWLANConnectedNetsh(cfg.WiFi.SSID) {
			log.Printf("[WIFI] Connected to SSID %q and obtained IPv4 address.", cfg.WiFi.SSID)
			return nil
		}
		time.Sleep(1500 * time.Millisecond)
	}

	return fmt.Errorf("timed out after %ds waiting for SSID %q / network connectivity", cfg.WiFi.TimeoutSeconds, cfg.WiFi.SSID)
}

func formatNetshOutput(raw []byte) string {
	text := DecodeNativeBytes(raw)
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		lower := strings.ToLower(t)
		if (strings.Contains(t, "下列帮助者") || strings.Contains(lower, "helper dll cannot be loaded")) &&
			!strings.Contains(lower, "wlancfg.dll") {
			continue
		}
		kept = append(kept, t)
	}
	if len(kept) == 0 {
		return strings.TrimSpace(text)
	}
	return strings.Join(kept, " | ")
}

func isWLANConnectedNetsh(ssid string) bool {
	out, err := exec.Command("netsh", "wlan", "show", "interfaces").CombinedOutput()
	if err != nil {
		return false
	}
	text := DecodeNativeBytes(out)
	lower := strings.ToLower(text)
	hasConn := strings.Contains(lower, "connected") || strings.Contains(text, "已连接")
	hasSSID := strings.Contains(text, ssid)
	return hasConn && hasSSID
}

func isServerReachable(serverURL string, timeout time.Duration) bool {
	u, err := url.Parse(serverURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func hasValidIPv4() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		// Exclude link-local APIPA 169.254.x.x
		if ip4[0] == 169 && ip4[1] == 254 {
			continue
		}
		return true
	}
	return false
}

// MaybeDisableWinPEFirewall optionally disables WinPE firewall when configured.
func MaybeDisableWinPEFirewall(cfg Config) {
	if !cfg.SSH.DisableWinPEFirewall {
		return
	}
	out, err := exec.Command("wpeutil", "disablefirewall").CombinedOutput()
	if err != nil {
		log.Printf("[NET] wpeutil disablefirewall failed (ignored): %v (%s)", err, DecodeNativeBytes(out))
		return
	}
	log.Printf("[NET] WinPE firewall disabled via wpeutil")
}
