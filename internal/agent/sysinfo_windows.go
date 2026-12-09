//go:build windows

package agent

import (
	"syscall"
	"unsafe"
)

var (
	advapi32       = syscall.NewLazyDLL("advapi32.dll")
	regOpenKeyExW  = advapi32.NewProc("RegOpenKeyExW")
	regCloseKey    = advapi32.NewProc("RegCloseKey")
)

// DetectOSEnv distinguishes WinPE from full Windows by checking the MiniNT registry key.
func DetectOSEnv() string {
	const (
		hkeyLocalMachine = 0x80000002
		keyQueryValue    = 0x0001
	)
	subkey, err := syscall.UTF16PtrFromString(`SYSTEM\CurrentControlSet\Control\MiniNT`)
	if err != nil {
		return "Windows"
	}
	var handle uintptr
	r1, _, _ := regOpenKeyExW.Call(
		uintptr(hkeyLocalMachine),
		uintptr(unsafe.Pointer(subkey)),
		0,
		uintptr(keyQueryValue),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 == 0 {
		regCloseKey.Call(handle)
		return "WinPE"
	}
	return "Windows"
}
