//go:build windows

package agent

var (
	setConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")
	setConsoleCP       = kernel32.NewProc("SetConsoleCP")
	getOEMCP           = kernel32.NewProc("GetOEMCP")
)

// InitConsoleUTF8 switches the current Windows/WinPE console to UTF-8 (CP 65001)
// without depending on external chcp.com.
func InitConsoleUTF8() {
	_, _, _ = setConsoleOutputCP.Call(65001)
	_, _, _ = setConsoleCP.Call(65001)
}

// SystemOEMCodePage returns the Windows system OEM code page (e.g., 936 for Simplified Chinese).
func SystemOEMCodePage() uint32 {
	r1, _, _ := getOEMCP.Call()
	return uint32(r1)
}
