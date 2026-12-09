//go:build !windows

package agent

func InitConsoleUTF8() {}

func SystemOEMCodePage() uint32 {
	return 65001
}
