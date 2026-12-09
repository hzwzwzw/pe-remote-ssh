//go:build !windows

package agent

import "runtime"

func DetectOSEnv() string {
	switch runtime.GOOS {
	case "linux":
		return "Linux"
	case "darwin":
		return "macOS"
	default:
		return runtime.GOOS
	}
}
