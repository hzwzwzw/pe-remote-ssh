//go:build !windows

package agent

func setPlatformConsoleTitle(title string) {}

func showPlatformPopup(title, message string) {}
