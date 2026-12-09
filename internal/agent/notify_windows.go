//go:build windows

package agent

import (
	"log"
	"syscall"
	"unsafe"
)

var (
	user32           = syscall.NewLazyDLL("user32.dll")
	messageBoxW      = user32.NewProc("MessageBoxW")
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	setConsoleTitleW = kernel32.NewProc("SetConsoleTitleW")
)

func setPlatformConsoleTitle(title string) {
	if titlePtr, err := syscall.UTF16PtrFromString(title); err == nil {
		_, _, _ = setConsoleTitleW.Call(uintptr(unsafe.Pointer(titlePtr)))
	}
}

func showPlatformPopup(title, message string) {
	const (
		mbOK              = 0x00000000
		mbIconInformation = 0x00000040
		mbTopMost         = 0x00040000
	)
	tPtr, err1 := syscall.UTF16PtrFromString(title)
	mPtr, err2 := syscall.UTF16PtrFromString(message)
	if err1 != nil || err2 != nil {
		log.Printf("[NOTIFY] UTF16 conversion failed")
		return
	}
	_, _, _ = messageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(mPtr)),
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(mbOK|mbIconInformation|mbTopMost),
	)
}
