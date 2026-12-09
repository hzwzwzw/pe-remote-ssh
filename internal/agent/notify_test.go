package agent

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnectionNotifier_OncePerIP(t *testing.T) {
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	var popupCount atomic.Int32
	var wg sync.WaitGroup

	n := NewConnectionNotifier(NotifyConfig{
		ConsoleBeep:     false,
		WindowsPopup:    true,
		OncePerIP:       true,
		CooldownSeconds: 300,
	})
	n.nowFn = func() time.Time { return now }
	n.titleFn = func(string) {}
	n.popupFn = func(title, message string) {
		defer wg.Done()
		popupCount.Add(1)
	}

	// First connection from 10.10.10.20 triggers alert + popup.
	wg.Add(1)
	if !n.OnConnect("10.10.10.20:50001", "peadmin", 1) {
		t.Fatalf("expected first connection to trigger alert")
	}
	wg.Wait()
	if popupCount.Load() != 1 {
		t.Fatalf("expected 1 popup, got %d", popupCount.Load())
	}

	// Subsequent ssh exec connections from same IP (different ephemeral ports), even much later, must NOT re-alert.
	for i := 0; i < 5; i++ {
		now = now.Add(20 * time.Minute)
		if n.OnConnect("10.10.10.20:50002", "peadmin", 1) {
			t.Fatalf("expected repeated connection #%d from same IP not to re-alert", i+2)
		}
		n.OnDisconnect("10.10.10.20:50002", 0)
	}
	if popupCount.Load() != 1 {
		t.Fatalf("expected popup count to remain 1, got %d", popupCount.Load())
	}

	// A different workstation IP should trigger a new alert + popup.
	wg.Add(1)
	if !n.OnConnect("10.10.10.99:41000", "peadmin", 1) {
		t.Fatalf("expected connection from new IP to trigger alert")
	}
	wg.Wait()
	if popupCount.Load() != 2 {
		t.Fatalf("expected 2 popups total, got %d", popupCount.Load())
	}
}

func TestConnectionNotifier_IdleCooldown(t *testing.T) {
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)

	n := NewConnectionNotifier(NotifyConfig{
		ConsoleBeep:     false,
		WindowsPopup:    false,
		OncePerIP:       false,
		CooldownSeconds: 300,
	})
	n.nowFn = func() time.Time { return now }
	n.titleFn = func(string) {}

	if !n.OnConnect("10.10.10.20:50001", "peadmin", 1) {
		t.Fatalf("expected first connection to alert")
	}
	n.OnDisconnect("10.10.10.20:50001", 0)

	// Continuous ssh exec calls every 60s for 15 minutes must NOT re-alert because idle gap < 300s.
	for i := 0; i < 15; i++ {
		now = now.Add(60 * time.Second)
		if n.OnConnect("10.10.10.20:50002", "peadmin", 1) {
			t.Fatalf("expected active ssh exec loop not to re-alert at iteration %d", i)
		}
		n.OnDisconnect("10.10.10.20:50002", 0)
	}

	// Idle for 5 minutes -> next connection alerts again.
	now = now.Add(300 * time.Second)
	if !n.OnConnect("10.10.10.20:50003", "peadmin", 1) {
		t.Fatalf("expected connection after idle cooldown to re-alert")
	}
}

func TestConnectionNotifier_NoStackedPopups(t *testing.T) {
	popupStarted := make(chan struct{})
	releasePopup := make(chan struct{})
	var popupCount atomic.Int32

	n := NewConnectionNotifier(NotifyConfig{
		ConsoleBeep:  false,
		WindowsPopup: true,
		OncePerIP:    true,
	})
	n.titleFn = func(string) {}
	n.popupFn = func(title, message string) {
		popupCount.Add(1)
		close(popupStarted)
		<-releasePopup
	}

	if !n.OnConnect("10.10.10.20:50001", "peadmin", 1) {
		t.Fatalf("expected first IP to alert")
	}
	<-popupStarted

	// While first dialog is still open, a second IP should not stack another popup.
	if !n.OnConnect("10.10.10.21:50001", "peadmin", 2) {
		t.Fatalf("expected second IP to log alert")
	}
	if popupCount.Load() != 1 {
		t.Fatalf("expected no stacked popup while dialog is open, got %d", popupCount.Load())
	}

	close(releasePopup)
}
