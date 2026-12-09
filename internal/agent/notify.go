package agent

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type clientNotifyState struct {
	firstConnectedAt time.Time
	lastNotifiedAt   time.Time
	lastSeenAt       time.Time
	totalConnections int
}

// ConnectionNotifier deduplicates SSH connection notifications by client IP so
// repeated short-lived `ssh exec` sessions from an AI Agent do not flood popups,
// beeps, or console banners.
type ConnectionNotifier struct {
	cfg       NotifyConfig
	mu        sync.Mutex
	clients   map[string]*clientNotifyState
	popupOpen atomic.Bool
	nowFn     func() time.Time
	popupFn   func(title, message string)
	titleFn   func(title string)
}

func NewConnectionNotifier(cfg NotifyConfig) *ConnectionNotifier {
	if cfg.CooldownSeconds <= 0 {
		cfg.CooldownSeconds = 300
	}
	return &ConnectionNotifier{
		cfg:     cfg,
		clients: make(map[string]*clientNotifyState),
		nowFn:   time.Now,
		popupFn: showPlatformPopup,
		titleFn: setPlatformConsoleTitle,
	}
}

func extractRemoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

// OnConnect handles a newly authenticated SSH connection.
// Returns true when a prominent alert (banner/beep/popup) was triggered.
func (n *ConnectionNotifier) OnConnect(remoteAddr, username string, activeCount int) bool {
	now := n.nowFn()
	clientIP := extractRemoteHost(remoteAddr)

	var (
		shouldAlert bool
		totalConns  int
	)

	n.mu.Lock()
	st, exists := n.clients[clientIP]
	if !exists {
		st = &clientNotifyState{
			firstConnectedAt: now,
			lastNotifiedAt:   now,
			lastSeenAt:       now,
			totalConnections: 1,
		}
		n.clients[clientIP] = st
		shouldAlert = true
		totalConns = 1
	} else {
		st.totalConnections++
		prevSeen := st.lastSeenAt
		st.lastSeenAt = now
		totalConns = st.totalConnections

		if !n.cfg.OncePerIP {
			cooldown := time.Duration(n.cfg.CooldownSeconds) * time.Second
			if now.Sub(prevSeen) >= cooldown {
				st.lastNotifiedAt = now
				shouldAlert = true
			}
		}
	}
	n.mu.Unlock()

	if n.titleFn != nil {
		n.titleFn(fmt.Sprintf("PE SSH Agent - 维护中 (%s) | 活跃: %d | 累计: %d", clientIP, activeCount, totalConns))
	}

	if !shouldAlert {
		log.Printf("[SSH] 复用已连接工作机 %s (用户: %s, 累计连接: %d, 活跃: %d)",
			clientIP, username, totalConns, activeCount)
		return false
	}

	ts := now.Format("2006-01-02 15:04:05")
	if n.cfg.ConsoleBeep {
		fmt.Print("\a")
	}
	fmt.Printf("\n============================================================\n")
	fmt.Printf("  [!] 检测到新的 SSH 维护连接建立！\n")
	fmt.Printf("  时间: %s\n", ts)
	fmt.Printf("  来源工作机: %s\n", clientIP)
	fmt.Printf("  登录用户: %s  |  当前活跃连接数: %d\n", username, activeCount)
	if n.cfg.OncePerIP {
		fmt.Printf("  提示: 后续来自同一工作机的 ssh exec 连接将静默复用，不再重复弹窗\n")
	}
	fmt.Printf("============================================================\n\n")

	if n.cfg.WindowsPopup && n.popupFn != nil && n.popupOpen.CompareAndSwap(false, true) {
		go func() {
			defer n.popupOpen.Store(false)
			msg := fmt.Sprintf("检测到 SSH 维护连接已建立！\n\n来源工作机: %s\n登录用户: %s\n建立时间: %s",
				clientIP, username, ts)
			if n.cfg.OncePerIP {
				msg += "\n\n后续来自同一工作机的命令执行将不再重复弹窗。"
			}
			n.popupFn("PE 远程维护提示", msg)
		}()
	}

	return true
}

// OnDisconnect updates client idle timestamp and refreshes the console title.
func (n *ConnectionNotifier) OnDisconnect(remoteAddr string, activeCount int) {
	now := n.nowFn()
	clientIP := extractRemoteHost(remoteAddr)

	n.mu.Lock()
	totalConns := 0
	if st, ok := n.clients[clientIP]; ok {
		st.lastSeenAt = now
		totalConns = st.totalConnections
	}
	n.mu.Unlock()

	if n.titleFn != nil && totalConns > 0 {
		n.titleFn(fmt.Sprintf("PE SSH Agent - 维护中 (%s) | 活跃: %d | 累计: %d", clientIP, activeCount, totalConns))
	}
}
