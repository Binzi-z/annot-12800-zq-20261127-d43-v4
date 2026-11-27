//go:build !windows

package fixture

import (
	"fmt"
	"net"
)

// 非 Windows 平台没有内核命名管道，统一退回 TCP 回环，保证逻辑可移植测试。
func listenPipe(address string) (Listener, error) {
	return nil, fmt.Errorf("named pipes are Windows-only; use -net=tcp")
}

func dialPipe(address string) (net.Conn, error) {
	return nil, fmt.Errorf("named pipes are Windows-only; use -net=tcp")
}
