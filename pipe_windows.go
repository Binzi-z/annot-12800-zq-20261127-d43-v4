//go:build windows

package fixture

import (
	"errors"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// 本文件只用 Go 标准库的 syscall / windows 句柄封装实现命名管道，
// 不依赖 golang.org/x/sys 或任何第三方包。

var (
	modkernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCreateNamedPipeW    = modkernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe    = modkernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe = modkernel32.NewProc("DisconnectNamedPipe")
)

const (
	cPipeAccessDuplex       = 0x00000003
	cPipeTypeByte           = 0x00000000
	cPipeWait               = 0x00000000
	cPipeUnlimitedInstances = 255
	// ERROR_FILE_NOT_FOUND(2)/ERROR_PIPE_BUSY(231)：管道尚未就绪或实例全忙，需重试。
	cErrorFileNotFound = 2
	cErrorPipeBusy     = 231
)

// pipeAddr 实现 net.Addr。
type pipeAddr struct{ name string }

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return a.name }

// pipeListener 在单个命名管道实例上接受一次连接（本工具每个场景独立建管）。
type pipeListener struct {
	handle syscall.Handle
	path   string
	closed bool
}

func listenPipe(address string) (Listener, error) {
	path := address
	if len(path) >= 4 && path[:4] != `\\.\` {
		path = `\\.\pipe\` + address
	}
	namePtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// 同步句柄：ConnectNamedPipe 会阻塞到客户端接入，符合“两个真实进程”的握手模型。
	r1, _, e1 := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(cPipeAccessDuplex),
		uintptr(cPipeTypeByte|cPipeWait),
		uintptr(cPipeUnlimitedInstances),
		4096, // 输出缓冲
		4096, // 输入缓冲
		0,    // 默认超时
		0,    // 默认安全描述符
	)
	handle := syscall.Handle(r1)
	if handle == syscall.InvalidHandle {
		return nil, syscall.Errno(e1.(syscall.Errno))
	}
	return &pipeListener{handle: handle, path: path}, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	r1, _, e1 := procConnectNamedPipe.Call(uintptr(l.handle), 0)
	if r1 == 0 {
		errno := e1.(syscall.Errno)
		// ERROR_PIPE_CONNECTED (535) 表示客户端在 Connect 之前就已连上，属于成功。
		if errno != 535 {
			return nil, errno
		}
	}
	file := os.NewFile(uintptr(l.handle), l.path)
	if file == nil {
		return nil, errors.New("os.NewFile returned nil for pipe handle")
	}
	return &pipeConn{File: file, addr: pipeAddr{name: l.path}}, nil
}

func (l *pipeListener) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	return syscall.CloseHandle(l.handle)
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{name: l.path} }

// pipeConn 把 *os.File 包装成 net.Conn（命名管道本身是全双工字节流）。
type pipeConn struct {
	*os.File
	addr pipeAddr
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.addr }

func (c *pipeConn) SetDeadline(t time.Time) error      { return c.File.SetDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.File.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.File.SetWriteDeadline(t) }

func (c *pipeConn) Close() error {
	_, _, _ = procDisconnectNamedPipe.Call(uintptr(c.Fd()))
	return c.File.Close()
}

func dialPipe(address string) (net.Conn, error) {
	path := address
	if len(path) >= 4 && path[:4] != `\\.\` {
		path = `\\.\pipe\` + address
	}
	namePtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// 不依赖 WaitNamedPipeW（部分沙箱会拦截该查询并返回 ERROR_FILE_NOT_FOUND）。
	// 直接重试 CreateFile：管道尚未监听时返回 2、实例全忙时返回 231，均按退避重试。
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for {
		h, err := syscall.CreateFile(namePtr,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			0, nil, syscall.OPEN_EXISTING,
			syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			file := os.NewFile(uintptr(h), path)
			return &pipeConn{File: file, addr: pipeAddr{name: path}}, nil
		}
		lastErr = err
		if errno, ok := err.(syscall.Errno); ok &&
			errno != cErrorFileNotFound && errno != cErrorPipeBusy {
			return nil, err // 权限等其它错误不应靠重试掩盖
		}
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(20 * time.Millisecond)
	}
}
