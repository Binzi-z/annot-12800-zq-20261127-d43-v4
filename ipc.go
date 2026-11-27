package fixture

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
)

// 传输层：Windows 上优先使用内核命名管道（纯标准库 syscall，无 cgo、无外部依赖），
// 其余平台或显式指定时退回到 TCP 回环。两种传输都实现 net.Conn，消息分帧一致。

// Listener 抽象命名管道监听器与 TCP 监听器的公共行为。
type Listener interface {
	Accept() (net.Conn, error)
	Close() error
	Addr() net.Addr
}

// ListenTransport 在指定网络上监听。network 为 "pipe" 时使用 Windows 命名管道，
// 为 "tcp" 时在 127.0.0.1 上监听；address 为管道名或 TCP 地址。
func ListenTransport(network, address string) (Listener, error) {
	if network == "pipe" {
		return listenPipe(address)
	}
	return net.Listen("tcp", address)
}

// DialTransport 连接对端监听点，带重试以覆盖“子进程先于 Accept 启动”的竞态。
func DialTransport(network, address string) (net.Conn, error) {
	if network == "pipe" {
		return dialPipe(address)
	}
	return net.Dial("tcp", address)
}

// Message 是写端（编排进程）与读端（审计子进程）之间的统一信封。
type Message struct {
	Type      string        `json:"type"` // hello / event / status / done / result / error
	Scenario  string        `json:"scenario,omitempty"`
	Seq       int           `json:"seq,omitempty"`
	Event     *Event        `json:"event,omitempty"`
	Legacy    []LegacyEntry `json:"legacy,omitempty"`
	Fresh     []Finding     `json:"fresh,omitempty"`
	Report    *Report       `json:"report,omitempty"`
	ReaderPID int           `json:"reader_pid,omitempty"`
	WriterPID int           `json:"writer_pid,omitempty"`
	Text      string        `json:"text,omitempty"`
}

// WriteMessage 以 4 字节大端长度前缀 + JSON 写出一条消息。
func WriteMessage(w io.Writer, m Message) error {
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadMessage 读回一条长度前缀 JSON 消息。
func ReadMessage(r io.Reader) (Message, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Message{}, err
	}
	n := binary.BigEndian.Uint32(header[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Message{}, err
	}
	var m Message
	err := json.Unmarshal(buf, &m)
	return m, err
}
