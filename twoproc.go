package fixture

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"
)

// 双进程复测：
//   - 写端（当前进程）创建命名管道/TCP 监听点，拉起一个真实的读端子进程；
//   - 读端子进程拨号后，先收一份“旧版映射”并在整个生命周期内冻结，不再改写；
//   - 写端逐事件推送合成描述，读端每个事件点回送当前判定；
//   - 读端同时跑朴素“按编号信任”策略，用于暴露错误放行分歧。

const (
	envReader   = "FIXTURE_READER"
	envNet      = "FIXTURE_NET"
	envAddr     = "FIXTURE_ADDR"
	envScenario = "FIXTURE_SCENARIO"
)

// ReaderVerdict 是读端在单个事件点的判定快照。
type ReaderVerdict struct {
	Seq             int       `json:"seq"`
	FreshFindings   []Finding `json:"fresh_findings"`
	TrustedNow      []string  `json:"trusted_now"`      // 正确隔离判定下当前可放行
	NaiveTrusted    []string  `json:"naive_trusted"`    // 朴素按编号信任放行
	WronglyAdmitted []string  `json:"wrongly_admitted"` // 朴素策略错误放行的接口
	Pending         []string  `json:"pending"`
}

// ScenarioRunRecord 是一个场景双进程复测的完整记录。
type ScenarioRunRecord struct {
	Scenario     string          `json:"scenario"`
	Transport    string          `json:"transport"`
	Address      string          `json:"address"`
	WriterPID    int             `json:"writer_pid"`
	ReaderPID    int             `json:"reader_pid"`
	LegacyFrozen []LegacyEntry   `json:"legacy_frozen"`
	Verdicts     []ReaderVerdict `json:"verdicts"`
	FinalReport  *Report         `json:"final_report"`
	// InProcessReport 是同事件流在写端进程内单进程复算的结果，
	// 与子进程 FinalReport 逐项比对，证明传输没有改变判定。
	InProcessReport *Report `json:"in_process_report"`
	ReportsMatch    bool    `json:"reports_match"`
}

// IsReaderProcess 报告当前进程是否应以读端模式运行。
func IsReaderProcess() bool { return os.Getenv(envReader) == "1" }

// RunReader 是读端子进程入口：拨号、冻结旧版映射、逐事件审计并回送判定。
func RunReader() error {
	network := os.Getenv(envNet)
	address := os.Getenv(envAddr)
	scenario := os.Getenv(envScenario)

	name, _, err := ScenarioByName(scenario)
	if err != nil {
		return err
	}
	conn, err := dialWithRetry(network, address, 10*time.Second)
	if err != nil {
		return fmt.Errorf("reader dial: %w", err)
	}
	defer conn.Close()

	if err := WriteMessage(conn, Message{Type: "hello", ReaderPID: os.Getpid(), Scenario: name}); err != nil {
		return err
	}
	// 旧版映射在收到的一刻冻结，之后只读。
	hello, err := ReadMessage(conn)
	if err != nil {
		return err
	}
	if hello.Type != "legacy-freeze" {
		return fmt.Errorf("reader: expected legacy-freeze, got %q", hello.Type)
	}
	frozen := append([]LegacyEntry(nil), hello.Legacy...)
	auditor := NewStreamAuditor(frozen)

	// 朴素策略的信任集合：启动时根据冻结映射一次性确定，热重插也不更新。
	naiveTrust := map[string]bool{}
	for _, le := range frozen {
		if le.TrustedIsolation {
			naiveTrust[le.ID] = true
		}
	}

	for {
		msg, err := ReadMessage(conn)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
		if msg.Type == "done" {
			rep := auditor.BuildReport("reader:" + name)
			return WriteMessage(conn, Message{Type: "result", Report: &rep})
		}
		if msg.Type != "event" || msg.Event == nil {
			return fmt.Errorf("reader: unexpected message %q", msg.Type)
		}
		fresh := auditor.ProcessEvent(*msg.Event)

		// 正确判定：只有“旧版已知且指纹未漂移、且其隔离单元内没有未知同伴”
		// 的接口才可放行。
		g := auditor.buildGraph()
		dsu := NewDSU()
		dsu.UnionGraph(g)
		var trustedNow, wrongly []string
		for _, id := range g.Nodes() {
			le, known := auditor.Legacy[id]
			if !known || !le.TrustedIsolation {
				continue
			}
			cur := auditor.active[id]
			safe := cur.Fingerprint == le.Fingerprint
			if safe {
				for _, peer := range dsu.ComponentOf(id) {
					ple, pok := auditor.Legacy[peer]
					if !pok || !ple.TrustedIsolation {
						safe = false
						break
					}
					if pc := auditor.active[peer]; pc != nil && pc.Fingerprint != ple.Fingerprint {
						safe = false
						break
					}
				}
			}
			if safe {
				trustedNow = append(trustedNow, id)
			}
			// 朴素策略无视连通关系与指纹，只要编号在冻结映射里就放行。
			if naiveTrust[id] && !safe {
				wrongly = append(wrongly, id)
			}
		}
		var naiveList []string
		for id := range naiveTrust {
			if _, ok := auditor.active[id]; ok {
				naiveList = append(naiveList, id)
			}
		}
		verdict := ReaderVerdict{
			Seq:             msg.Event.Seq,
			FreshFindings:   fresh,
			TrustedNow:      sortedCopy(trustedNow),
			NaiveTrusted:    sortedCopy(naiveList),
			WronglyAdmitted: sortedCopy(wrongly),
			Pending:         auditor.Pending(),
		}
		if err := WriteMessage(conn, Message{Type: "status", Seq: msg.Event.Seq, Fresh: fresh, Text: encodeVerdict(verdict)}); err != nil {
			return err
		}
	}
}

// RunScenarioTwoProcess 由写端调用：监听、拉起子进程、推送事件并收集复测记录。
func RunScenarioTwoProcess(scenarioName, network, address string) (*ScenarioRunRecord, error) {
	ln, err := ListenTransport(network, address)
	if err != nil {
		return nil, fmt.Errorf("listen %s %s: %w", network, address, err)
	}
	defer ln.Close()
	// 必须把监听器的实际地址交给子进程：TCP 端口 0 会由内核分配，
	// 管道短名也会被规范化成 \\.\pipe\... 形式。
	listenAddr := ln.Addr().String()

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "reader")
	cmd.Env = append(os.Environ(),
		envReader+"=1",
		envNet+"="+network,
		envAddr+"="+listenAddr,
		envScenario+"="+scenarioName,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("spawn reader: %w", err)
	}

	conn, err := ln.Accept()
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("accept: %w", err)
	}
	defer conn.Close()

	hello, err := ReadMessage(conn)
	if err != nil {
		return nil, err
	}
	if hello.Type != "hello" {
		return nil, fmt.Errorf("writer: expected hello, got %q", hello.Type)
	}

	name, events, err := ScenarioByName(scenarioName)
	if err != nil {
		return nil, err
	}
	legacy := LegacyFixture()
	record := &ScenarioRunRecord{
		Scenario:     name,
		Transport:    network,
		Address:      listenAddr,
		WriterPID:    os.Getpid(),
		ReaderPID:    hello.ReaderPID,
		LegacyFrozen: legacy,
	}

	if err := WriteMessage(conn, Message{Type: "legacy-freeze", Legacy: legacy}); err != nil {
		return nil, err
	}

	// 写端进程内同时跑一份单进程参照。
	ref := NewStreamAuditor(append([]LegacyEntry(nil), legacy...))
	for _, ev := range events {
		if err := WriteMessage(conn, Message{Type: "event", Event: &ev}); err != nil {
			return nil, err
		}
		ref.ProcessEvent(ev)

		reply, err := ReadMessage(conn)
		if err != nil {
			return nil, err
		}
		if reply.Type != "status" {
			return nil, fmt.Errorf("writer: expected status, got %q", reply.Type)
		}
		record.Verdicts = append(record.Verdicts, ReaderVerdict{
			Seq:             reply.Seq,
			FreshFindings:   reply.Fresh,
			TrustedNow:      extractField(reply.Text, "trusted_now"),
			NaiveTrusted:    extractField(reply.Text, "naive_trusted"),
			WronglyAdmitted: extractField(reply.Text, "wrongly_admitted"),
			Pending:         extractField(reply.Text, "pending"),
		})
	}
	if err := WriteMessage(conn, Message{Type: "done"}); err != nil {
		return nil, err
	}
	result, err := ReadMessage(conn)
	if err != nil {
		return nil, err
	}
	if result.Type != "result" || result.Report == nil {
		return nil, fmt.Errorf("writer: expected result, got %q", result.Type)
	}
	record.FinalReport = result.Report

	refReport := ref.BuildReport("writer-ref:" + name)
	record.InProcessReport = &refReport
	record.ReportsMatch = reportsEqual(result.Report, &refReport)

	waitErr := cmd.Wait()
	if waitErr != nil {
		return record, fmt.Errorf("reader exit: %w", waitErr)
	}
	return record, nil
}

func dialWithRetry(network, address string, budget time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(budget)
	var lastErr error
	for time.Now().Before(deadline) {
		c, err := DialTransport(network, address)
		if err == nil {
			return c, nil
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	return nil, lastErr
}

func sortedCopy(xs []string) []string {
	out := append([]string(nil), xs...)
	return uniqueSorted(out)
}

// encodeVerdict/extractField 用简单的行编码携带判定列表，避免再开一层嵌套消息。
func encodeVerdict(v ReaderVerdict) string {
	return fmt.Sprintf("trusted_now=%s\nnaive_trusted=%s\nwrongly_admitted=%s\npending=%s",
		joinCSV(v.TrustedNow), joinCSV(v.NaiveTrusted), joinCSV(v.WronglyAdmitted), joinCSV(v.Pending))
}

func extractField(text, field string) []string {
	prefix := field + "="
	for _, line := range splitLines(text) {
		if len(line) >= len(prefix) && line[:len(prefix)] == prefix {
			val := line[len(prefix):]
			if val == "" {
				return nil
			}
			return splitCSV(val)
		}
	}
	return nil
}

func joinCSV(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}

func splitCSV(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

func reportsEqual(a, b *Report) bool {
	if a.EventsProcessed != b.EventsProcessed || len(a.Findings) != len(b.Findings) {
		return false
	}
	if len(a.IsolationUnits) != len(b.IsolationUnits) || len(a.Divergence) != len(b.Divergence) {
		return false
	}
	for i := range a.IsolationUnits {
		if len(a.IsolationUnits[i]) != len(b.IsolationUnits[i]) {
			return false
		}
		for j := range a.IsolationUnits[i] {
			if a.IsolationUnits[i][j] != b.IsolationUnits[i][j] {
				return false
			}
		}
	}
	for i := range a.Divergence {
		if a.Divergence[i] != b.Divergence[i] {
			return false
		}
	}
	for i := range a.Findings {
		fa, fb := a.Findings[i], b.Findings[i]
		if fa.Code != fb.Code || fa.Anchor != fb.Anchor || fa.EventSeq != fb.EventSeq {
			return false
		}
	}
	return true
}
