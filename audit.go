package fixture

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// Fingerprint 对一条接口描述的“内容”计算稳定指纹。
// 指纹不包含 ID 本身：同编号热重插但内容变化时，指纹必然不同。
func Fingerprint(it Interface) string {
	h := sha256.New()
	fmt.Fprintf(h, "parent=%q|irq=%q|func=%q|mutex=%q|state=%q",
		it.ParentID, it.Interrupt, it.FunctionBit, it.MutexSlot, it.State)
	sum := h.Sum(nil)
	return "sha256:" + hex.EncodeToString(sum[:10])
}

// Report 是一次完整审计的输出。
type Report struct {
	Mode              string     `json:"mode"`
	EventsProcessed   int        `json:"events_processed"`
	PresentInterfaces []string   `json:"present_interfaces"`
	PendingInterfaces []string   `json:"pending_interfaces"`
	IsolationUnits    [][]string `json:"isolation_units"`
	Findings          []Finding  `json:"findings"`
	FirstError        *Finding   `json:"first_error,omitempty"`
	// NaiveMask：朴素“按编号信任”策略会放行的接口；Divergence 是它与正确
	// 隔离判定不一致的部分（即本应一起隔离却被朴素策略当作独立安全接口）。
	NaiveMask  []string `json:"naive_trust_mask"`
	Divergence []string `json:"naive_divergence"`
}

// StreamAuditor 按事件顺序维护合成描述，并在每个事件点重算审计判定。
type StreamAuditor struct {
	Legacy map[string]LegacyEntry // 读端固定的旧版映射（构造后不再变化）

	active     map[string]*Interface // key = 接口编号（同编号只保留最新代次）
	pending    map[string]*Interface
	order      []string // active 的接入顺序（去重）
	coGroups   map[string][]string
	locks      map[string]string // 互斥槽 -> 首个持有者（后续请求不覆盖）
	contention []contentionRecord
	events     []Event
	findings   []Finding
	firstSeen  map[string]int // finding 去重键 -> 首次出现的事件序号
}

// contentionRecord 是一次被拒绝的互斥槽争用请求。
type contentionRecord struct {
	Seq       int
	Slot      string
	Holder    string // 槽位当前持有者
	Contender string // 请求被拒绝的接口
}

// NewStreamAuditor 以读端已固定的旧版映射构造审计器。
func NewStreamAuditor(legacy []LegacyEntry) *StreamAuditor {
	m := make(map[string]LegacyEntry, len(legacy))
	for _, e := range legacy {
		m[e.ID] = e
	}
	return &StreamAuditor{
		Legacy:    m,
		active:    map[string]*Interface{},
		pending:   map[string]*Interface{},
		coGroups:  map[string][]string{},
		locks:     map[string]string{},
		firstSeen: map[string]int{},
	}
}

// Events 返回已处理事件的拷贝。
func (a *StreamAuditor) Events() []Event {
	out := make([]Event, len(a.events))
	copy(out, a.events)
	return out
}

// Active 返回当前已到齐接口的稳定列表。
func (a *StreamAuditor) Active() []string {
	out := append([]string(nil), a.order...)
	sort.Strings(out)
	return out
}

// Pending 返回当前缺父/缺成员的接口编号。
func (a *StreamAuditor) Pending() []string {
	out := make([]string, 0, len(a.pending))
	for id := range a.pending {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ProcessEvent 处理一个生命周期事件并返回该事件点新出现的发现。
func (a *StreamAuditor) ProcessEvent(ev Event) []Finding {
	a.events = append(a.events, ev)
	switch ev.Op {
	case "add", "replug":
		if ev.Interface != nil {
			it := *ev.Interface
			if it.Fingerprint == "" {
				it.Fingerprint = Fingerprint(it)
			}
			if it.State == "" {
				it.State = StatePresent
			}
			a.ingest(it, ev)
		}
	case "co-start-group":
		if ev.FunctionBit != "" {
			a.coGroups[ev.FunctionBit] = append([]string(nil), ev.MemberIDs...)
		}
	case "lock":
		if ev.MutexSlot != "" && ev.HolderID != "" {
			if holder, busy := a.locks[ev.MutexSlot]; busy && holder != ev.HolderID {
				// 槽位已被占用：争用请求被拒绝，首个持有者保持不变。
				a.contention = append(a.contention, contentionRecord{
					Seq: ev.Seq, Slot: ev.MutexSlot, Holder: holder, Contender: ev.HolderID,
				})
			} else if !busy {
				a.locks[ev.MutexSlot] = ev.HolderID
			}
		}
	}
	return a.recompute(ev.Seq)
}

func (a *StreamAuditor) ingest(it Interface, ev Event) {
	// 缺父节点：父已声明但尚未到齐 -> 进入 pending，等待父到达后晋升。
	if it.ParentID != "" {
		if _, parentActive := a.active[it.ParentID]; !parentActive {
			if _, parentPending := a.pending[it.ParentID]; !parentPending {
				it.State = StatePending
				a.pending[it.ID] = &it
				return
			}
		}
	}
	a.promote(&it)
}

func (a *StreamAuditor) promote(it *Interface) {
	if _, existed := a.active[it.ID]; !existed {
		a.order = append(a.order, it.ID)
	}
	delete(a.pending, it.ID)
	it.State = StatePresent
	a.active[it.ID] = it

	// 父节点到齐后，连带晋升所有等待它的子节点（按编号排序保证确定性）。
	var kids []string
	for id, p := range a.pending {
		if p.ParentID == it.ID {
			kids = append(kids, id)
		}
	}
	sort.Strings(kids)
	for _, id := range kids {
		child := *a.pending[id]
		child.State = StatePresent
		delete(a.pending, id)
		a.active[id] = &child
		if !contains(a.order, id) {
			a.order = append(a.order, id)
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// buildGraph 用当前 active 接口构建三类关系边。
func (a *StreamAuditor) buildGraph() *Graph {
	g := NewGraph()
	ids := a.Active()
	for _, id := range ids {
		g.AddNode(id)
	}
	byInterrupt := map[string][]string{}
	byFuncBit := map[string][]string{}
	for _, id := range ids {
		it := a.active[id]
		if it.ParentID != "" {
			if _, ok := a.active[it.ParentID]; ok {
				g.AddEdge(id, it.ParentID, EdgeMemoryChannel,
					fmt.Sprintf("接口 %s 经祖先 %s 复用内存通道", id, it.ParentID))
			}
		}
		if it.Interrupt != "" {
			byInterrupt[it.Interrupt] = append(byInterrupt[it.Interrupt], id)
		}
		if it.FunctionBit != "" {
			byFuncBit[it.FunctionBit] = append(byFuncBit[it.FunctionBit], id)
		}
	}
	for irq, members := range byInterrupt {
		sort.Strings(members)
		for i := 1; i < len(members); i++ {
			g.AddEdge(members[0], members[i], EdgeSharedInterrupt,
				fmt.Sprintf("中断线 %s 共享", irq))
		}
	}
	// 共同启动：优先采用显式事件声明的组成员，缺员用 active 中同功能位接口补齐视角。
	for bit, declared := range a.coGroups {
		members := append([]string(nil), declared...)
		for _, id := range ids {
			if a.active[id].FunctionBit == bit {
				members = append(members, id)
			}
		}
		members = uniqueSorted(members)
		for i := 1; i < len(members); i++ {
			if g.HasNode(members[0]) && g.HasNode(members[i]) {
				g.AddEdge(members[0], members[i], EdgeCoStart,
					fmt.Sprintf("功能位 %s 要求共同启动", bit))
			}
		}
	}
	// 没有显式组事件、仅靠功能位字段形成的共同启动关系。
	declaredBits := map[string]bool{}
	for bit := range a.coGroups {
		declaredBits[bit] = true
	}
	for bit, members := range byFuncBit {
		if declaredBits[bit] {
			continue
		}
		sort.Strings(members)
		for i := 1; i < len(members); i++ {
			g.AddEdge(members[0], members[i], EdgeCoStart,
				fmt.Sprintf("功能位 %s 要求共同启动", bit))
		}
	}
	return g
}

func uniqueSorted(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// recompute 在当前事件点重算全部判定，只把“首次出现”的发现追加到历史里。
func (a *StreamAuditor) recompute(seq int) []Finding {
	g := a.buildGraph()
	dsu := NewDSU()
	dsu.UnionGraph(g)

	current := map[string]Finding{}

	// 1) 未知接口与旧版已知可信接口同处一个隔离单元。
	for _, id := range g.Nodes() {
		legacy, known := a.Legacy[id]
		if known && legacy.TrustedIsolation {
			continue
		}
		unit := dsu.ComponentOf(id)
		var trustedPeer string
		for _, peer := range unit {
			if le, ok := a.Legacy[peer]; ok && le.TrustedIsolation {
				trustedPeer = peer
				break
			}
		}
		if trustedPeer == "" {
			continue
		}
		path := g.ShortestPath(trustedPeer, id)
		key := string(FindingUnknownPeer) + ":" + trustedPeer + "->" + id
		current[key] = Finding{
			Code:     FindingUnknownPeer,
			EventSeq: seq,
			Summary:  fmt.Sprintf("未知接口 %s 与旧版可信接口 %s 属同一隔离单元，不得当作独立安全接口", id, trustedPeer),
			Anchor:   id,
			Path:     ToEvidence(path),
			UnitIDs:  append([]string(nil), unit...),
		}
	}

	// 2) 指纹漂移：同编号热重插内容与读端固定的旧版不同。
	for _, id := range g.Nodes() {
		le, ok := a.Legacy[id]
		if !ok {
			continue
		}
		cur := a.active[id]
		if cur.Generation > le.Generation && cur.Fingerprint != le.Fingerprint {
			key := string(FindingFingerprintDrift) + ":" + id
			current[key] = Finding{
				Code:     FindingFingerprintDrift,
				EventSeq: seq,
				Summary:  fmt.Sprintf("接口 %s 热重插代次 %d 内容指纹 %s 与读端固定的 %s 不一致", id, cur.Generation, cur.Fingerprint, le.Fingerprint),
				Anchor:   id,
				UnitIDs:  dsu.ComponentOf(id),
				Extra: map[string]any{
					"legacy_generation":   le.Generation,
					"current_generation":  cur.Generation,
					"legacy_fingerprint":  le.Fingerprint,
					"current_fingerprint": cur.Fingerprint,
				},
			}
		}
	}

	// 3) 共同启动组缺员（最后一个子接口尚未到齐）。
	for bit, members := range a.coGroups {
		var missing []string
		for _, m := range members {
			if !g.HasNode(m) {
				missing = append(missing, m)
			}
		}
		if len(missing) == 0 {
			continue
		}
		sort.Strings(missing)
		present := uniqueSorted(filter(members, func(m string) bool { return g.HasNode(m) }))
		anchor := bit
		if len(present) > 0 {
			anchor = present[0]
		}
		key := string(FindingCoStartIncomplete) + ":" + bit
		current[key] = Finding{
			Code:     FindingCoStartIncomplete,
			EventSeq: seq,
			Summary:  fmt.Sprintf("功能位 %s 的共同启动组缺员 %v，提前放行将破坏共同启动不变量", bit, missing),
			Anchor:   anchor,
			UnitIDs:  present,
			Extra:    map[string]any{"function_bit": bit, "missing": missing, "declared": members},
		}
	}

	// 4) 互斥槽争用：只对实际发出的锁请求判定，描述符里声明同一槽位不算争用。
	for _, c := range a.contention {
		key := string(FindingMutexContention) + ":" + c.Slot + ":" + c.Contender
		path := g.ShortestPath(c.Holder, c.Contender)
		current[key] = Finding{
			Code:     FindingMutexContention,
			EventSeq: c.Seq,
			Summary:  fmt.Sprintf("互斥槽 %s 已由 %s 持有，接口 %s 的争用必须被拒绝", c.Slot, c.Holder, c.Contender),
			Anchor:   c.Contender,
			Path:     ToEvidence(path),
			UnitIDs:  uniqueSorted([]string{c.Holder, c.Contender}),
			Extra:    map[string]any{"slot": c.Slot, "holder": c.Holder, "contender": c.Contender},
		}
	}

	// 仅保留首次出现的发现作为历史。
	var fresh []Finding
	keys := make([]string, 0, len(current))
	for k := range current {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := current[k]
		if first, ok := a.firstSeen[k]; ok {
			f.EventSeq = first // 历史证据锚定在首个错误可见点
			continue
		}
		a.firstSeen[k] = seq
		a.findings = append(a.findings, f)
		fresh = append(fresh, f)
	}
	return fresh
}

func filter(xs []string, keep func(string) bool) []string {
	var out []string
	for _, x := range xs {
		if keep(x) {
			out = append(out, x)
		}
	}
	return out
}

// BuildReport 汇总当前审计状态。firstError 取最早事件点的发现。
func (a *StreamAuditor) BuildReport(mode string) Report {
	g := a.buildGraph()
	dsu := NewDSU()
	dsu.UnionGraph(g)

	compMap := dsu.Components()
	roots := make([]string, 0, len(compMap))
	for r := range compMap {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	units := make([][]string, 0, len(roots))
	for _, r := range roots {
		units = append(units, compMap[r])
	}

	// 朴素策略：凡是旧版映射里 TrustedIsolation 的编号都独立放行，
	// 完全不看它当前与谁连通。
	var naive []string
	for id, le := range a.Legacy {
		if le.TrustedIsolation {
			if _, ok := a.active[id]; ok {
				naive = append(naive, id)
			}
		}
	}
	sort.Strings(naive)

	// 分歧：被朴素策略放行、但其隔离单元里存在未知/漂移接口的编号。
	divergeSet := map[string]bool{}
	for _, id := range naive {
		for _, peer := range dsu.ComponentOf(id) {
			le, known := a.Legacy[peer]
			if !known || !le.TrustedIsolation {
				divergeSet[id] = true
			} else if cur := a.active[peer]; cur != nil && cur.Fingerprint != le.Fingerprint {
				divergeSet[id] = true
			}
		}
	}
	var divergence []string
	for id := range divergeSet {
		divergence = append(divergence, id)
	}
	sort.Strings(divergence)

	rep := Report{
		Mode:              mode,
		EventsProcessed:   len(a.events),
		PresentInterfaces: g.Nodes(),
		PendingInterfaces: a.Pending(),
		IsolationUnits:    units,
		Findings:          append([]Finding(nil), a.findings...),
		NaiveMask:         naive,
		Divergence:        divergence,
	}
	if len(a.findings) > 0 {
		first := a.findings[0]
		for _, f := range a.findings[1:] {
			if f.EventSeq < first.EventSeq {
				first = f
			}
		}
		rep.FirstError = &first
	}
	return rep
}
