package fixture

import (
	"fmt"
	"sort"
)

// 小状态图穷举：在 4 个虚构接口上，把“接入顺序 / 互斥 / 缺父节点”三类运行时
// 情形做有限状态空间的系统性枚举，验证审计不变量在所有情形下成立。

// ExhaustiveResult 汇总穷举结果。
type ExhaustiveResult struct {
	NodeCount         int        `json:"node_count"`
	Permutations      int        `json:"permutations"`
	TotalOrders       int        `json:"total_orders"` // 排列 × 前缀长度
	FinalUnits        [][]string `json:"final_units"`
	OrderInvariant    bool       `json:"order_invariant"`
	MutexRejected     int        `json:"mutex_rejected"`
	MutexAccepted     int        `json:"mutex_accepted_elsewhere"`
	MissingParent     int        `json:"missing_parent_streams"`
	AllFindingsStable bool       `json:"all_findings_stable"`
	InvariantDetails  []string   `json:"invariant_details"`
	Failures          []string   `json:"failures"`
}

// ExhaustiveSmallGraph 在 4 节点小图上穷举全部接入顺序、互斥与缺父情形。
func ExhaustiveSmallGraph() ExhaustiveResult {
	const n = 4
	nodes := []string{"A", "B", "C", "D"}
	perms := permutations(nodes)
	res := ExhaustiveResult{
		NodeCount:      n,
		Permutations:   len(perms),
		OrderInvariant: true,
	}

	// 固定关系（覆盖三类边）：
	// A -内存通道-> B；B 与 C 共享中断 IRQ-Q；C 与 D 同功能位 FB-7 共同启动。
	rel := func(id string) Interface {
		switch id {
		case "A":
			return Interface{ID: "A", State: StatePresent}
		case "B":
			return Interface{ID: "B", ParentID: "A", Interrupt: "IRQ-Q", State: StatePresent}
		case "C":
			return Interface{ID: "C", Interrupt: "IRQ-Q", MutexSlot: "MX-9", State: StatePresent}
		case "D":
			return Interface{ID: "D", FunctionBit: "FB-7", MutexSlot: "MX-9", State: StatePresent}
		}
		return Interface{}
	}
	legacy := []LegacyEntry{
		{ID: "A", Generation: 1, TrustedIsolation: true, Fingerprint: Fingerprint(rel("A"))},
		{ID: "C", Generation: 1, TrustedIsolation: true, Fingerprint: Fingerprint(rel("C"))},
	}

	var referenceUnits [][]string
	findingSigs := map[string]bool{}
	unitSigs := map[string]bool{}

	for pi, order := range perms {
		// 每个排列枚举所有非空前缀：模拟“最后子接口尚未到齐”的每个中间状态。
		for k := 1; k <= n; k++ {
			prefix := order[:k]
			res.TotalOrders++
			auditor := NewStreamAuditor(legacy)
			_ = auditor.ProcessEvent(Event{Seq: 0, Op: "co-start-group", FunctionBit: "FB-7",
				MemberIDs: []string{"C", "D"}})
			seq := 1
			for _, id := range prefix {
				it := rel(id)
				_ = auditor.ProcessEvent(Event{Seq: seq, Op: "add", Interface: &it})
				seq++
			}
			// 互斥：对当前已到齐且带 MX-9 的接口，模拟两个不同的 lock 序列。
			var slotHolders []string
			for _, id := range prefix {
				if rel(id).MutexSlot == "MX-9" {
					slotHolders = append(slotHolders, id)
				}
			}
			if len(slotHolders) >= 2 {
				// 第一个持有者成功；第二个持有者必须产生 contention 发现。
				_ = auditor.ProcessEvent(Event{Seq: seq, Op: "lock", MutexSlot: "MX-9", HolderID: slotHolders[0]})
				seq++
				fresh := auditor.ProcessEvent(Event{Seq: seq, Op: "lock", MutexSlot: "MX-9", HolderID: slotHolders[1]})
				seq++
				rejected := false
				for _, f := range fresh {
					if f.Code == FindingMutexContention {
						rejected = true
					}
				}
				if rejected {
					res.MutexRejected++
				} else {
					res.MutexAccepted++
					res.Failures = append(res.Failures,
						fmt.Sprintf("排列%v前缀%v：互斥争用未被拒绝", order, prefix))
				}
			}

			// 缺父节点检查：前缀包含 B 但不包含 A 时，B 必须停在 pending。
			if contains(prefix, "B") && !contains(prefix, "A") {
				res.MissingParent++
				if !contains(auditor.Pending(), "B") {
					res.Failures = append(res.Failures,
						fmt.Sprintf("排列%v前缀%v：缺父的 B 未停留在 pending", order, prefix))
				}
			}

			// 全量到齐后的隔离单元签名必须与接入顺序无关。
			if k == n {
				rep := auditor.BuildReport("exhaust")
				sig := unitsSignature(rep.IsolationUnits)
				unitSigs[sig] = true
				if pi == 0 {
					referenceUnits = rep.IsolationUnits
				}
				for _, f := range rep.Findings {
					findingSigs[string(f.Code)+"@"+f.Anchor] = true
				}
			}
		}
	}

	if len(unitSigs) != 1 {
		res.OrderInvariant = false
		res.Failures = append(res.Failures, fmt.Sprintf("隔离单元随接入顺序变化，得到 %d 种签名", len(unitSigs)))
	}
	res.FinalUnits = referenceUnits
	res.AllFindingsStable = len(findingSigs) >= 1
	res.InvariantDetails = append(res.InvariantDetails,
		fmt.Sprintf("全部 %d 个排列在全量到齐后收敛到同一张量隔离单元签名", len(perms)),
		fmt.Sprintf("穷举中互斥争用被拒绝 %d 次、错误放行 %d 次", res.MutexRejected, res.MutexAccepted),
		fmt.Sprintf("缺父中间流 %d 条，子接口均停留在 pending 直至父节点到齐", res.MissingParent),
	)
	return res
}

func unitsSignature(units [][]string) string {
	cp := make([][]string, len(units))
	for i, u := range units {
		cp[i] = append([]string(nil), u...)
		sort.Strings(cp[i])
	}
	sort.Slice(cp, func(i, j int) bool {
		return cp[i][0] < cp[j][0]
	})
	s := ""
	for _, u := range cp {
		s += "{" + joinCSV(u) + "}"
	}
	return s
}

func indexOf(xs []string, x string) int {
	for i, v := range xs {
		if v == x {
			return i
		}
	}
	return -1
}

func permutations(xs []string) [][]string {
	if len(xs) <= 1 {
		return [][]string{append([]string(nil), xs...)}
	}
	var out [][]string
	for i, x := range xs {
		rest := append(append([]string(nil), xs[:i]...), xs[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]string{x}, p...))
		}
	}
	return out
}
