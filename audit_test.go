package fixture

import (
	"testing"
)

func TestGraphDSUAndShortestPath(t *testing.T) {
	g := NewGraph()
	g.AddEdge("I1", "I2", EdgeMemoryChannel, "m")
	g.AddEdge("I2", "I3", EdgeMemoryChannel, "m")
	g.AddEdge("I3", "I4", EdgeSharedInterrupt, "irq")
	// 重复边不应计入两次。
	if g.AddEdge("I1", "I2", EdgeMemoryChannel, "m") {
		t.Fatal("duplicate edge should be deduplicated")
	}
	dsu := NewDSU()
	dsu.UnionGraph(g)
	unit := dsu.ComponentOf("I1")
	if len(unit) != 4 {
		t.Fatalf("expected single unit of 4, got %v", unit)
	}
	path := g.ShortestPath("I1", "I4")
	if len(path) != 3 {
		t.Fatalf("expected path length 3, got %d: %v", len(path), path)
	}
	if path[0].From != "I1" || path[2].To != "I4" {
		t.Fatalf("unexpected path endpoints: %v", path)
	}
	if g.ShortestPath("I1", "ghost") != nil {
		t.Fatal("path to absent node must be nil")
	}
}

func TestScenarioA_UnknownPeerAndMutex(t *testing.T) {
	_, events := ScenarioA()
	aud := NewStreamAuditor(LegacyFixture())
	var freshAtTwo []Finding
	for _, ev := range events {
		fresh := aud.ProcessEvent(ev)
		if ev.Seq == 2 {
			freshAtTwo = fresh
		}
	}
	rep := aud.BuildReport("test:A")

	// 四个接口全部连通到同一个隔离单元。
	if len(rep.IsolationUnits) != 1 || len(rep.IsolationUnits[0]) != 4 {
		t.Fatalf("expected one unit of 4, got %v", rep.IsolationUnits)
	}
	// 事件 #2 是“未知接口 I2 与可信 I1 同单元”的第一个错误可见点。
	var firstUnknown *Finding
	for i := range freshAtTwo {
		if freshAtTwo[i].Code == FindingUnknownPeer && freshAtTwo[i].Anchor == "I2" {
			firstUnknown = &freshAtTwo[i]
		}
	}
	if firstUnknown == nil {
		t.Fatalf("event #2 must surface unknown-peer for I2, got %+v", freshAtTwo)
	}
	if len(firstUnknown.Path) == 0 || firstUnknown.Path[0].From != "I1" {
		t.Fatalf("path evidence must start at legacy-trusted I1: %+v", firstUnknown.Path)
	}
	// 此时 I3/I4 尚未到齐，证据锚点处的隔离集合只有 I1/I2。
	if len(firstUnknown.UnitIDs) != 2 || !equalSet(firstUnknown.UnitIDs, []string{"I1", "I2"}) {
		t.Fatalf("at event #2 only I1/I2 have arrived, isolation set = %v", firstUnknown.UnitIDs)
	}
	// 事件流结束后四个接口全部到齐，最少需要同时隔离的集合 = 整个单元。
	// Finding 本身是锚定在首次可见点（事件#3）的不可变证据，最终单元规模以报告分量为准。
	if len(rep.IsolationUnits) != 1 || len(rep.IsolationUnits[0]) != 4 {
		t.Fatalf("final isolation unit must cover all 4: %v", rep.IsolationUnits)
	}
	// 互斥争用必须被发现。
	var mutex *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Code == FindingMutexContention {
			mutex = &rep.Findings[i]
		}
	}
	if mutex == nil {
		t.Fatal("mutex contention not detected")
	}
	// 朴素策略放行 I1/I3，但二者都因单元内未知同伴而构成分歧。
	if !equalSet(rep.NaiveMask, []string{"I1", "I3"}) {
		t.Fatalf("naive mask = %v", rep.NaiveMask)
	}
	if !equalSet(rep.Divergence, []string{"I1", "I3"}) {
		t.Fatalf("divergence = %v", rep.Divergence)
	}
	if rep.FirstError == nil || rep.FirstError.EventSeq != 2 {
		t.Fatalf("first error must be event #2, got %+v", rep.FirstError)
	}
}

func TestScenarioB_ReplugFingerprintDrift(t *testing.T) {
	_, events := ScenarioB()
	aud := NewStreamAuditor(LegacyFixture())
	var driftSeen bool
	for _, ev := range events {
		fresh := aud.ProcessEvent(ev)
		for _, f := range fresh {
			if f.Code == FindingFingerprintDrift && f.Anchor == "I3" && f.EventSeq == 4 {
				driftSeen = true
			}
		}
	}
	if !driftSeen {
		t.Fatal("replug fingerprint drift must be visible at event #4")
	}
	rep := aud.BuildReport("test:B")
	cur := aud.active["I3"]
	le := aud.Legacy["I3"]
	if cur.Fingerprint == le.Fingerprint {
		t.Fatal("replugged I3 fingerprint must differ from frozen legacy mapping")
	}
	// 读端固定映射本身没有被改写。
	if le.Generation != 1 {
		t.Fatalf("legacy mapping mutated: %+v", le)
	}
	_ = rep
}

func TestScenarioC_MissingParentAndIncompleteCoStart(t *testing.T) {
	_, events := ScenarioC()
	aud := NewStreamAuditor(LegacyFixture())
	for _, ev := range events {
		aud.ProcessEvent(ev)
	}
	rep := aud.BuildReport("test:C")

	// I2/I3 缺父 I1，全部停在 pending，图中没有任何 present 接口。
	if len(rep.PresentInterfaces) != 0 {
		t.Fatalf("no interface may be present before parent arrives: %v", rep.PresentInterfaces)
	}
	if !equalSet(rep.PendingInterfaces, []string{"I2", "I3"}) {
		t.Fatalf("pending = %v", rep.PendingInterfaces)
	}
	var co *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Code == FindingCoStartIncomplete {
			co = &rep.Findings[i]
		}
	}
	if co == nil {
		t.Fatal("co-start incompleteness not detected")
	}
	missing, _ := co.Extra["missing"].([]string)
	// I2/I3 因缺父停在 pending、I1 完全未到达，三者对共同启动组都算缺员。
	if !equalSet(missing, []string{"I1", "I2", "I3"}) {
		t.Fatalf("all three group members are unavailable, missing = %v", missing)
	}

	// 父节点迟到后，pending 子接口应连带晋升；共同启动缺员作为历史证据保留，
	// 但当前状态必须干净，且该事件点不得再产生新的缺员发现。
	i1 := synthInterface("I1", "", "IRQ-A", "FB-2", "MUTEX-1", 1)
	fresh := aud.ProcessEvent(Event{Seq: 4, Op: "add", Interface: &i1})
	for _, f := range fresh {
		if f.Code == FindingCoStartIncomplete {
			t.Fatal("no fresh co-start finding may fire once the group completes")
		}
	}
	rep2 := aud.BuildReport("test:C2")
	if len(rep2.PendingInterfaces) != 0 || len(rep2.PresentInterfaces) != 3 {
		t.Fatalf("after parent arrives all three must be present: %+v", rep2)
	}
}

func TestExhaustivePasses(t *testing.T) {
	res := ExhaustiveSmallGraph()
	if len(res.Failures) != 0 {
		t.Fatalf("exhaustive failures: %v", res.Failures)
	}
	if !res.OrderInvariant || res.Permutations != 24 || res.TotalOrders != 24*4 {
		t.Fatalf("unexpected exhaustive shape: %+v", res)
	}
	if res.MutexRejected == 0 || res.MissingParent == 0 {
		t.Fatalf("exhaustive did not exercise mutex/missing-parent paths: %+v", res)
	}
}

func TestScaleConsistencySmall(t *testing.T) {
	// 用 200 个单元快速验证局部与全量的一致性，十万级在命令行基准中实测。
	res := RunScaleBenchmark(200)
	if !res.Consistent {
		t.Fatalf("local vs full mismatch: %+v %+v", res.LocalReroot, res.CrossUnitReroot)
	}
	if res.LocalReroot.LocalEdges >= res.LocalReroot.FullEdges {
		t.Fatalf("local scan must touch fewer edges: local=%d full=%d",
			res.LocalReroot.LocalEdges, res.LocalReroot.FullEdges)
	}
	if len(res.CrossUnitReroot.ImpactedUnit) != 6 {
		t.Fatalf("cross-unit reroot must merge two 3-node units, got %d",
			len(res.CrossUnitReroot.ImpactedUnit))
	}
}

func equalSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]int{}
	for _, x := range a {
		set[x]++
	}
	for _, x := range b {
		set[x]--
		if set[x] < 0 {
			return false
		}
	}
	return true
}
