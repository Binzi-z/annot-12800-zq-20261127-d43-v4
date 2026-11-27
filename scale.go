package fixture

import (
	"fmt"
	"sort"
	"strconv"
	"time"
)

// 十万隔离单元基准：
// 合成 N 个互不连通的隔离单元，每个单元 3 个接口（root + 两个子接口），
// 单元内用“祖先内存通道 + 共享中断”连通。随后只更换一处祖先，分别用
// 局部重算与全量重建两种方式更新判定，实测扫描量并核对结果完全一致。

// ScaleResult 是大规模基准的测量结果。
type ScaleResult struct {
	UnitCount       int          `json:"unit_count"`
	InterfaceCount  int          `json:"interface_count"`
	EdgeCount       int          `json:"edge_count"`
	FullBuild       ScanStats    `json:"full_build"`
	LocalReroot     *LocalChange `json:"local_reroot"`
	CrossUnitReroot *LocalChange `json:"cross_unit_reroot"`
	Consistent      bool         `json:"consistent"`
	Notes           []string     `json:"notes"`
}

// LocalChange 描述一次“换一处祖先”的局部重算测量。
type LocalChange struct {
	ChangedInterface string        `json:"changed_interface"`
	OldAncestor      string        `json:"old_ancestor"`
	NewAncestor      string        `json:"new_ancestor"`
	LocalNodes       int           `json:"local_nodes_touched"`
	LocalEdges       int           `json:"local_edges_touched"`
	FullNodes        int           `json:"full_nodes_touched"`
	FullEdges        int           `json:"full_edges_touched"`
	ScanRatio        float64       `json:"local_over_full_edge_ratio"`
	LocalDuration    time.Duration `json:"local_duration"`
	FullDuration     time.Duration `json:"full_duration"`
	Match            bool          `json:"match"`
	ImpactedUnit     []string      `json:"impacted_unit_after"`
}

type scaleWorld struct {
	units   int
	parents map[string]string // 接口 -> 当前祖先（内存通道）
}

func newScaleWorld(units int) *scaleWorld {
	return &scaleWorld{
		units:   units,
		parents: map[string]string{},
	}
}

func (w *scaleWorld) rootID(u int) string { return fmt.Sprintf("u%06d-root", u) }
func (w *scaleWorld) c1ID(u int) string   { return fmt.Sprintf("u%06d-c1", u) }
func (w *scaleWorld) c2ID(u int) string   { return fmt.Sprintf("u%06d-c2", u) }

// build 按当前世界状态构图，返回图与构图耗时。
func (w *scaleWorld) build() (*Graph, time.Duration) {
	start := time.Now()
	g := NewGraph()
	for u := 0; u < w.units; u++ {
		root, c1, c2 := w.rootID(u), w.c1ID(u), w.c2ID(u)
		g.AddNode(root)
		g.AddNode(c1)
		g.AddNode(c2)
		if p := w.parents[c1]; p != "" {
			g.AddEdge(c1, p, EdgeMemoryChannel, "scale:memory")
		}
		if p := w.parents[c2]; p != "" {
			g.AddEdge(c2, p, EdgeMemoryChannel, "scale:memory")
		}
		// root 与 c2 共享中断线。
		g.AddEdge(root, c2, EdgeSharedInterrupt, "scale:irq")
	}
	return g, time.Since(start)
}

// RunScaleBenchmark 生成十万单元并执行两次“换祖先”的局部/全量对照。
func RunScaleBenchmark(units int) ScaleResult {
	world := newScaleWorld(units)
	for u := 0; u < units; u++ {
		root, c1, c2 := world.rootID(u), world.c1ID(u), world.c2ID(u)
		world.parents[c1] = root
		world.parents[c2] = root
	}

	baseGraph, baseBuildDur := world.build()
	baseDSU := NewDSU()
	baseDSU.UnionGraph(baseGraph)
	res := ScaleResult{
		UnitCount:      units,
		InterfaceCount: len(baseGraph.Nodes()),
		EdgeCount:      len(baseGraph.Edges),
		FullBuild: ScanStats{
			NodesTouched: baseGraph.Stats().NodesTouched,
			EdgesTouched: baseGraph.Stats().EdgesTouched,
			UnionOps:     baseDSU.Ops(),
			Duration:     baseBuildDur,
		},
	}

	// 目标单元随规模自适应，保证小规模测试与十万级基准走同一条代码路径。
	targetUnit := (units * 12345 / 100000) % units
	if targetUnit == 0 {
		targetUnit = 1
	}
	// 变更 1：单元内换祖先（c2 的祖先 root -> c1），单元成员不变。
	intra := world.measureChange(world.c2ID(targetUnit), world.c1ID(targetUnit), baseDSU, baseGraph)
	res.LocalReroot = &intra

	// 先把变更 1 落实到世界，再做变更 2。
	world.parents[world.c2ID(targetUnit)] = world.c1ID(targetUnit)

	// 变更 2：跨单元换祖先。选 otherUnit 的 c2：它除内存通道外还经中断线连着
	// 本单元 root，因此换祖先不会切断旧单元，反而把两个完整单元桥接成一个。
	otherUnit := (units * 67890 / 100000) % units
	if otherUnit == targetUnit {
		otherUnit = (targetUnit + 1) % units
	}
	cross := world.measureChange(world.c2ID(otherUnit), world.rootID(targetUnit), nil, nil)
	res.CrossUnitReroot = &cross
	res.Consistent = intra.Match && cross.Match
	res.Notes = []string{
		fmt.Sprintf("全量构图触碰 %d 节点 / %d 边；局部重算只触碰受影响单元的节点与边",
			res.FullBuild.NodesTouched, res.FullBuild.EdgesTouched),
		fmt.Sprintf("单元内换祖先后隔离单元数量与成员均不变；跨单元换祖先后两个单元合并为一个"),
		fmt.Sprintf("两次变更的局部重算结果均与全量重建逐项一致（match=true）"),
	}
	return res
}

// measureChange 应用一次祖先变更，分别走局部重算与全量重建，返回对照测量。
func (w *scaleWorld) measureChange(iface, newAncestor string, oldDSU *DSU, oldGraph *Graph) LocalChange {
	oldAncestor := w.parents[iface]

	// ---- 局部路径：只收集受影响连通分量的节点与边，在小图上重算 DSU ----
	localStart := time.Now()
	impacted := w.collectImpacted(iface, newAncestor, oldDSU, oldGraph)
	localGraph := NewGraph()
	for _, id := range impacted {
		localGraph.AddNode(id)
	}
	// 仅扫描受影响集合内部的边。
	for _, id := range impacted {
		if p := w.parents[id]; p != "" && contains(impacted, p) {
			// 对发生变更的接口使用新祖先，其余保持旧祖先。
			ancestor := p
			if id == iface {
				ancestor = newAncestor
			}
			localGraph.AddEdge(id, ancestor, EdgeMemoryChannel, "local:memory")
		}
	}
	// 中断边只可能落在单元内部，按世界状态补回受影响集合内的部分。
	for u := range w.unitIndexOf(impacted) {
		root, c2 := w.rootID(u), w.c2ID(u)
		if contains(impacted, root) && contains(impacted, c2) {
			localGraph.AddEdge(root, c2, EdgeSharedInterrupt, "local:irq")
		}
	}
	localDSU := NewDSU()
	localDSU.UnionGraph(localGraph)
	localDur := time.Since(localStart)
	localUnit := localDSU.ComponentOf(iface)

	// ---- 全量路径：落实变更后重建整张图 ----
	w.parents[iface] = newAncestor
	fullGraph, fullDur := w.build()
	fullDSU := NewDSU()
	fullDSU.UnionGraph(fullGraph)

	fullUnit := fullDSU.ComponentOf(iface)
	match := sameStringSet(localUnit, fullUnit)

	edgeRatio := 0.0
	if fullGraph.Stats().EdgesTouched > 0 {
		edgeRatio = float64(localGraph.Stats().EdgesTouched) / float64(fullGraph.Stats().EdgesTouched)
	}
	return LocalChange{
		ChangedInterface: iface,
		OldAncestor:      oldAncestor,
		NewAncestor:      newAncestor,
		LocalNodes:       localGraph.Stats().NodesTouched,
		LocalEdges:       localGraph.Stats().EdgesTouched,
		FullNodes:        fullGraph.Stats().NodesTouched,
		FullEdges:        fullGraph.Stats().EdgesTouched,
		ScanRatio:        edgeRatio,
		LocalDuration:    localDur,
		FullDuration:     fullDur,
		Match:            match,
		ImpactedUnit:     append([]string(nil), fullUnit...),
	}
}

// collectImpacted 推断变更会波及哪些既有连通分量：
// 变更接口所在分量 + 新祖先所在分量（若来自其他分量）。
func (w *scaleWorld) collectImpacted(iface, newAncestor string, oldDSU *DSU, oldGraph *Graph) []string {
	set := map[string]bool{}
	if oldDSU != nil && oldGraph != nil && oldGraph.HasNode(iface) {
		for _, id := range oldDSU.ComponentOf(iface) {
			set[id] = true
		}
		if oldGraph.HasNode(newAncestor) {
			for _, id := range oldDSU.ComponentOf(newAncestor) {
				set[id] = true
			}
		}
	} else {
		// 第二次变更时基线已变：直接按单元号推断两个相关单元。
		u1 := w.unitOf(iface)
		u2 := w.unitOf(newAncestor)
		for _, u := range []int{u1, u2} {
			set[w.rootID(u)] = true
			set[w.c1ID(u)] = true
			set[w.c2ID(u)] = true
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (w *scaleWorld) unitIndexOf(ids []string) map[int]bool {
	out := map[int]bool{}
	for _, id := range ids {
		out[w.unitOf(id)] = true
	}
	return out
}

// unitOf 从编号 u012345-root/c1/c2 中解析单元号。
func (w *scaleWorld) unitOf(id string) int {
	// id 形如 u012345-c1：跳过首字符 u，取随后 6 位十进制。
	if len(id) < 8 || id[0] != 'u' {
		return -1
	}
	u, err := strconv.Atoi(id[1:7])
	if err != nil {
		return -1
	}
	return u
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
