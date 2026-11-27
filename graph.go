package fixture

import (
	"sort"
	"time"
)

// Edge 是隔离关系图上的一条无向边。
type Edge struct {
	From   string
	To     string
	Kind   EdgeKind
	Detail string
}

// ScanStats 记录一次构图/扫描实际触碰的节点与边数，用于“局部扫描 vs 全量”实测。
type ScanStats struct {
	NodesTouched int
	EdgesTouched int
	UnionOps     int
	Duration     time.Duration
}

// Graph 是由合成描述构建出的无向关系图（三类关系边等价地并入连通分量）。
type Graph struct {
	adj   map[string][]Edge
	nodes map[string]bool
	keys  map[edgeKey]struct{} // 去重

	Edges []Edge

	// 扫描计量：每次 AddEdge/AddNode 都会累计，ResetStats 可清零。
	stats ScanStats
}

type edgeKey struct {
	a, b string
	kind EdgeKind
}

func canonical(a, b string) (string, string) {
	if a <= b {
		return a, b
	}
	return b, a
}

// NewGraph 创建空关系图。
func NewGraph() *Graph {
	return &Graph{
		adj:   map[string][]Edge{},
		nodes: map[string]bool{},
		keys:  map[edgeKey]struct{}{},
	}
}

// AddNode 把接口纳入图中（孤立节点同样是一个隔离单元）。
func (g *Graph) AddNode(id string) {
	if id == "" {
		return
	}
	if !g.nodes[id] {
		g.nodes[id] = true
		g.adj[id] = nil
		g.stats.NodesTouched++
	}
}

// AddEdge 添加一条无向关系边，重复边（同端点同类型）只计一次。
func (g *Graph) AddEdge(a, b string, kind EdgeKind, detail string) bool {
	if a == "" || b == "" || a == b {
		return false
	}
	g.AddNode(a)
	g.AddNode(b)
	ca, cb := canonical(a, b)
	key := edgeKey{ca, cb, kind}
	if _, ok := g.keys[key]; ok {
		return false
	}
	g.keys[key] = struct{}{}
	e := Edge{From: a, To: b, Kind: kind, Detail: detail}
	g.adj[a] = append(g.adj[a], e)
	// 反向邻接使用交换端点后的副本，BFS 才不需要特殊处理方向。
	rev := Edge{From: b, To: a, Kind: kind, Detail: detail}
	g.adj[b] = append(g.adj[b], rev)
	g.Edges = append(g.Edges, e)
	g.stats.EdgesTouched++
	return true
}

// HasNode 报告接口是否在图中。
func (g *Graph) HasNode(id string) bool { return g.nodes[id] }

// Nodes 返回稳定排序后的全部节点。
func (g *Graph) Nodes() []string {
	out := make([]string, 0, len(g.nodes))
	for n := range g.nodes {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Adj 返回某节点的邻接边（只读使用）。
func (g *Graph) Adj(id string) []Edge { return g.adj[id] }

// Stats 返回累计扫描计量。
func (g *Graph) Stats() ScanStats { return g.stats }

// ResetStats 清零扫描计量（节点/边本身保留）。
func (g *Graph) ResetStats() { g.stats = ScanStats{} }

// DSU 是基于 map 的动态并查集，支持流式接入时随时新增接口。
type DSU struct {
	parent map[string]string
	size   map[string]int
	ops    int
}

// NewDSU 创建空并查集。
func NewDSU() *DSU {
	return &DSU{parent: map[string]string{}, size: map[string]int{}}
}

// Add 插入一个新的单元素集合；已存在则无操作。
func (d *DSU) Add(x string) {
	if x == "" {
		return
	}
	if _, ok := d.parent[x]; !ok {
		d.parent[x] = x
		d.size[x] = 1
	}
}

// Find 带路径压缩地返回根。
func (d *DSU) Find(x string) string {
	d.Add(x)
	root := x
	for d.parent[root] != root {
		root = d.parent[root]
	}
	// 路径压缩
	for d.parent[x] != root {
		nxt := d.parent[x]
		d.parent[x] = root
		x = nxt
	}
	return root
}

// Union 合并两个集合，返回是否真的发生了合并。
func (d *DSU) Union(a, b string) bool {
	ra, rb := d.Find(a), d.Find(b)
	d.ops++
	if ra == rb {
		return false
	}
	if d.size[ra] < d.size[rb] {
		ra, rb = rb, ra
	}
	d.parent[rb] = ra
	d.size[ra] += d.size[rb]
	return true
}

// UnionGraph 把整张图的边灌进并查集，返回 union 操作次数。
func (d *DSU) UnionGraph(g *Graph) int {
	before := d.ops
	for _, n := range g.Nodes() {
		d.Add(n)
	}
	for _, e := range g.Edges {
		d.Union(e.From, e.To)
	}
	return d.ops - before
}

// Components 返回“根 -> 成员（稳定排序）”。
func (d *DSU) Components() map[string][]string {
	out := map[string][]string{}
	for x := range d.parent {
		r := d.Find(x)
		out[r] = append(out[r], x)
	}
	for r := range out {
		sort.Strings(out[r])
	}
	return out
}

// ComponentOf 返回某接口所在隔离单元的全部成员（稳定排序）。
func (d *DSU) ComponentOf(x string) []string {
	r := d.Find(x)
	comps := d.Components()
	return comps[r]
}

// Ops 返回累计 union 次数。
func (d *DSU) Ops() int { return d.ops }

// ShortestPath 用 BFS 求 from->to 的最短关系链；不可达时返回 nil。
func (g *Graph) ShortestPath(from, to string) []Edge {
	if !g.HasNode(from) || !g.HasNode(to) {
		return nil
	}
	if from == to {
		return []Edge{}
	}
	prev := map[string]Edge{}
	visited := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range g.adj[cur] {
			if visited[e.To] {
				continue
			}
			visited[e.To] = true
			prev[e.To] = e
			if e.To == to {
				queue = nil
				break
			}
			queue = append(queue, e.To)
		}
	}
	if !visited[to] {
		return nil
	}
	// 从终点回溯
	var path []Edge
	for cur := to; cur != from; {
		e := prev[cur]
		path = append(path, e)
		cur = e.From
	}
	// 反转成起点 -> 终点
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path
}

// ToEvidence 把边链转成可序列化的证据步骤。
func ToEvidence(path []Edge) []EvidenceStep {
	if len(path) == 0 {
		return nil
	}
	out := make([]EvidenceStep, 0, len(path))
	for _, e := range path {
		out = append(out, EvidenceStep{From: e.From, To: e.To, EdgeKind: e.Kind, Detail: e.Detail})
	}
	return out
}
