// Package fixture 实现虚构设备驱动“复合接口隔离判定”的审计工具。
//
// 领域模型（全部为合成数据，不触碰任何真实硬件）：
//
//   - 一个复合接口(Interface)可以声明祖先(ParentID)，表示经该祖先复用同一条
//     内存通道（memory-channel）；
//   - 两个接口可以挂在同一个中断线上（shared-interrupt）；
//   - 一组接口可以带相同的功能位(function bit)，驱动在该功能位下必须把它们
//     共同启动（co-start）；
//   - 互斥槽(mutex slot)表示同一时刻只允许一个接口占用的运行时资源。
//
// 前三类关系都会把两端并入同一个“隔离单元”(isolation unit，即关系图的连通分量)。
// 运行时安全策略绝不能把同属一个隔离单元、但旧版映射里没有的“未知接口”当作
// 独立安全接口放行。
package fixture

// EdgeKind 描述两个接口之间被合成描述记录下来的关系。
type EdgeKind string

const (
	EdgeMemoryChannel   EdgeKind = "memory-channel"   // 经祖先复用同一内存通道
	EdgeSharedInterrupt EdgeKind = "shared-interrupt" // 共享同一中断线
	EdgeCoStart         EdgeKind = "co-start"         // 给定功能位下需共同启动
)

// InterfaceState 是一个接口在接入生命周期中的状态。
type InterfaceState string

const (
	StatePresent InterfaceState = "present" // 描述已到齐，可参与构图
	StatePending InterfaceState = "pending" // 已上报但其父节点/共同启动成员尚未到齐
	StateAbsent  InterfaceState = "absent"  // 尚未上报
)

// Interface 是一条合成的复合接口描述。
type Interface struct {
	ID          string         `json:"id"`
	Generation  int            `json:"generation"`   // 热重插代次，首次为 1
	ParentID    string         `json:"parent_id"`    // 祖先；空表示顶层
	Interrupt   string         `json:"interrupt"`    // 中断线标识；空表示不共享
	FunctionBit string         `json:"function_bit"` // 功能位；空表示无共同启动约束
	MutexSlot   string         `json:"mutex_slot"`   // 互斥槽；空表示不参与互斥
	State       InterfaceState `json:"state"`
	Fingerprint string         `json:"fingerprint"` // 描述内容指纹（实际由合成器/审计器计算）
}

// LegacyEntry 是读端在旧版本下已经固定下来的映射条目。
// 读端一旦固定就不会再改写：热重插后编号相同但内容不同的描述必须被识别出来。
type LegacyEntry struct {
	ID               string `json:"id"`
	Generation       int    `json:"generation"`
	Fingerprint      string `json:"fingerprint"`
	TrustedIsolation bool   `json:"trusted_isolation"` // 旧版是否把它当作独立安全接口
}

// Event 是写端（合成描述生产者）向读端推送的一个生命周期事件。
type Event struct {
	Seq         int        `json:"seq"`
	Op          string     `json:"op"` // add / replug / co-start-group / lock
	Interface   *Interface `json:"interface,omitempty"`
	FunctionBit string     `json:"function_bit,omitempty"`
	MemberIDs   []string   `json:"member_ids,omitempty"` // co-start-group 的成员
	MutexSlot   string     `json:"mutex_slot,omitempty"`
	HolderID    string     `json:"holder_id,omitempty"`
	Note        string     `json:"note,omitempty"`
}

// FindingCode 标识审计发现的类别。
type FindingCode string

const (
	// FindingUnknownPeer：旧版映射不认识的接口与已知可信接口落在同一隔离单元，
	// 朴素策略会把它误判为独立安全接口。
	FindingUnknownPeer FindingCode = "unknown-peer-in-unit"
	// FindingFingerprintDrift：同编号接口热重插后内容指纹与读端固定的旧版不一致。
	FindingFingerprintDrift FindingCode = "fingerprint-drift"
	// FindingCoStartIncomplete：共同启动组尚有成员未到齐，提前放行会破坏共同启动不变量。
	FindingCoStartIncomplete FindingCode = "co-start-incomplete"
	// FindingMutexContention：两个接口争用同一互斥槽。
	FindingMutexContention FindingCode = "mutex-contention"
)

// EvidenceStep 是路径证据上的一跳。
type EvidenceStep struct {
	From     string   `json:"from"`
	To       string   `json:"to"`
	EdgeKind EdgeKind `json:"edge_kind"`
	Detail   string   `json:"detail"`
}

// Finding 是一次审计发现及其最短路径证据。
// Finding 是锚定在“第一个错误可见点”的不可变审计记录：条件即使随后解除
// （如共同启动组补齐），历史发现仍保留作为证据；当前实时状态以
// Report.PendingInterfaces / IsolationUnits 为准。
type Finding struct {
	Code     FindingCode    `json:"code"`
	EventSeq int            `json:"event_seq"` // 第一个错误可见点（事件序号）
	Summary  string         `json:"summary"`
	Anchor   string         `json:"anchor"`             // 证据锚点接口
	Path     []EvidenceStep `json:"path,omitempty"`     // 从旧版已知接口到问题接口的关系链
	UnitIDs  []string       `json:"unit_ids,omitempty"` // 最少需要同时隔离的接口集合
	Extra    map[string]any `json:"extra,omitempty"`
}
