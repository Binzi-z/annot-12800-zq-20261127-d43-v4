package fixture

import "fmt"

// 合成设备 DEV-77 的固定拓扑（全部为虚构数据）：
//
//	I1(顶层, 中断 IRQ-A, 功能位 FB-2, 槽 MUTEX-1)
//	├─ I2(父=I1 经内存通道, 功能位 FB-2)
//	└─ I3(父=I1 经内存通道, 中断 IRQ-A 与 I4 共享, 功能位 FB-2, 槽 MUTEX-1)
//	I4(顶层, 中断 IRQ-A, 槽 MUTEX-2)
//
// 因此 I1/I2/I3 经内存通道+共同启动完全连通，I3/I4 经共享中断连通，
// 四个接口最终落在同一个隔离单元内。
func synthInterface(id, parent, irq, bit, slot string, gen int) Interface {
	it := Interface{
		ID:          id,
		Generation:  gen,
		ParentID:    parent,
		Interrupt:   irq,
		FunctionBit: bit,
		MutexSlot:   slot,
		State:       StatePresent,
	}
	it.Fingerprint = Fingerprint(it)
	return it
}

// LegacyFixture 返回读端在旧版本下固定下来的映射：
// 只有 I1、I3 被旧版当作“独立安全接口”，I2/I4 对旧版完全未知。
func LegacyFixture() []LegacyEntry {
	i1 := synthInterface("I1", "", "IRQ-A", "FB-2", "MUTEX-1", 1)
	i3 := synthInterface("I3", "I1", "IRQ-A", "FB-2", "MUTEX-1", 1)
	return []LegacyEntry{
		{ID: "I1", Generation: 1, Fingerprint: i1.Fingerprint, TrustedIsolation: true},
		{ID: "I3", Generation: 1, Fingerprint: i3.Fingerprint, TrustedIsolation: true},
	}
}

// ScenarioA 组合切换：旧读者固定 + 未知接口同单元 + 互斥争用。
func ScenarioA() (string, []Event) {
	i1 := synthInterface("I1", "", "IRQ-A", "FB-2", "MUTEX-1", 1)
	i2 := synthInterface("I2", "I1", "", "FB-2", "", 1)
	i3 := synthInterface("I3", "I1", "IRQ-A", "FB-2", "MUTEX-1", 1)
	i4 := synthInterface("I4", "", "IRQ-A", "", "MUTEX-2", 1)
	events := []Event{
		{Seq: 1, Op: "add", Interface: ptrIf(i1), Note: "旧版已知可信接口 I1 接入"},
		{Seq: 2, Op: "add", Interface: ptrIf(i2), Note: "旧版未知的 I2 经祖先 I1 复用内存通道"},
		{Seq: 3, Op: "add", Interface: ptrIf(i3), Note: "旧版已知 I3 接入"},
		{Seq: 4, Op: "co-start-group", FunctionBit: "FB-2", MemberIDs: []string{"I1", "I2", "I3"}, Note: "成员到齐后声明共同启动组"},
		{Seq: 5, Op: "add", Interface: ptrIf(i4), Note: "旧版未知的 I4 经共享中断接入"},
		{Seq: 6, Op: "lock", MutexSlot: "MUTEX-1", HolderID: "I1", Note: "I1 持有互斥槽"},
		{Seq: 7, Op: "lock", MutexSlot: "MUTEX-1", HolderID: "I3", Note: "I3 争用同一互斥槽"},
	}
	return "A-组合切换-旧读者固定", events
}

// ScenarioB 同编号热重插内容不同：I3 重插后内存通道祖先改变，指纹漂移。
func ScenarioB() (string, []Event) {
	i1 := synthInterface("I1", "", "IRQ-A", "FB-2", "MUTEX-1", 1)
	i3gen1 := synthInterface("I3", "I1", "IRQ-A", "FB-2", "MUTEX-1", 1)
	// 重插代次 2：祖先从 I1 换成 I4，内容因此不同。
	i3gen2 := synthInterface("I3", "I4", "IRQ-A", "FB-2", "MUTEX-1", 2)
	i4 := synthInterface("I4", "", "IRQ-A", "", "MUTEX-2", 1)
	events := []Event{
		{Seq: 1, Op: "add", Interface: ptrIf(i1)},
		{Seq: 2, Op: "add", Interface: ptrIf(i3gen1), Note: "I3 首次接入，指纹被读端固定"},
		{Seq: 3, Op: "add", Interface: ptrIf(i4)},
		{Seq: 4, Op: "replug", Interface: ptrIf(i3gen2), Note: "同编号 I3 热重插，祖先已变更"},
	}
	return "B-同编号热重插内容不同", events
}

// ScenarioC 最后子接口尚未到齐：子先于父到达进入 pending，共同启动组缺员。
func ScenarioC() (string, []Event) {
	i2 := synthInterface("I2", "I1", "", "FB-2", "", 1)
	i3 := synthInterface("I3", "I1", "IRQ-A", "FB-2", "MUTEX-1", 1)
	events := []Event{
		{Seq: 1, Op: "co-start-group", FunctionBit: "FB-2", MemberIDs: []string{"I1", "I2", "I3"}, Note: "先声明完整共同启动组"},
		{Seq: 2, Op: "add", Interface: ptrIf(i2), Note: "I2 先到，但其父 I1 尚未到齐"},
		{Seq: 3, Op: "add", Interface: ptrIf(i3), Note: "I3 同样缺父，保持 pending"},
		// 此处故意不发送 I1：最后一个子接口（经 I1 汇聚的整组）尚未到齐。
	}
	return "C-最后子接口尚未到齐", events
}

// AllScenarios 按固定顺序返回三个复测场景。
func AllScenarios() []struct {
	Name   string
	Events []Event
} {
	a, ea := ScenarioA()
	b, eb := ScenarioB()
	c, ec := ScenarioC()
	return []struct {
		Name   string
		Events []Event
	}{
		{a, ea}, {b, eb}, {c, ec},
	}
}

func ptrIf(it Interface) *Interface { return &it }

// ScenarioByName 按名称查找场景，便于子进程只跑单个场景。
func ScenarioByName(name string) (string, []Event, error) {
	for _, sc := range AllScenarios() {
		if sc.Name == name {
			return sc.Name, sc.Events, nil
		}
	}
	return "", nil, fmt.Errorf("unknown scenario %q", name)
}
