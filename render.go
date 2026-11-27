package fixture

import (
	"fmt"
	"strings"
)

// RenderReport 以人类可读形式渲染审计报告，重点突出：
// 最少需要同时隔离的接口、第一个错误可见点及其路径证据、朴素策略分歧。
func RenderReport(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "==== 审计报告（%s）====\n", rep.Mode)
	fmt.Fprintf(&b, "已处理事件: %d；已到齐接口: %v；pending: %v\n",
		rep.EventsProcessed, rep.PresentInterfaces, rep.PendingInterfaces)
	fmt.Fprintf(&b, "隔离单元（连通分量）共 %d 个:\n", len(rep.IsolationUnits))
	for i, unit := range rep.IsolationUnits {
		fmt.Fprintf(&b, "  单元[%d] 规模=%d 成员=%v\n", i, len(unit), unit)
	}
	if rep.FirstError != nil {
		fmt.Fprintf(&b, "\n[第一个错误可见点] 事件 #%d  代码=%s\n  %s\n",
			rep.FirstError.EventSeq, rep.FirstError.Code, rep.FirstError.Summary)
		fmt.Fprintf(&b, "  最少需要同时隔离的接口: %v\n", rep.FirstError.UnitIDs)
		if len(rep.FirstError.Path) > 0 {
			fmt.Fprintf(&b, "  路径证据:\n")
			for _, step := range rep.FirstError.Path {
				fmt.Fprintf(&b, "    %s --(%s:%s)--> %s\n", step.From, step.EdgeKind, step.Detail, step.To)
			}
		}
	} else {
		fmt.Fprintf(&b, "\n[第一个错误可见点] 无\n")
	}
	fmt.Fprintf(&b, "\n全部发现（按首次可见事件排序）共 %d 条:\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "  #%d [%s] %s\n", f.EventSeq, f.Code, f.Summary)
		if len(f.UnitIDs) > 0 {
			fmt.Fprintf(&b, "      需同时隔离: %v\n", f.UnitIDs)
		}
		for _, step := range f.Path {
			fmt.Fprintf(&b, "      %s --(%s)--> %s\n", step.From, step.EdgeKind, step.To)
		}
	}
	fmt.Fprintf(&b, "\n朴素“按编号信任”策略放行: %v\n", rep.NaiveMask)
	fmt.Fprintf(&b, "朴素策略与正确判定的分歧（被错误当作独立安全接口）: %v\n", rep.Divergence)
	return b.String()
}

// RenderTwoProc 渲染双进程复测记录。
func RenderTwoProc(rec ScenarioRunRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---- 双进程复测: %s ----\n", rec.Scenario)
	fmt.Fprintf(&b, "传输: %s @ %s；写端PID=%d 读端PID=%d（两个真实本地进程）\n",
		rec.Transport, rec.Address, rec.WriterPID, rec.ReaderPID)
	fmt.Fprintf(&b, "读端冻结的旧版映射: ")
	for _, le := range rec.LegacyFrozen {
		fmt.Fprintf(&b, "[%s gen%d trusted=%v fp=%s] ", le.ID, le.Generation, le.TrustedIsolation, shortFP(le.Fingerprint))
	}
	fmt.Fprintln(&b)
	for _, v := range rec.Verdicts {
		fmt.Fprintf(&b, "  事件#%d: 正确放行=%v 朴素放行=%v 错误放行=%v pending=%v",
			v.Seq, v.TrustedNow, v.NaiveTrusted, v.WronglyAdmitted, v.Pending)
		if len(v.FreshFindings) > 0 {
			codes := make([]string, 0, len(v.FreshFindings))
			for _, f := range v.FreshFindings {
				codes = append(codes, string(f.Code))
			}
			fmt.Fprintf(&b, " 新发现=%v", codes)
		}
		fmt.Fprintln(&b)
	}
	if rec.FinalReport != nil && rec.FinalReport.FirstError != nil {
		f := rec.FinalReport.FirstError
		fmt.Fprintf(&b, "  读端首错误可见点: 事件#%d [%s] %s\n", f.EventSeq, f.Code, f.Summary)
		fmt.Fprintf(&b, "  最少同时隔离: %v\n", f.UnitIDs)
	}
	fmt.Fprintf(&b, "  子进程报告与写端进程内复算一致: %v\n", rec.ReportsMatch)
	return b.String()
}

// RenderExhaustive 渲染穷举结果。
func RenderExhaustive(r ExhaustiveResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "==== 小状态图穷举（%d 节点）====\n", r.NodeCount)
	fmt.Fprintf(&b, "接入排列: %d；排列×前缀中间流: %d\n", r.Permutations, r.TotalOrders)
	fmt.Fprintf(&b, "全量到齐后的隔离单元: %v\n", r.FinalUnits)
	fmt.Fprintf(&b, "隔离单元与接入顺序无关: %v\n", r.OrderInvariant)
	fmt.Fprintf(&b, "互斥争用被拒绝 %d 次、漏放 %d 次；缺父中间流 %d 条\n",
		r.MutexRejected, r.MutexAccepted, r.MissingParent)
	for _, d := range r.InvariantDetails {
		fmt.Fprintf(&b, "  - %s\n", d)
	}
	if len(r.Failures) > 0 {
		fmt.Fprintf(&b, "失败项:\n")
		for _, f := range r.Failures {
			fmt.Fprintf(&b, "  ! %s\n", f)
		}
	} else {
		fmt.Fprintf(&b, "全部不变量通过，无失败项。\n")
	}
	return b.String()
}

// RenderScale 渲染十万单元基准。
func RenderScale(r ScaleResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "==== 大规模基准: %d 隔离单元 / %d 接口 / %d 条关系边 ====\n",
		r.UnitCount, r.InterfaceCount, r.EdgeCount)
	fmt.Fprintf(&b, "全量构图: 节点=%d 边=%d union=%d 耗时=%s\n",
		r.FullBuild.NodesTouched, r.FullBuild.EdgesTouched, r.FullBuild.UnionOps, r.FullBuild.Duration)
	renderChange := func(title string, c *LocalChange) {
		if c == nil {
			return
		}
		fmt.Fprintf(&b, "[%s] 接口 %s 祖先 %s -> %s\n", title, c.ChangedInterface, c.OldAncestor, c.NewAncestor)
		fmt.Fprintf(&b, "  局部扫描: 节点=%d 边=%d 耗时=%s\n", c.LocalNodes, c.LocalEdges, c.LocalDuration)
		fmt.Fprintf(&b, "  全量扫描: 节点=%d 边=%d 耗时=%s\n", c.FullNodes, c.FullEdges, c.FullDuration)
		fmt.Fprintf(&b, "  局部/全量 边扫描比=%.6f（约 %.4f%%）；结果一致=%v\n",
			c.ScanRatio, c.ScanRatio*100, c.Match)
		fmt.Fprintf(&b, "  变更后受影响单元规模=%d 成员(前6)=%v\n", len(c.ImpactedUnit), preview(c.ImpactedUnit, 6))
	}
	renderChange("单元内换祖先", r.LocalReroot)
	renderChange("跨单元换祖先", r.CrossUnitReroot)
	fmt.Fprintf(&b, "整体一致性: %v\n", r.Consistent)
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "  - %s\n", n)
	}
	return b.String()
}

func preview(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	return append(append([]string(nil), xs[:n]...), "...")
}

func shortFP(fp string) string {
	if len(fp) <= 16 {
		return fp
	}
	return fp[:16] + "…"
}
