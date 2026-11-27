// 命令行入口：复合接口隔离判定审计工具。
//
// 子命令：
//
//	fixture-audit audit       单进程审计三个合成场景，输出隔离单元/首错误/路径证据
//	fixture-audit two-proc    两个真实本地进程复测（默认 Windows 命名管道，-net=tcp 兜底）
//	fixture-audit exhaustive  小状态图穷举接入顺序、互斥、缺父
//	fixture-audit scale       十万隔离单元基准，实测局部扫描量并与全量对照
//	fixture-audit all         顺序执行以上全部
//	fixture-audit reader      读端子进程模式（由 two-proc 自动拉起，不手动使用）
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	fixture "example.invalid/local-fixture"
)

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "reader" {
		if err := fixture.RunReader(); err != nil {
			fmt.Fprintln(os.Stderr, "reader:", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "audit":
		err = runAudit(args)
	case "two-proc":
		err = runTwoProc(args)
	case "exhaustive":
		err = runExhaustive(args)
	case "scale":
		err = runScale(args)
	case "all":
		err = runAll(args)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, strings.TrimSpace(`
用法: fixture-audit <子命令> [参数]
  audit       [-scenario A|B|C|all] [-json]
  two-proc    [-net pipe|tcp] [-scenario A|B|C|all] [-json]
  exhaustive  [-json]
  scale       [-units 100000] [-json]
  all         [-net pipe|tcp] [-units 100000]
  reader      （子进程模式，由 two-proc 自动拉起）
`))
}

func runAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	scenario := fs.String("scenario", "all", "A|B|C|all")
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	type entry struct {
		Name   string         `json:"name"`
		Report fixture.Report `json:"report"`
	}
	var entries []entry
	for _, sc := range fixture.AllScenarios() {
		if *scenario != "all" && !strings.HasPrefix(sc.Name, *scenario+"-") {
			continue
		}
		aud := fixture.NewStreamAuditor(fixture.LegacyFixture())
		for _, ev := range sc.Events {
			aud.ProcessEvent(ev)
		}
		entries = append(entries, entry{Name: sc.Name, Report: aud.BuildReport("audit:" + sc.Name)})
	}
	if *asJSON {
		return printJSON(entries)
	}
	for _, e := range entries {
		fmt.Println(fixture.RenderReport(e.Report))
	}
	return nil
}

func runTwoProc(args []string) error {
	fs := flag.NewFlagSet("two-proc", flag.ExitOnError)
	netName := fs.String("net", defaultNet(), "pipe|tcp")
	scenario := fs.String("scenario", "all", "A|B|C|all")
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var records []fixture.ScenarioRunRecord
	for idx, sc := range fixture.AllScenarios() {
		if *scenario != "all" && !strings.HasPrefix(sc.Name, *scenario+"-") {
			continue
		}
		addr := transportAddress(*netName, idx)
		rec, err := fixture.RunScenarioTwoProcess(sc.Name, *netName, addr)
		if err != nil {
			return err
		}
		records = append(records, *rec)
	}
	if *asJSON {
		return printJSON(records)
	}
	for _, rec := range records {
		fmt.Println(fixture.RenderTwoProc(rec))
	}
	return nil
}

func runExhaustive(args []string) error {
	fs := flag.NewFlagSet("exhaustive", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res := fixture.ExhaustiveSmallGraph()
	if *asJSON {
		return printJSON(res)
	}
	fmt.Print(fixture.RenderExhaustive(res))
	if len(res.Failures) > 0 {
		os.Exit(1)
	}
	return nil
}

func runScale(args []string) error {
	fs := flag.NewFlagSet("scale", flag.ExitOnError)
	units := fs.Int("units", 100000, "隔离单元数量")
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res := fixture.RunScaleBenchmark(*units)
	if *asJSON {
		return printJSON(res)
	}
	fmt.Print(fixture.RenderScale(res))
	if !res.Consistent {
		os.Exit(1)
	}
	return nil
}

func runAll(args []string) error {
	fs := flag.NewFlagSet("all", flag.ExitOnError)
	netName := fs.String("net", defaultNet(), "pipe|tcp")
	units := fs.Int("units", 100000, "隔离单元数量")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := runAudit(nil); err != nil {
		return err
	}
	if err := runTwoProc([]string{"-net", *netName}); err != nil {
		return err
	}
	if err := runExhaustive(nil); err != nil {
		return err
	}
	return runScale([]string{"-units", fmt.Sprint(*units)})
}

func defaultNet() string {
	if runtime.GOOS == "windows" {
		return "pipe"
	}
	return "tcp"
}

func transportAddress(network string, idx int) string {
	if network == "tcp" {
		return "127.0.0.1:0"
	}
	return fmt.Sprintf(`\\.\pipe\fixture-audit-%d-%d`, os.Getpid(), idx)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
