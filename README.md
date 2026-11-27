# 合成硬件接口的隔离组合检查

题面见 `task/PROMPT.txt`。本仓库用**纯 Go 标准库**（Windows 上经 `syscall` 直调
kernel32 命名管道，无 cgo、无第三方依赖）审计虚构设备驱动的复合接口隔离判定。

## 领域模型

复合接口之间有三类会并入同一**隔离单元**（关系图连通分量）的关系：

| 关系边 | 触发方式 | 实现 |
| --- | --- | --- |
| `memory-channel` | 接口声明祖先，经其复用内存通道 | 接口 `parent_id` |
| `shared-interrupt` | 多接口挂同一中断线 | 接口 `interrupt` |
| `co-start` | 给定功能位下必须共同启动 | 接口 `function_bit` / `co-start-group` 事件 |

另有互斥槽（`mutex_slot` + `lock` 事件）。运行时安全策略：**不得把与旧版可信
接口同属一个隔离单元的未知接口当作独立安全接口**。

## 关键设计

- `graph.go`：无向关系图 + 动态并查集（DSU，路径压缩/按大小合并）+ BFS 最短路径证据；
  图与 DSU 都带扫描计数器，支撑“局部 vs 全量”实测。
- `audit.go`：流式审计器。读端旧版映射构造后冻结；每事件点重算，Finding 锚定在
  **第一个错误可见点**且不可变（条件解除后历史证据保留，实时状态以报告分量为准）。
  覆盖四类发现：未知同单元接口、热重插指纹漂移、共同启动缺员、互斥争用。
  互斥只对**实际锁请求**判定，首个持有者不被后到请求覆盖。
- `pipe_windows.go` / `pipe_other.go`：Windows 原生命名管道（`CreateNamedPipeW` /
  `ConnectNamedPipe` / `CreateFile`）。客户端直接重试 `CreateFile` 而不依赖
  `WaitNamedPipeW`——后者在部分受限沙箱会被拦截返回 `ERROR_FILE_NOT_FOUND`；
  非 Windows 平台退回 TCP 回环。
- `twoproc.go`：写端父进程拉起真实读端子进程（`os/exec`），先冻结旧版映射再逐事件
  推送，读端同时跑朴素“按编号信任”策略并回送分歧；子进程报告与写端进程内复算逐项比对。
- `exhaustive.go`：4 节点上 24 个接入排列 × 4 个前缀（96 条中间流），穷举接入顺序、
  互斥争用、缺父节点，断言全量到齐后隔离单元与顺序无关。
- `scale.go`：10 万隔离单元 / 30 万接口 / 30 万边，“换一处祖先”分别走局部重算与
  全量重建，实测扫描量并核对结果一致。

## 运行

```powershell
go test ./...                                   # 全部单元/传输测试
go build -o bin/fixture-audit.exe ./cmd/fixture-audit
.\bin\fixture-audit.exe audit                   # 三场景审计：隔离单元/首错误/路径证据
.\bin\fixture-audit.exe two-proc -net pipe      # 两个真实进程（Windows 命名管道）
.\bin\fixture-audit.exe two-proc -net tcp       # 同上，TCP 回环兜底
.\bin\fixture-audit.exe exhaustive              # 小状态图穷举
.\bin\fixture-audit.exe scale -units 100000     # 十万单元局部/全量基准
.\bin\fixture-audit.exe all                     # 顺序执行以上全部
```

各命令加 `-json` 输出机器可读结果。最近一次完整实跑报告保存在 `reports/`。

## 实测结论（本机，Go 1.27 windows/amd64）

- 三个合成场景的首错误均带最短路径证据；朴素策略把 I1/I3 当独立安全接口的放行
  全部被正确判定标为分歧。
- 双进程复测：命名管道与 TCP 各 3 个真实子进程，读端冻结映射不被热重插改写，
  子进程报告与写端复算 100% 一致。
- 穷举 96 条中间流：互斥争用拒绝 40 次、漏放 0 次，缺父流 20 条均正确停留 pending，
  24 个排列收敛到同一隔离单元签名。
- 10 万单元基准：全量触碰 300000 边；单元内换祖先局部仅扫 3 边（0.001%）、
  跨单元换祖先局部仅扫 6 边（0.002%），两次局部结果与全量重建逐项一致。
