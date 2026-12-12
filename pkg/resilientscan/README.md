# resilientscan：可续扫、失败关闭的漏洞扫描协调器

`pkg/resilientscan` 解决的问题是：并发扫描或进程中断后，报告里只有“已经完成的那部分”漏洞；CI 门禁把“没有看到高危漏洞”误判为“镜像没有高危漏洞”，从而放行镜像。这个包把扫描完成度提升为一等结果，并让门禁在不完整时失败关闭。

## 五项硬要求与证据

| 要求 | 实现 | 自动化证据 |
| --- | --- | --- |
| 中断后结果完整且可续扫 | 每个 `Unit` 有 `pending/completed/failed` 状态；完成一个单元立即原子 checkpoint；恢复时只执行未完成单元，已完成的发现原样回放 | `TestInterruptThenResume`、`TestFileStoreResumeAcrossScannerInstances`、`TestInterruptBeforeStartStillCheckpoints` |
| 扫描 P99 不超过 3 秒 | 有界 worker 池；`LatencyRecorder` 使用固定容量环形缓冲，暴露 P50/P95/P99/Max；`DefaultLatencySLO=3s` | `TestWeekLongSoakNoMissedHighFindings` 断言 `report.Latency.P99 <= 3s` 且 `SLOViolations=0`；`TestPercentile`、`TestLatencyRecorderRingBuffer` |
| 并发扫描无竞争 | 不同 run 并行；同一 run 由 store 和 scanner 的 keyed mutex 串行化；状态只在收集协程内修改，checkpoint 写临时文件后 `fsync + rename` | `TestConcurrentRunsWithDistinctIDs`、`TestConcurrentSameRunAcrossScanners`；建议运行 `go test -race ./pkg/resilientscan/...` |
| 失败可重试 | 每单元指数退避重试；`Permanent(err)` 标记不可重试；耗尽后返回 `ErrIncomplete`，下次 `Run` 继续重试未完成单元 | `TestRetriesTransientFailure`、`TestPermanentFailureIsNotRetried` |
| 连续一周无漏报 | 7 天 × 1 小时共 168 轮模拟；每轮注入中断和瞬时失败，恢复后比对已知高危语料；不完整结果永远不允许通过门禁 | `TestWeekLongSoakNoMissedHighFindings`、`TestSoakAuditDetectsInjectedMiss`、`TestSoakInterruptedRunsNeverPassGate` |

## 核心不变量

1. **Checkpoint 先于继续扫描**：单元结果在进入下一个检查点前写入 store。进程崩溃最多丢失当前正在执行的单元；恢复会重扫该单元，因此是 at-least-once，不会漏报。
2. **部分结果不是干净结果**：`Run` 即使返回了 `Result`，只要 `Complete=false`、`Interrupted=true` 或 `Failed` 非空，`Evaluate` 就拒绝放行。调用方不能只检查 `Findings` 长度。
3. **发现按语义键去重，但严重性取最高**：重试或恢复产生的重复发现不会覆盖更高的严重性。
4. **未知严重性默认阻塞**：`UNKNOWN` 不会被当成低危放过；确实要放行时必须显式设置 `AllowUnknown`。
5. **损坏 checkpoint 失败关闭**：不会静默从头扫描，因为静默重启可能掩盖已经丢失的结果。

## 快速使用

```go
store, err := resilientscan.NewFileStore("/var/lib/trivy/resume")
scanner, err := resilientscan.New(store, resilientscan.DefaultConfig())

result, err := scanner.Run(ctx, resilientscan.Request{
    RunID:     "image-sha256-abc",
    Signature: "trivy-db-2026-12-12/scanners=vuln",
    Units:     units, // 每个 layer、包组或扫描目标
}, func(ctx context.Context, unit resilientscan.Unit) ([]resilientscan.Finding, error) {
    return scanOneUnit(ctx, unit)
})

decision := resilientscan.Evaluate(result, resilientscan.DefaultGatePolicy())
if !decision.Allowed {
    return fmt.Errorf("security gate: %s", decision.Reason)
}
```

Trivy 报告适配：

```go
findings := resilientscan.FindingsFromReport(report)
decision := resilientscan.Evaluate(resilientscan.Result{
    Findings: findings,
    Complete: orchestratorComplete, // 由扫描协调器提供，不能由报告自行推断
}, resilientscan.DefaultGatePolicy())
```

## 复跑

```bash
# 全部测试
go test ./pkg/resilientscan/... -count=1 -v

# 并发数据竞争检测
go test -race ./pkg/resilientscan/... -count=1

# 一周无漏报验收（默认 168 轮、4 个镜像、24 个单元）
go run ./pkg/resilientscan/cmd/scancheck --days=7
```

`scancheck` 成功时输出 `SCAN_CHECK_OK`；出现漏报、错误放行或 P99 超过 3 秒时以非零状态退出。

## 生产落地说明

- `Unit` 的粒度决定 checkpoint 成本和重扫成本。镜像扫描可按 layer 或包组切分；服务端可把 `Unit.ID` 设为 artifact digest 与 layer digest 的组合。
- `Signature` 必须覆盖会改变发现的输入：Trivy 版本、漏洞库版本、扫描器集合、severity 源、ignore/VEX 配置等。签名变化会拒绝复用旧 checkpoint，避免用旧规则的结果冒充新扫描。
- `FileStore` 适合单机 CI/服务端；多副本部署可将 `Store` 替换为带 CAS/版本号的数据库或对象存储实现。只要 `Save` 保证原子替换，续扫协议不变。
- P99 是端到端协调开销加上实际扫描耗时的结果。真实环境中应先测单单元耗时，再调整 worker 数和 checkpoint 粒度；`LatencyRecorder` 可以跨多个 `Scanner` 实例共享，用于全局 SLO 观测。
