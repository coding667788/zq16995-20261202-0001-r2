# 隔离数据通道 · 乱序防重放审计模型

接收端防重放审核模型的完整可运行实现。输入仅限**已通过完整性核验的合成数据报
元信息**（通道、密钥代次、低位序号、刻度）与**确认事件**；对每个
`(通道, 密钥代次)` 独立维护「最高已收完整序号 H」与「有限位图」，完成逐报接受
判定、位图变化记录，以及由已收集合反向验证窗口。

- 纯 Python 标准库，Python 3.12（3.10+ 可运行），无第三方依赖。
- 任务规模约束已在代码中强制：**至多 4 通道、24 条记录、窗口 ≤ 12 格、模数 ∈ {8,16}**。
- 验收脚本 `run_acceptance.py` 对内置 24 条数据集做 **100 项断言，全部通过**；
  另有 13 个 `unittest` 用例全部通过。

## 快速运行

```powershell
# 1) 场景验收（含四类指定验收场景 + 重放/快照/轮换/约束，输出逐项 PASS/FAIL）
python -B run_acceptance.py

# 2) 命令行跑任意 JSON 数据集，打印逐报判定表与窗口验证，并导出完整报告
python -B run_json.py data/sample_records.json --out .runtime-tmp/report.json

# 3) 单元测试
python -B -m unittest discover -s tests -v
```

`run_acceptance.py` 退出码 0 表示全部验收通过；机器可读结果在
`.runtime-tmp/acceptance_report.json`（含 `check_results` 与完整审核报告）。

## 目录结构

```
replay_audit/
  window.py    # 纯函数：低位候选重建、歧义检测、位图运算、verify_window_from_collected
  model.py     # 判定码、ChannelSpec/WindowPolicy/RotationSchedule、Record/Decision/WindowView/BitmapChange
  auditor.py   # ReplayAuditor：判定管线、事件号重放去重、快照/恢复、缺图保守挂起
  jsonio.py    # JSON 数据集加载、规模校验、批量运行、报告字典
  report.py    # 中文逐报判定/表格/汇总渲染
  __init__.py  # 公开 API 导出
data/sample_records.json   # 24 条验收数据集（4 通道、5 个代次状态）
run_acceptance.py          # 验收脚本（100 项检查）
run_json.py                # JSON CLI
solution.py                # 根目录便捷门面（re-export 公开 API）
tests/test_replay_audit.py # 13 个单元测试
```

## 审核语义（与任务书逐条对应）

### 1. 窗口几何与低位回绕重建

每个通道配置 `modulus M ∈ {8,16}` 与两个半径：`back`（相对 H 的回退格数）、
`forward`（允许的前进格数）。位图共 `W = back + forward + 1 ≤ 12` 格，位 `p`
对应完整序号 `H - back + p`（H 自身固定在第 `back` 位）。

收到低位序号 `low ∈ [0, M-1]` 时，枚举所有非负同余候选 `low + k·M`，只保留落在
允许带 `[H-back, H+forward]` 内的解释（`candidates_for_low`）：

| 候选数 | 结论 | 状态影响 |
|---|---|---|
| 0 | `reject_out_of_window`（越界） | 不动窗，记录原窗+原因 |
| 1 | 唯一完整序号，进入位图重放判定 | 命中置位→重复拒绝；否则接受并更新 H/位图 |
| ≥2 | `reject_ambiguous`（两个解释并存，**保留歧义**） | **新条目不移动任何窗** |

当 `W = back+forward+1 < M` 时允许带宽度 `back+forward < M`，结构上不可能有
两个候选（M=16、W≤12 即如此）；M=8 且 `W≥9` 时可构造双解释（数据集 CH-D 即此
情形：H=6、带 `[-1,8]`、low=0 → 候选 `[0, 8]`）。

首条记录无锚点：按规范余数建立基准，即完整序号 = 低位值（高轮回 0），并在
`detail.bootstrap=true` 中标注。

### 2. 位图重放与乱序补入

解析出唯一完整序号 `c` 后：

- `c ≤ H`：计算位位置 `p = c-H+back`；该位已置位 → `reject_duplicate`；
  未置位 → 接受并置位（乱序补洞）。
- `c > H`：前进距离 `d = c-H ≤ forward`；位图右移 `d` 格（滑出低端的旧格记入
  `BitmapChange.shifted_out`），H 推进到 `c`，新 H 位置 `back` 置位。

每次接受都返回 `BitmapChange`：前后 `WindowView`（H、mask、W 位二进制串、带
区间、状态）、mask 前后值、新增完整序号、滑出序号。拒绝时 `window_before` 与
`window_after` 为同一原窗快照，`original_window` 显式保存接收时刻的窗。

### 3. 轮换期间的代次隔离

`ChannelSpec.generations` 为每个代次配置 `RotationSchedule(generation,
activated_tick, ended_before_tick)`，可收刻度区间为半开区间：

```
activated_tick <= tick < ended_before_tick
```

- 新代在 `activated_tick` 当刻起可收（`tick < activated_tick` →
  `reject_generation_not_active`）；
- 旧代在 `ended_before_tick` 之前可读，结束刻度当刻起关闭（`tick >= end` →
  `reject_generation_ended`）；
- 状态键为 `(channel, generation)`，H/位图/已收集合**逐代独立，窗互不继承**；
  同名低位（如两代都有 low=3）在各自窗内独立判定。

### 4. 事件号重放

每条事件带全局唯一 `event_no`。首次处理的判定按事件号存入完成日志；再次投递同一
事件号时，`ReplayAuditor.process` 直接返回历史判定的副本，标记
`replayed=True, counted=False`，**不重复施加位图、不增加接受/拒绝等业务次数**
（仅 `counters.replay_hits` 观测计数 +1）。快照包含完成事件日志，恢复后重放
语义保持。

### 5. 完整性失败与拒绝留痕

审核入口接受带 `integrity_ok` 的事件；`integrity_ok=false` 的条目在完整性闸门
被拒（`reject_integrity`），不进入重建与位图。重复、越界、完整性失败、轮换关闭、
歧义、挂起等所有非接受结论都携带 `reason` 码与 `original_window`（原 H、位图
二进制、允许带、W）。

### 6. 快照恢复与缺图保守挂起

`auditor.snapshot()` 导出通道规格、各代 `EpochState`（H、bitmap、已收集合、
状态）、完成事件日志与计数（JSON 可序列化）。`ReplayAuditor.restore(snap)`
恢复后：

- 某代状态记录的 `bitmap` 字段缺失或为 `null` → 该代置为
  `suspended / snapshot_missing_bitmap`；
- 此后该代的任何后续判定一律返回 `verdict="suspended"`，不修改状态；
- 同通道其他代次不受影响，继续正常判定。

也可用 `auditor.suspend_epoch(channel, gen)` 显式挂起。

### 7. 由已收集合验证窗口

`verify_window_from_collected(collected, policy, highest=..., reported_mask=...)`
是不依赖增量状态的独立验证器：校验序号非负/不重复、H 与集合最大值一致、每个
序号落在允许带内（越格给 `outside_back_window/outside_forward_window` 发现）、
由带内集合重算位图并与 `reported_mask` 逐位比对（`mask_mismatch`）。返回
`WindowVerification.ok` 与 `findings`。`auditor.verify_epoch / verify_all_epochs`
直接用各代当前窗内集合回验增量位图。

## API 示例

```python
from replay_audit import (
    ChannelSpec, RotationSchedule, ReplayAuditor, Record,
    verify_window_from_collected, WindowPolicy,
)

specs = [
    ChannelSpec("CH-A", modulus=16, back=6, forward=4,
                generations=[RotationSchedule(1, activated_tick=0)]),
    ChannelSpec("CH-C", modulus=16, back=5, forward=5, generations=[
        RotationSchedule(1, activated_tick=0, ended_before_tick=80),
        RotationSchedule(2, activated_tick=50),
    ]),
]
auditor = ReplayAuditor(specs)

# 逐报接受判定（返回 Decision；d.ok / d.verdict / d.reason / d.full_seq）
d = auditor.process(Record(event_no=1, channel="CH-A", generation=1,
                           low_seq=5, tick=10))
bc = d.bitmap_change  # 位图变化：bc.before.bitmap -> bc.after.bitmap
print(d.verdict, d.full_seq, bc.before.bitmap, "->", bc.after.bitmap)

# 事件号重放：同一 event_no 再投一次，不增加次数
d2 = auditor.process(Record(event_no=1, channel="CH-A", generation=1,
                            low_seq=5, tick=10))
assert d2.replayed and not d2.counted

# 由已收集合验证窗口
v = verify_window_from_collected([5, 8, 3, 6], WindowPolicy(16, 6, 4),
                                  reported_mask=auditor.state("CH-A", 1).bitmap)
assert v.ok

# 快照 / 恢复 / 缺图挂起
snap = auditor.snapshot()
auditor2 = ReplayAuditor.restore(snap)
```

JSON 批量模式：数据集根含 `channels` 与 `records`，字段见
`data/sample_records.json`；`validate_payload` 会执行全部规模与字段约束。

## 验收数据集与场景映射（24 条）

| 事件 | 通道/代 | 输入要点 | 预期判定 | 验收场景 |
|---|---|---|---|---|
| 1–4 | CH-A/g1 (M16,W11) | low 5→8→3→6 | 全接受；3、6 乱序补洞，位图 64→72→74→90 | 乱序补入 |
| 5 | CH-A/g1 | low=3 重投 | `reject_duplicate`，原窗 mask=90 | 重复留痕 |
| 6–9 | CH-B/g1 (M8,W7) | low 4,6,7,0 | 接受至 full=8（边界回绕，seq4 滑出） | 边界回绕 |
| 10 | CH-B/g1 | low=0 重投 | `reject_duplicate`（full=8） | 回绕后防重放 |
| 11–12 | CH-C/g1 | low 3,8（t=30/40） | 接受，H=8/mask=33 | 跨代基线 |
| 13 | CH-C/g2 | low=3, t=48（激活=50） | `reject_generation_not_active`，空原窗 | 轮换-新代未激活 |
| 14–15 | CH-C/g2 | low 3,8, t=55/60 | 接受（同名低位跨代，窗不继承） | 低位同名跨代 |
| 16 | CH-C/g2 | low=3 | `reject_duplicate`（g2 自己的位图） | 代次隔离 |
| 17 | CH-C/g1 | low=13, t=85（结束=80） | `reject_generation_ended`，原窗 H=8/mask=33 | 轮换-旧代关闭 |
| 18–20 | CH-D/g1 (M8,W10) | low 2,4,6 | 接受，H=6/mask=168 | 歧义构造 |
| 21 | CH-D/g1 | low=0 | `reject_ambiguous`，候选 `[0,8]`，窗零变化 | **歧义不推进** |
| 22 | CH-A/g1 | low=15（带[2,12]） | `reject_out_of_window`，记录原窗 | 越界留痕 |
| 23 | CH-A/g1 | low=5, `integrity_ok=false` | `reject_integrity`，窗不动 | 完整性失败留痕 |
| 24 | CH-C/g2 | kind=confirmation, ref=14 | `confirmation` 幂等登记 | 确认事件 |

验收脚本另有独立探针覆盖：M=16 连续回绕（14/15/0/1→14/15/16/17）、轮换刻度
端点（t=10 激活当刻可收、t=19 结束前可收、t=20 结束当刻关闭且新代当刻激活）、
事件号重放计数不变、正常快照续判、缺位图挂起与同通道他代不受影响、
`verify_window_from_collected` 的一致/篡改/滑出三种结果、以及四类规模违例拦截。

## 设计约定与边界说明

- 完整序号在本模型中为非负整数；低位是模 M 的规范余数，故候选从 `low` 起按
  `+M` 枚举，不产生负候选。
- 窗口几何采用「以 H 为锚、回退 `back` 格 + 前进 `forward` 格」的有限位图带；
  这使「前进窗口/回退窗口」成为显式参数，并让歧义仅在窗口宽到可容纳两个同余
  序号时出现（符合 M∈{8,16}、W≤12 的约束组合）。若需要经典 RFC 式
  `[H-W+1, H]` 纯回退窗，只需令 `forward=0, back=W-1`（此时位图位序即经典
  顺序），模型其余管线不变。
- 判定码与原因码使用同一组字符串常量（`Verdict.*`），便于日志与 JSON 报告检索。
- 控制台中文若在某些重定向场景显示乱码，不影响结果：所有机器可读产物
  （`.runtime-tmp/*.json`）均为 UTF-8；终端可先执行
  `$env:PYTHONIOENCODING='utf-8'`。
