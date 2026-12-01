# -*- coding: utf-8 -*-
"""验收脚本：对 ``data/sample_records.json`` 的 24 条记录执行防重放审核，
并逐项验证任务要求的四类验收场景与全部旁路语义。

运行：
    python -B run_acceptance.py
退出码 0 表示全部检查通过；任一断言失败则退出码 1 并打印失败项。
完整机器可读报告写入 ``.runtime-tmp/acceptance_report.json``。
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

# Windows 默认控制台可能是 GBK；统一把标准输出/错误切到 UTF-8，
# 保证中文、箭头与符号在任何运行环境下都不会因编码崩溃。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from replay_audit import (  # noqa: E402
    ChannelSpec,
    ReplayAuditor,
    Record,
    RotationSchedule,
    SpecViolation,
    WindowPolicy,
    decision_line,
    load_payload,
    report_dict,
    render_summary,
    render_table,
    validate_payload,
    verify_window_from_collected,
    write_report,
)

DATASET = ROOT / "data" / "sample_records.json"
REPORT_OUT = ROOT / ".runtime-tmp" / "acceptance_report.json"


class Checks:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def expect(self, cond: bool, label: str, detail: str = "") -> None:
        self.results.append((label, bool(cond), detail))
        mark = "PASS" if cond else "FAIL"
        print(f"  [{mark}] {label}" + (f" -- {detail}" if detail and not cond else ""))

    def section(self, title: str) -> None:
        print(f"\n=== {title} ===")

    @property
    def passed(self) -> int:
        return sum(1 for _, ok, _ in self.results if ok)

    @property
    def failed(self) -> int:
        return sum(1 for _, ok, _ in self.results if not ok)


def main() -> int:
    chk = Checks()

    # ---------------------------------------------------------------- 载入
    payload = load_payload(DATASET)
    specs, records = validate_payload(payload)
    auditor = ReplayAuditor(specs)
    decisions = auditor.process_many(records)
    by_no = {d.event_no: d for d in decisions}

    print("########## 逐报判定表 ##########")
    print(render_table(decisions))
    print()
    print(render_summary(auditor))
    print()
    for d in decisions:
        print(decision_line(d))

    chk.section("0. 任务规模约束（至多 4 通道 / 24 记录 / W<=12 / M∈{8,16}）")
    chk.expect(len(specs) == 4, "数据集恰为 4 个通道", f"实际 {len(specs)}")
    chk.expect(len(records) == 24, "数据集恰为 24 条记录", f"实际 {len(records)}")
    chk.expect(all(s.policy.cells <= 12 for s in specs), "所有窗口不超过 12 格")
    chk.expect(all(s.modulus in (8, 16) for s in specs), "模数均取 8 或 16")
    chk.expect(len(decisions) == 24 and len(by_no) == 24, "24 条事件各产生一条判定")

    # --------------------------------------- 1. 逐条判定 oracle（手算位图）
    chk.section("1. 逐报接受判定 / 原因 / 完整序号 / 位图终态（手算基准）")
    # event_no: (verdict, reason, full_seq, H_after, mask_after)
    expected = {
        1:  ("accept", None, 5, 5, 64),
        2:  ("accept", None, 8, 8, 72),
        3:  ("accept", None, 3, 8, 74),
        4:  ("accept", None, 6, 8, 90),
        5:  ("reject_duplicate", "reject_duplicate", 3, 8, 90),
        6:  ("accept", None, 4, 4, 8),
        7:  ("accept", None, 6, 6, 10),
        8:  ("accept", None, 7, 7, 13),
        9:  ("accept", None, 8, 8, 14),
        10: ("reject_duplicate", "reject_duplicate", 8, 8, 14),
        11: ("accept", None, 3, 3, 32),
        12: ("accept", None, 8, 8, 33),
        13: ("reject_generation_not_active", "reject_generation_not_active", None, None, None),
        14: ("accept", None, 3, 3, 32),
        15: ("accept", None, 8, 8, 33),
        16: ("reject_duplicate", "reject_duplicate", 3, 8, 33),
        17: ("reject_generation_ended", "reject_generation_ended", None, 8, 33),
        18: ("accept", None, 2, 2, 128),
        19: ("accept", None, 4, 4, 160),
        20: ("accept", None, 6, 6, 168),
        21: ("reject_ambiguous", "reject_ambiguous", None, 6, 168),
        22: ("reject_out_of_window", "reject_out_of_window", None, 8, 90),
        23: ("reject_integrity", "reject_integrity", None, 8, 90),
        24: ("confirmation", None, None, None, None),
    }
    for no, (verdict, reason, full, h_after, mask_after) in expected.items():
        d = by_no[no]
        ok = d.verdict == verdict and d.reason == reason and d.full_seq == full
        detail = f"got verdict={d.verdict} reason={d.reason} full={d.full_seq}"
        if no == 24:
            ok = ok and d.event_kind == "confirmation"
        else:
            # 必须比对“该事件处理后的当时窗快照”，而非数据集跑完后的终态
            w = d.window_after
            ok = ok and w is not None
            if w is not None:
                detail += f" window_after=H{w.highest}/bm{w.bitmap}({w.mask})"
                if h_after is not None:
                    ok = ok and w.highest == h_after and w.mask == mask_after
                elif no == 13:
                    # 新代激活前被轮换闸门拦截：代次尚不存在，原窗为空窗
                    ok = ok and w.highest is None and w.mask == 0
                else:
                    ok = ok and w.highest == h_after and w.mask == mask_after
        chk.expect(ok, f"ev{no:>2} {verdict}" + (f"/{reason}" if reason else ""), detail)

    # ------------------------------------------------ 2. 乱序补入场景
    chk.section("2. 验收场景①：乱序补入（CH-A, M=16, back=6, fwd=4, W=11）")
    a = auditor.state("CH-A", 1)
    chk.expect(a.accepted == [5, 8, 3, 6], "接受完整序号按到达顺序为 [5,8,3,6]（3、6 为乱序补入）",
               str(a.accepted))
    chk.expect(a.highest == 8 and a.bitmap == 90, "终态 H=8、位图 mask=90", f"H={a.highest} mask={a.bitmap}")
    chk.expect(a.view().bitmap == "00001011010", "位图二进制 = 00001011010（位 1/3/4/6 置位）",
               a.view().bitmap)
    d3, d4 = by_no[3], by_no[4]
    chk.expect(d3.bitmap_change.mask_before == 72 and d3.bitmap_change.mask_after == 74
               and d3.bitmap_change.added_full == 3, "ev3 补入 seq3：位图 72→74（置位 1）")
    chk.expect(d4.bitmap_change.mask_before == 74 and d4.bitmap_change.mask_after == 90
               and d4.bitmap_change.added_full == 6, "ev4 补入 seq6：位图 74→90（置位 4）")
    d5 = by_no[5]
    chk.expect(d5.verdict == "reject_duplicate" and d5.bitmap_change is None,
               "ev5 重复 low=3 被拒且无位图变化")
    chk.expect(d5.original_window is not None and d5.original_window.mask == 90
               and d5.original_window.highest == 8, "重复项记录原窗（H=8, mask=90）与原因")

    # ------------------------------------------------ 3. 边界回绕场景
    chk.section("3. 验收场景②：边界回绕（CH-B, M=8, back=3, fwd=3, W=7）")
    b = auditor.state("CH-B", 1)
    chk.expect(b.accepted == [4, 6, 7, 8], "回绕流接受完整序号 [4,6,7,8]", str(b.accepted))
    d9 = by_no[9]
    chk.expect(d9.full_seq == 8 and d9.candidates == (8,),
               "ev9 low=0 在 H=7 的带[4,10]内唯一重建为 full=8（模数边界回绕）",
               f"full={d9.full_seq} cands={d9.candidates}")
    chk.expect(d9.bitmap_change.highest_before == 7 and d9.bitmap_change.highest_after == 8
               and d9.bitmap_change.mask_before == 13 and d9.bitmap_change.mask_after == 14,
               "ev9 窗锚 H 7→8、位图 0001101→0001110")
    chk.expect(d9.bitmap_change.shifted_out == (4,),
               "回绕滑动时最旧格 seq4 滑出 7 格位图", str(d9.bitmap_change.shifted_out))
    chk.expect(by_no[10].verdict == "reject_duplicate" and b.bitmap == 14,
               "ev10 回绕后重放 low=0/full=8 判重复，位图保持 0001110")

    # -------------------------------------------- 4. 低位同名跨代场景
    chk.section("4. 验收场景③：低位同名跨代 + 轮换刻度 + 窗互不继承（CH-C）")
    g1 = auditor.state("CH-C", 1)
    g2 = auditor.state("CH-C", 2)
    chk.expect(g1 is not None and g2 is not None and g1 is not g2,
               "CH-C/g1 与 CH-C/g2 是相互独立的代次状态对象")
    chk.expect(g1.accepted == [3, 8] and g2.accepted == [3, 8],
               "两代都收到低位同名序列 3→8，但各自维护独立已收集合",
               f"g1={g1.accepted} g2={g2.accepted}")
    chk.expect(g1.bitmap == 33 and g2.bitmap == 33, "两代各自位图均为 mask=33（互不继承）")
    d13, d14 = by_no[13], by_no[14]
    chk.expect(d13.verdict == "reject_generation_not_active"
               and d13.original_window.highest is None,
               "ev13 t=48 < 激活刻度 50：新代 g2 不可收，且当时无窗（空原窗已记录）")
    chk.expect(d14.verdict == "accept" and d14.full_seq == 3,
               "ev14 t=55 >= 50：g2 激活后可收；同名 low=3 未被 g1 位图判重（不继承）")
    chk.expect(by_no[16].verdict == "reject_duplicate" and g2.bitmap == 33,
               "ev16 在 g2 自己的窗内重复 low=3 被判重（独立位图生效）")
    d17 = by_no[17]
    chk.expect(d17.verdict == "reject_generation_ended"
               and d17.original_window.highest == 8 and d17.original_window.mask == 33,
               "ev17 t=85 >= 旧代结束刻度 80：g1 关闭，拒绝并记录 g1 原窗 H=8/mask=33")

    # ------------------------------------------------ 5. 歧义不推进场景
    chk.section("5. 验收场景④：两个解释并存时保留歧义、新条目不移动任何窗（CH-D）")
    d21 = by_no[21]
    chk.expect(d21.verdict == "reject_ambiguous" and d21.reason == "reject_ambiguous",
               "ev21 判定为歧义拒绝")
    chk.expect(list(d21.candidates) == [0, 8],
               "ev21 low=0 在 H=6、带[-1,8] 内有两个同余解释 full=0 与 full=8",
               str(d21.candidates))
    chk.expect(d21.bitmap_change is None
               and d21.window_before.mask == 168 and d21.window_after.mask == 168
               and d21.window_before.highest == 6 and d21.window_after.highest == 6,
               "歧义条目未产生位图变化，H 与位图前后完全一致（不移动任何窗）")
    dd = auditor.state("CH-D", 1)
    chk.expect(dd.highest == 6 and dd.bitmap == 168 and dd.accepted == [2, 4, 6],
               "CH-D 终态仍为 H=6 / 0010101000 / 已收 [2,4,6]，歧义候选未入集合")

    # 独立复现歧义前后状态严格不变
    amb = ReplayAuditor([ChannelSpec("CH-D", 8, 7, 2, [RotationSchedule(1, 0, None)])])
    for no, low in [(1, 2), (2, 4), (3, 6)]:
        amb.process(Record(event_no=no, channel="CH-D", generation=1, low_seq=low, tick=90 + no))
    before = json.dumps(amb.state("CH-D", 1).to_dict(), sort_keys=True)
    amb_d = amb.process(Record(event_no=4, channel="CH-D", generation=1, low_seq=0, tick=93))
    after = json.dumps(amb.state("CH-D", 1).to_dict(), sort_keys=True)
    chk.expect(amb_d.verdict == "reject_ambiguous" and before == after,
               "独立复现：歧义处理前后整个代次状态序列化完全相同")

    # --------------------------------------- 6. 重复/越界/完整性失败原窗记录
    chk.section("6. 拒绝项均记录原窗与原因（重复 / 越界 / 完整性失败）")
    d22, d23 = by_no[22], by_no[23]
    chk.expect(d22.verdict == "reject_out_of_window" and d22.reason == "reject_out_of_window"
               and d22.candidates == () and d22.original_window.band_lo == 2
               and d22.original_window.band_hi == 12,
               "ev22 low=15 在 CH-A 带[2,12] 无候选 -> 越界，原窗区间已记录")
    chk.expect(d23.verdict == "reject_integrity" and d23.reason == "reject_integrity"
               and d23.original_window.mask == 90 and d23.bitmap_change is None,
               "ev23 integrity_ok=false -> 完整性失败拒绝，原窗 mask=90 记录且状态不动")
    chk.expect(a.bitmap == 90 and a.highest == 8,
               "ev22/ev23 之后 CH-A 窗口状态仍为 H=8/mask=90")
    for no in (5, 10, 16, 13, 17, 21, 22, 23):
        d = by_no[no]
        chk.expect(bool(d.reason) and d.original_window is not None,
                   f"ev{no} 拒绝结论携带原因 {d.reason} 与原窗快照")

    # ------------------------------------------------ 7. 事件号重放
    chk.section("7. 已完成记录按事件号重放，不增加次数")
    c_before = dict(auditor.counters)
    replay_dup = auditor.process(records[4])   # event_no=5（重复拒绝记录）
    replay_conf = auditor.process(records[23])  # event_no=24（确认事件）
    c_after = auditor.counters
    chk.expect(replay_dup.replayed is True and replay_dup.counted is False
               and replay_dup.verdict == "reject_duplicate",
               "重放 ev5 返回历史判定并标记 replayed/counted=False")
    chk.expect(replay_conf.replayed is True and replay_conf.verdict == "confirmation",
               "重放 ev24 确认事件返回历史确认判定")
    chk.expect(c_after["distinct_events"] == c_before["distinct_events"] == 24,
               "重放不增加不同事件号计数")
    for key in ("datagram_events", "accepted_datagrams", "rejected_datagrams",
                "confirmation_events", "suspended_datagrams"):
        chk.expect(c_after[key] == c_before[key], f"业务计数 {key} 重放前后不变 "
                   f"({c_before[key]} -> {c_after[key]})")
    chk.expect(c_after["replay_hits"] == 2, "重放命中计数=2（仅用于审计观测）")
    chk.expect(a.bitmap == 90, "重放 ev5 未再次施加位图（mask 仍 90）")

    # ------------------------------------------------ 8. 快照与缺图挂起
    chk.section("8. 快照恢复；缺某代位图时保守挂起该代后续判定")
    snap = auditor.snapshot()
    chk.expect(json.dumps(snap, ensure_ascii=False) is not None, "快照可 JSON 序列化")
    a2 = ReplayAuditor.restore(snap)
    chk.expect(a2.state("CH-D", 1).bitmap == 168 and a2.state("CH-C", 2).bitmap == 33,
               "正常快照恢复后各代 H/位图一致")
    restored_replay = a2.process(records[13])  # event_no=14
    chk.expect(restored_replay.replayed is True and restored_replay.full_seq == 3,
               "恢复后已完成事件号日志仍在：ev14 按事件号重放")
    new_after_restore = a2.process(Record(
        event_no=1001, channel="CH-A", generation=1, low_seq=2, tick=100))
    chk.expect(new_after_restore.verdict == "accept" and new_after_restore.full_seq == 2
               and new_after_restore.bitmap_change.mask_after == 91,
               "恢复后新判定可继续：CH-A low=2 补入最左格，mask 90→91")

    snap_bad = copy.deepcopy(snap)
    snap_bad["states"]["CH-C|2"]["bitmap"] = None  # 人为缺失 g2 位图
    a3 = ReplayAuditor.restore(snap_bad)
    st_g2 = a3.state("CH-C", 2)
    chk.expect(st_g2.status == "suspended"
               and st_g2.suspend_reason == "snapshot_missing_bitmap",
               "快照中 CH-C/g2 位图缺失 -> 该代被保守标记 suspended")
    hung = a3.process(Record(event_no=2001, channel="CH-C", generation=2,
                             low_seq=4, tick=100))
    chk.expect(hung.verdict == "suspended"
               and hung.reason == "snapshot_missing_bitmap"
               and hung.bitmap_change is None,
               "缺图代次的后续判定一律挂起且不移动窗")
    chk.expect(a3.state("CH-C", 2).bitmap == 0 and a3.state("CH-C", 2).highest == 8,
               "挂起后状态不被新条目修改（保留快照中的 H=8，缺图位图按 0 占位且不重算）")
    other = a3.process(Record(event_no=2002, channel="CH-C", generation=1,
                              low_seq=13, tick=70))
    chk.expect(other.verdict == "accept" and other.full_seq == 13,
               "同通道其他代（g1）不受 g2 缺图影响：t=70<结束80，ev 新条接受 full=13")

    snap_pop = copy.deepcopy(snap)
    snap_pop["states"]["CH-D|1"].pop("bitmap")
    a4 = ReplayAuditor.restore(snap_pop)
    chk.expect(a4.state("CH-D", 1).status == "suspended",
               "位图键整个缺失同样触发保守挂起")

    # --------------------------------------- 9. 由已收集合验证窗口的函数
    chk.section("9. 由已收集合验证窗口（verify_window_from_collected）")
    v_a = verify_window_from_collected([3, 5, 6, 8], WindowPolicy(16, 6, 4),
                                        channel="CH-A", generation=1)
    chk.expect(v_a.ok and v_a.highest == 8 and v_a.expected_mask == 90
               and v_a.bitmap == "00001011010",
               "集合 {3,5,6,8} 重算 H=8、位图 00001011010（与增量状态一致）",
               v_a.to_dict().__str__())
    v_bad = verify_window_from_collected([3, 5, 6, 8], WindowPolicy(16, 6, 4),
                                         reported_mask=91)
    chk.expect(not v_bad.ok and any(f.code == "mask_mismatch" for f in v_bad.findings),
               "上报位图 91 与集合重算 90 不符 -> mask_mismatch")
    v_age = verify_window_from_collected([4, 6, 7, 8], WindowPolicy(8, 3, 3))
    chk.expect(not v_age.ok and any(f.code == "outside_back_window" and f.seq == 4
                                    for f in v_age.findings)
               and v_age.expected_mask == 14,
               "全量已收集合 {4,6,7,8} 中 seq4 已滑出 W=7 回退窗 -> 越格发现，"
               "带内重算位图=14")
    v_d = verify_window_from_collected([2, 4, 6], WindowPolicy(8, 7, 2))
    chk.expect(v_d.ok and v_d.expected_mask == 168 and v_d.bitmap == "0010101000",
               "歧义通道已收集合 {2,4,6} 验证位图 0010101000")
    verifs = auditor.verify_all_epochs()
    chk.expect(len(verifs) == 5 and all(v.ok for v in verifs),
               "数据集共 5 个代次（4 通道，CH-C 含 g1/g2），用各自窗内集合回验 H/位图全部一致")

    # --------------------------------------- 10. 附加边界：M=16 回绕探针
    chk.section("10. 附加探针：模数 16 连续边界回绕")
    w16 = ReplayAuditor([ChannelSpec("W16", 16, 3, 3, [RotationSchedule(1, 0, None)])])
    w16_out = []
    for i, low in enumerate([14, 15, 0, 1], start=9001):
        w16_out.append(w16.process(Record(event_no=i, channel="W16", generation=1,
                                           low_seq=low, tick=100 + i)))
    chk.expect([d.full_seq for d in w16_out] == [14, 15, 16, 17],
               "M=16：low 14/15/0/1 重建为 full 14/15/16/17（跨模数边界）",
               str([d.full_seq for d in w16_out]))
    chk.expect(w16.state("W16", 1).bitmap == (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3),
               "M=16 终态 H=17、back=3：位图覆盖 14/15/16/17（位 0..3）")

    # --------------------------------------- 11. 附加边界：轮换刻度端点
    chk.section("11. 附加探针：激活/结束刻度端点语义")
    rot = ReplayAuditor([ChannelSpec(
        "ROT", 8, 2, 2,
        [RotationSchedule(1, activated_tick=10, ended_before_tick=20),
         RotationSchedule(2, activated_tick=20, ended_before_tick=None)])])
    r1 = rot.process(Record(event_no=9101, channel="ROT", generation=1, low_seq=1, tick=9))
    r2 = rot.process(Record(event_no=9102, channel="ROT", generation=1, low_seq=1, tick=10))
    r3 = rot.process(Record(event_no=9103, channel="ROT", generation=1, low_seq=2, tick=19))
    r4 = rot.process(Record(event_no=9104, channel="ROT", generation=1, low_seq=3, tick=20))
    r5 = rot.process(Record(event_no=9105, channel="ROT", generation=2, low_seq=1, tick=20))
    chk.expect(r1.verdict == "reject_generation_not_active", "g1 t=9 < 激活 10 -> 拒绝")
    chk.expect(r2.verdict == "accept" and r2.full_seq == 1, "g1 t=10 == 激活刻度 -> 当刻可收")
    chk.expect(r3.verdict == "accept" and r3.full_seq == 2, "g1 t=19 < 结束 20 -> 结束前最后一刻可收")
    chk.expect(r4.verdict == "reject_generation_ended", "g1 t=20 == 结束刻度 -> 当刻关闭")
    chk.expect(r5.verdict == "accept" and r5.full_seq == 1, "g2 t=20 == 激活刻度 -> 新代当刻可收（两代交接点）")

    # --------------------------------------- 12. 规模约束违例必须报错
    chk.section("12. 约束违例拦截（>4 通道 / >24 记录 / W>12 / 模数 not in {8,16}）")
    good_channel = payload["channels"][0]

    def expect_spec_error(label: str, bad_payload: dict) -> None:
        try:
            validate_payload(bad_payload)
        except SpecViolation as exc:
            chk.expect(True, label, str(exc))
        except Exception as exc:  # noqa: BLE001
            chk.expect(False, label, f"抛出了非 SpecViolation: {type(exc).__name__}: {exc}")
        else:
            chk.expect(False, label, "未抛出 SpecViolation")

    five = copy.deepcopy(payload)
    five["channels"] = [dict(good_channel, channel=f"C{i}") for i in range(5)]
    expect_spec_error("5 个通道 -> SpecViolation", five)

    twentyfive = copy.deepcopy(payload)
    extra = dict(twentyfive["records"][0])
    extra["event_no"] = 999
    twentyfive["records"] = twentyfive["records"] + [extra]
    expect_spec_error("25 条记录 -> SpecViolation", twentyfive)

    wide = copy.deepcopy(payload)
    wide["channels"] = [dict(good_channel, channel="WIDE", back=12, forward=0)]
    expect_spec_error("窗口 13 格（back12+fwd0+1）-> SpecViolation", wide)

    badm = copy.deepcopy(payload)
    badm["channels"] = [dict(good_channel, channel="BADM", modulus=7)]
    expect_spec_error("模数 7 -> SpecViolation", badm)

    try:
        ReplayAuditor([ChannelSpec(f"C{i}", 8, 0, 0) for i in range(5)])
        chk.expect(False, "审核器注册第 5 个通道 -> SpecViolation")
    except SpecViolation:
        chk.expect(True, "审核器注册第 5 个通道 -> SpecViolation")

    # ---------------------------------------------------------------- 报告
    result = {
        "dataset": str(DATASET),
        "checks_total": len(chk.results),
        "checks_passed": chk.passed,
        "checks_failed": chk.failed,
        "check_results": [
            {"label": label, "ok": ok, "detail": detail}
            for label, ok, detail in chk.results
        ],
        "audit_report": report_dict(auditor, decisions),
    }
    write_report(result, REPORT_OUT)
    print(f"\n完整报告已写入: {REPORT_OUT}")

    print("\n########## 验收结论 ##########")
    print(f"检查项 {chk.passed + chk.failed}：通过 {chk.passed}，失败 {chk.failed}")
    if chk.failed == 0:
        print("ALL ACCEPTANCE CHECKS PASSED [OK] （乱序补入 / 边界回绕 / 低位同名跨代 / 歧义不推进 均已验证）")
        return 0
    print("ACCEPTANCE FAILED [FAIL]")
    for label, ok, detail in chk.results:
        if not ok:
            print(f"  FAIL: {label} :: {detail}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
