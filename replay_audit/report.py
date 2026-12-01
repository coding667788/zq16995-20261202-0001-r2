# -*- coding: utf-8 -*-
"""把逐报判定渲染成易读的中文审计行/表格。"""

from __future__ import annotations

from .model import Decision, Verdict

_VERDICT_CN = {
    Verdict.ACCEPT: "接受",
    Verdict.CONFIRMATION: "确认登记",
    Verdict.REJECT_DUPLICATE: "拒绝-重复",
    Verdict.REJECT_OUT_OF_WINDOW: "拒绝-越界",
    Verdict.REJECT_AMBIGUOUS: "拒绝-歧义",
    Verdict.REJECT_INTEGRITY: "拒绝-完整性失败",
    Verdict.REJECT_NOT_ACTIVE: "拒绝-新代未激活",
    Verdict.REJECT_ENDED: "拒绝-旧代已结束",
    Verdict.SUSPENDED: "挂起-缺位图",
}


def verdict_cn(verdict: str) -> str:
    return _VERDICT_CN.get(verdict, verdict)


def decision_line(d: Decision) -> str:
    """单行逐报判定，含低位、重建完整序号、候选解释与位图前后变化。"""
    head = (
        f"#{d.event_no:<3} t={d.tick!s:<4} {d.channel or '-':<4} g{d.generation if d.generation is not None else '-'} "
        f"-> {verdict_cn(d.verdict)}[{d.verdict}]"
    )
    if d.replayed:
        head += " 〈事件号重放,不计次〉"
    parts: list[str] = [head]

    if d.event_kind == "confirmation":
        parts.append(f"确认事件 ref={d.detail.get('ref_event_no')}")
        return " | ".join(parts)

    low = d.detail.get("low_seq")
    if low is not None:
        parts.append(f"low={low}")
    if d.full_seq is not None:
        parts.append(f"full={d.full_seq}")
    if len(d.candidates) >= 2:
        parts.append(f"两个解释={list(d.candidates)}（保留歧义,窗不动）")
    if d.reason and d.verdict != Verdict.ACCEPT:
        parts.append(f"原因={d.reason}")

    bc = d.bitmap_change
    if bc is not None:
        parts.append(
            f"位图 {bc.before.bitmap}→{bc.after.bitmap} "
            f"(H {bc.highest_before}→{bc.highest_after}, +seq{bc.added_full}"
            + (f", 滑出{list(bc.shifted_out)}" if bc.shifted_out else "")
            + ")"
        )
    elif d.window_before is not None:
        w = d.original_window or d.window_before
        parts.append(
            f"原窗 H={w.highest} 位图={w.bitmap} "
            f"带=[{w.band_lo},{w.band_hi}] W={w.cells}"
        )
    return " | ".join(parts)


def render_table(decisions: list[Decision]) -> str:
    lines = ["事件号 | 刻度 | 通道/代 | 低位 | 判定 | 完整序号/候选 | 位图变化/原窗"]
    lines.append("-" * 110)
    for d in decisions:
        if d.event_kind == "confirmation":
            lines.append(
                f"{d.event_no:>4} | {str(d.tick):>4} | {d.channel}/{d.generation} |  -  | "
                f"{verdict_cn(d.verdict):<10} | 确认 ref={d.detail.get('ref_event_no')} | -"
            )
            continue
        low = d.detail.get("low_seq", "-")
        seq_txt = (
            f"full={d.full_seq}"
            if d.full_seq is not None
            else (f"candidates={list(d.candidates)}" if d.candidates else "-")
        )
        if d.bitmap_change is not None:
            bc = d.bitmap_change
            bm = f"{bc.before.bitmap}→{bc.after.bitmap} H:{bc.highest_before}→{bc.highest_after}"
        elif d.original_window is not None:
            w = d.original_window
            bm = f"原窗 H={w.highest} bm={w.bitmap}"
        else:
            bm = "-"
        replay = " [REPLAY]" if d.replayed else ""
        lines.append(
            f"{d.event_no:>4} | {str(d.tick):>4} | {d.channel}/g{d.generation} | {str(low):>3} | "
            f"{verdict_cn(d.verdict):<12}{replay} | {seq_txt:<28} | {bm}"
        )
    return "\n".join(lines)


def render_summary(auditor) -> str:
    c = auditor.counters
    lines = [
        "== 计数 ==",
        f"  不同事件号: {c['distinct_events']}  事件号重放命中: {c['replay_hits']}",
        f"  数据报: {c['datagram_events']}  接受: {c['accepted_datagrams']}  "
        f"拒绝: {c['rejected_datagrams']}  挂起: {c['suspended_datagrams']}  "
        f"确认登记: {c['confirmation_events']}",
        "  拒绝原因分布: " + (", ".join(f"{k}={v}" for k, v in sorted(c["reasons"].items())) or "无"),
        "== 各通道/代次终态（窗互不继承） ==",
    ]
    for st in auditor.states():
        lines.append(
            f"  {st.channel}/g{st.generation} [{st.status}] "
            f"H={st.highest} 位图={st.view().bitmap} mask={st.bitmap} "
            f"W={st.policy.cells}(back={st.policy.back},fwd={st.policy.forward},"
            f"M={st.policy.modulus}) 窗内集合={st.window_seqs()} 已收全量={st.accepted}"
        )
    lines.append("== 由已收集合验证窗口 ==")
    for v in auditor.verify_all_epochs():
        flag = "OK" if v.ok else "不一致"
        lines.append(
            f"  {v.channel}/g{v.generation}: {flag} H={v.highest} "
            f"重算位图={v.bitmap} 集合投影={list(v.projected)}"
            + ("" if v.ok else f" 发现={[f.code for f in v.findings]}")
        )
    return "\n".join(lines)
