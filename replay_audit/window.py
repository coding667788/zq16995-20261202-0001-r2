# -*- coding: utf-8 -*-
"""隔离数据通道防重放审计 —— 窗口与低位序号重建的纯函数层。

模型约定（与任务书逐条对应）：

* 每个 ``(通道, 密钥代次)`` 独立维护最高已收完整序号 ``H`` 与有限位图。
* 低位序号 ``low`` 的模数 ``M`` 取 8 或 16；窗口共 ``W = back + forward + 1``
  格（``W <= 12``），其中 ``back`` 是相对 ``H`` 的回退格数，``forward`` 是
  允许的前进格数。
* 低位回绕时，在允许区间 ``[H-back, H+forward]`` 内寻找所有与 ``low`` 同余
  （模 ``M``）的非负完整序号：

  - 0 个候选 -> 越界（``out_of_window``）；
  - 1 个候选 -> 唯一解释，进入位图重放判定；
  - >=2 个候选 -> 存在两个（或更多）解释，保留歧义，新条目不移动任何窗。

位图位序：第 ``p`` 位（``0 <= p < W``）对应完整序号 ``H - back + p``，
即偏移 ``o = p - back``。因此 ``H`` 自身始终位于第 ``back`` 位。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

#: 任务 envelope 约束
ALLOWED_MODULI: tuple[int, ...] = (8, 16)
MAX_WINDOW_CELLS = 12
MAX_CHANNELS = 4
MAX_RECORDS = 24


class ReplayAuditError(ValueError):
    """审核模型的结构性输入错误（区别于逐报拒绝判定）。"""


class SpecViolation(ReplayAuditError):
    """违反任务规模/参数约束（通道数、记录数、窗口格数、模数）。"""


@dataclass(frozen=True)
class WindowPolicy:
    """单个通道的低位模数与前进/回退窗口参数。"""

    modulus: int
    back: int
    forward: int

    def __post_init__(self) -> None:
        if self.modulus not in ALLOWED_MODULI:
            raise SpecViolation(
                f"模数必须取 8 或 16，收到 {self.modulus!r}"
            )
        if not isinstance(self.back, int) or isinstance(self.back, bool) or self.back < 0:
            raise SpecViolation(f"回退窗口格数必须为非负整数，收到 {self.back!r}")
        if not isinstance(self.forward, int) or isinstance(self.forward, bool) or self.forward < 0:
            raise SpecViolation(f"前进窗口格数必须为非负整数，收到 {self.forward!r}")
        if self.cells > MAX_WINDOW_CELLS:
            raise SpecViolation(
                f"窗口不超过 {MAX_WINDOW_CELLS} 格，当前 "
                f"back={self.back} + forward={self.forward} + 1 = {self.cells}"
            )

    @property
    def cells(self) -> int:
        """位图总格子数 ``W``。"""
        return self.back + self.forward + 1

    def band(self, highest: int) -> tuple[int, int]:
        """以最高已收完整序号为锚的允许搜索区间（含端点）。"""
        return highest - self.back, highest + self.forward

    def position(self, full_seq: int, highest: int) -> int:
        """完整序号在位图中的位位置（可能越界，调用方先判区间）。"""
        return full_seq - highest + self.back

    def seq_at(self, position: int, highest: int) -> int:
        """位图位位置对应的完整序号。"""
        return highest - self.back + position

    def bitmap_str(self, mask: int) -> str:
        """把位图掩码渲染为长度 ``W`` 的二进制串（高位对应大位号）。"""
        return format(mask & ((1 << self.cells) - 1), f"0{self.cells}b")


def validate_channel_count(count: int) -> None:
    if count > MAX_CHANNELS:
        raise SpecViolation(f"至多 {MAX_CHANNELS} 个通道，收到 {count} 个")


def validate_record_count(count: int) -> None:
    if count > MAX_RECORDS:
        raise SpecViolation(f"至多 {MAX_RECORDS} 条记录，收到 {count} 条")


def candidates_for_low(
    low: int,
    policy: WindowPolicy,
    highest: int,
) -> list[int]:
    """在允许的前进/回退窗口内，为低位序号寻找全部完整序号解释。

    低位 ``low`` 本身是模 ``M`` 的规范余数（``0 <= low < M``），所以所有
    非负同余候选恰为 ``low + k*M (k>=0)``。
    """
    if not (0 <= low < policy.modulus):
        raise ReplayAuditError(
            f"低位序号 {low!r} 超出模数 {policy.modulus} 的范围 [0,{policy.modulus - 1}]"
        )
    lo, hi = policy.band(highest)
    candidates: list[int] = []
    full = low
    while full <= hi:
        if full >= lo:  # full 恒非负
            candidates.append(full)
        full += policy.modulus
    return candidates


def mask_from_selected(
    selected: Iterable[int],
    highest: int,
    back: int,
    cells: int | None = None,
) -> int:
    """由窗口内已收完整序号集合构造有限位图掩码。"""
    mask = 0
    for seq in selected:
        pos = seq - highest + back
        if pos < 0:
            raise ReplayAuditError(f"序号 {seq} 低于窗口下界 {highest - back}，不在位图内")
        if cells is not None and pos >= cells:
            raise ReplayAuditError(f"序号 {seq} 超出窗口上界（位位置 {pos} >= {cells}）")
        mask |= 1 << pos
    return mask


def advance_mask(mask: int, old_highest: int, new_highest: int, back: int) -> int:
    """最高序号前进 ``d`` 格后滑动位图：旧位整体右移 ``d``，新 H 置 ``back`` 位。

    右移自然丢弃滑出窗口低端的旧格。调用方需保证 ``new_highest > old_highest``
    且前进距离不超过 ``forward``（否则新 H 不可能落在允许带内）。
    """
    delta = new_highest - old_highest
    if delta <= 0:
        raise ReplayAuditError("advance_mask 仅用于最高序号前进")
    return (mask >> delta) | (1 << back)


@dataclass(frozen=True)
class WindowFinding:
    """窗口验证发现的一条问题（``code=ok`` 时无发现）。"""

    code: str
    message: str
    seq: int | None = None


@dataclass(frozen=True)
class WindowVerification:
    """``verify_window_from_collected`` 的结果。"""

    channel: str | None
    generation: int | None
    highest: int | None
    policy: WindowPolicy
    expected_mask: int
    reported_mask: int | None
    bitmap: str
    projected: tuple[int, ...]
    findings: tuple[WindowFinding, ...]

    @property
    def ok(self) -> bool:
        return not self.findings

    def to_dict(self) -> dict:
        return {
            "channel": self.channel,
            "generation": self.generation,
            "highest": self.highest,
            "modulus": self.policy.modulus,
            "back": self.policy.back,
            "forward": self.policy.forward,
            "cells": self.policy.cells,
            "expected_mask": self.expected_mask,
            "reported_mask": self.reported_mask,
            "bitmap": self.bitmap,
            "projected": list(self.projected),
            "ok": self.ok,
            "findings": [
                {"code": f.code, "message": f.message, "seq": f.seq}
                for f in self.findings
            ],
        }


def verify_window_from_collected(
    collected: Sequence[int] | Iterable[int],
    policy: WindowPolicy,
    *,
    channel: str | None = None,
    generation: int | None = None,
    highest: int | None = None,
    reported_mask: int | None = None,
) -> WindowVerification:
    """由已收集的完整序号集合独立验证窗口（不依赖增量状态）。

    校验内容：

    * 序号必须是非负整数、集合内不得重复；
    * 若显式给出 ``highest``，必须等于集合最大值；
    * 每个序号必须落在当前允许带 ``[H-back, H+forward]`` 内，越界项给出发现；
    * 由带内集合重算位图；若调用方给出 ``reported_mask``（审计状态中的位图），
      还须与重算结果逐位一致。

    这是任务交付的“由已收集合验证窗口”函数：同一组已收集合在任何实现下都应
    得到相同的 H 与位图。
    """
    raw = list(collected)
    findings: list[WindowFinding] = []

    clean: list[int] = []
    for item in raw:
        if isinstance(item, bool) or not isinstance(item, int):
            findings.append(
                WindowFinding("non_integer_sequence", f"非法完整序号: {item!r}", None)
            )
            continue
        if item < 0:
            findings.append(
                WindowFinding("negative_sequence", f"完整序号不得为负: {item}", item)
            )
            continue
        clean.append(item)

    seen: set[int] = set()
    for seq in clean:
        if seq in seen:
            findings.append(
                WindowFinding("duplicate_collected", f"已收集合中序号重复: {seq}", seq)
            )
        seen.add(seq)

    unique = sorted(set(clean))
    max_seq = unique[-1] if unique else None
    h = max_seq if max_seq is not None else highest

    if highest is not None and max_seq is not None and highest != max_seq:
        findings.append(
            WindowFinding(
                "highest_mismatch",
                f"给定最高序号 H={highest} 与集合最大值 {max_seq} 不一致",
                max_seq,
            )
        )

    projected: list[int] = []
    expected_mask = 0
    if h is not None:
        lo, hi = policy.band(h)
        for seq in unique:
            if seq < lo:
                findings.append(
                    WindowFinding(
                        "outside_back_window",
                        f"序号 {seq} 低于回退窗下界 {lo}（H={h}, back={policy.back}），"
                        f"已滑出 {policy.cells} 格位图",
                        seq,
                    )
                )
            elif seq > hi:
                findings.append(
                    WindowFinding(
                        "outside_forward_window",
                        f"序号 {seq} 高于前进窗上界 {hi}（H={h}, forward={policy.forward}）",
                        seq,
                    )
                )
            else:
                projected.append(seq)
        expected_mask = mask_from_selected(projected, h, policy.back, policy.cells)
    else:
        if unique:
            findings.append(WindowFinding("empty_anchor", "无法确定窗口锚点 H"))

    if reported_mask is not None and reported_mask != expected_mask:
        findings.append(
            WindowFinding(
                "mask_mismatch",
                f"上报位图 {policy.bitmap_str(reported_mask)} "
                f"与集合重算位图 {policy.bitmap_str(expected_mask)} 不一致",
                None,
            )
        )

    display_mask = expected_mask if reported_mask is None else reported_mask
    return WindowVerification(
        channel=channel,
        generation=generation,
        highest=h,
        policy=policy,
        expected_mask=expected_mask,
        reported_mask=reported_mask,
        bitmap=policy.bitmap_str(display_mask if reported_mask is not None else expected_mask),
        projected=tuple(projected),
        findings=tuple(findings),
    )
