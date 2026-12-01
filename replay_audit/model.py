# -*- coding: utf-8 -*-
"""防重放审核模型的领域对象与判定码。"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

from .window import WindowPolicy, SpecViolation


class EventKind:
    DATAGRAM = "datagram"
    CONFIRMATION = "confirmation"
    ALL = (DATAGRAM, CONFIRMATION)


class Verdict:
    """逐报判定结论（``verdict``）与机器可读拒绝原因（``reason``）共用码值。"""

    ACCEPT = "accept"
    CONFIRMATION = "confirmation"
    REJECT_DUPLICATE = "reject_duplicate"
    REJECT_OUT_OF_WINDOW = "reject_out_of_window"
    REJECT_AMBIGUOUS = "reject_ambiguous"
    REJECT_INTEGRITY = "reject_integrity"
    REJECT_NOT_ACTIVE = "reject_generation_not_active"
    REJECT_ENDED = "reject_generation_ended"
    SUSPENDED = "suspended"

    #: 所有“不接受数据报”的判定码
    REJECTIONS = (
        REJECT_DUPLICATE,
        REJECT_OUT_OF_WINDOW,
        REJECT_AMBIGUOUS,
        REJECT_INTEGRITY,
        REJECT_NOT_ACTIVE,
        REJECT_ENDED,
    )


class EpochStatus:
    ACTIVE = "active"
    SUSPENDED = "suspended"
    SUSPEND_MISSING_BITMAP = "snapshot_missing_bitmap"
    SUSPEND_MANUAL = "manual_suspend"


@dataclass(frozen=True)
class RotationSchedule:
    """密钥代次的轮换刻度表。

    * 新代在 ``activated_tick`` 当刻起可收（``tick >= activated_tick``）；
    * 旧代只可读到 ``ended_before_tick`` 之前（``tick < ended_before_tick``），
      即结束刻度当刻起关闭；``ended_before_tick=None`` 表示不设结束刻度。
    """

    generation: int
    activated_tick: int = 0
    ended_before_tick: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.generation, int) or isinstance(self.generation, bool):
            raise SpecViolation("代次 generation 必须为整数")
        if self.activated_tick < 0:
            raise SpecViolation("activated_tick 不得为负")
        if self.ended_before_tick is not None and self.ended_before_tick < self.activated_tick:
            raise SpecViolation(
                f"代次 {self.generation} 的结束刻度早于激活刻度，轮换区间为空"
            )

    def check(self, tick: int | None) -> tuple[bool, str | None]:
        """返回（当前刻度是否可收, 拒绝原因码）。"""
        if tick is None:
            raise SpecViolation(f"代次 {self.generation} 配置了轮换刻度，但记录缺少 tick")
        if tick < self.activated_tick:
            return False, Verdict.REJECT_NOT_ACTIVE
        if self.ended_before_tick is not None and tick >= self.ended_before_tick:
            return False, Verdict.REJECT_ENDED
        return True, None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RotationSchedule":
        return cls(
            generation=int(d["generation"]),
            activated_tick=int(d.get("activated_tick", 0)),
            ended_before_tick=None
            if d.get("ended_before_tick") is None
            else int(d["ended_before_tick"]),
        )


@dataclass(frozen=True)
class ChannelSpec:
    """一个隔离通道的参数：模数、位图半径与各密钥代次轮换表。"""

    channel: str
    modulus: int
    back: int
    forward: int
    generations: tuple[RotationSchedule, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.channel, str) or not self.channel:
            raise SpecViolation("通道标识 channel 必须为非空字符串")
        # 触发 WindowPolicy 的参数校验（模数/格数）
        _ = self.policy
        gens = tuple(self.generations)
        seen: set[int] = set()
        for sch in gens:
            if not isinstance(sch, RotationSchedule):
                raise SpecViolation("generations 必须是 RotationSchedule 列表")
            if sch.generation in seen:
                raise SpecViolation(f"通道 {self.channel} 代次 {sch.generation} 轮换表重复")
            seen.add(sch.generation)
        # frozen dataclass 中规范化 tuple
        object.__setattr__(self, "generations", gens)

    @property
    def policy(self) -> WindowPolicy:
        return WindowPolicy(self.modulus, self.back, self.forward)

    def schedule_for(self, generation: int) -> RotationSchedule:
        for sch in self.generations:
            if sch.generation == generation:
                return sch
        # 未显式声明轮换表的代次：自刻度 0 起永久可收
        return RotationSchedule(generation=generation, activated_tick=0, ended_before_tick=None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "modulus": self.modulus,
            "back": self.back,
            "forward": self.forward,
            "cells": self.policy.cells,
            "generations": [s.to_dict() for s in self.generations],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ChannelSpec":
        return cls(
            channel=str(d["channel"]),
            modulus=int(d["modulus"]),
            back=int(d.get("back", 0)),
            forward=int(d.get("forward", 0)),
            generations=tuple(
                RotationSchedule.from_dict(g) for g in d.get("generations", ())
            ),
        )


@dataclass(frozen=True)
class Record:
    """一条输入事件（合成数据报元信息或确认事件）。

    模型只消费已通过完整性核验的元信息；``integrity_ok=False`` 的条目仍可进入
    审核入口，以便按要求记录“完整性失败项 + 原窗 + 拒绝原因”，但它不会触碰
    任何窗口状态。
    """

    event_no: int
    kind: str = EventKind.DATAGRAM
    channel: str | None = None
    generation: int | None = None
    low_seq: int | None = None
    tick: int | None = None
    integrity_ok: bool = True
    ref_event_no: int | None = None
    note: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.event_no, bool) or not isinstance(self.event_no, int):
            raise SpecViolation("event_no 必须为整数事件号")
        if self.kind not in EventKind.ALL:
            raise SpecViolation(f"未知事件类型 kind={self.kind!r}")
        if self.kind == EventKind.DATAGRAM:
            if not self.channel:
                raise SpecViolation(f"事件 {self.event_no} 缺少 channel")
            if not isinstance(self.generation, int) or isinstance(self.generation, bool):
                raise SpecViolation(f"事件 {self.event_no} 缺少整数 generation")
            if self.low_seq is None or isinstance(self.low_seq, bool) or not isinstance(
                self.low_seq, int
            ):
                raise SpecViolation(f"事件 {self.event_no} 缺少整数 low_seq")
            if self.tick is None or isinstance(self.tick, bool) or not isinstance(self.tick, int):
                raise SpecViolation(f"事件 {self.event_no} 缺少整数 tick")
        if self.integrity_ok is not None and not isinstance(self.integrity_ok, bool):
            raise SpecViolation(f"事件 {self.event_no} integrity_ok 必须为布尔值")

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Record":
        return cls(
            event_no=int(d["event_no"]),
            kind=str(d.get("kind", EventKind.DATAGRAM)),
            channel=d.get("channel"),
            generation=None if d.get("generation") is None else int(d["generation"]),
            low_seq=None if d.get("low_seq") is None else int(d["low_seq"]),
            tick=None if d.get("tick") is None else int(d["tick"]),
            integrity_ok=bool(d.get("integrity_ok", True)),
            ref_event_no=None
            if d.get("ref_event_no") is None
            else int(d["ref_event_no"]),
            note=d.get("note"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WindowView:
    """某 ``(通道, 代次)`` 在某一时刻的窗口快照（原窗记录用）。"""

    channel: str
    generation: int
    highest: int | None
    modulus: int
    back: int
    forward: int
    cells: int
    mask: int
    status: str = EpochStatus.ACTIVE

    @property
    def bitmap(self) -> str:
        return format(self.mask & ((1 << self.cells) - 1), f"0{self.cells}b")

    @property
    def band_lo(self) -> int | None:
        return None if self.highest is None else self.highest - self.back

    @property
    def band_hi(self) -> int | None:
        return None if self.highest is None else self.highest + self.forward

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "generation": self.generation,
            "highest": self.highest,
            "modulus": self.modulus,
            "back": self.back,
            "forward": self.forward,
            "cells": self.cells,
            "mask": self.mask,
            "bitmap": self.bitmap,
            "band_lo": self.band_lo,
            "band_hi": self.band_hi,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "WindowView":
        return cls(
            channel=str(d["channel"]),
            generation=int(d["generation"]),
            highest=None if d.get("highest") is None else int(d["highest"]),
            modulus=int(d["modulus"]),
            back=int(d["back"]),
            forward=int(d["forward"]),
            cells=int(d["cells"]),
            mask=int(d.get("mask", 0)),
            status=str(d.get("status", EpochStatus.ACTIVE)),
        )


@dataclass(frozen=True)
class BitmapChange:
    """一次被接受条目引起的位图变化（含锚点移动与滑出格）。"""

    before: WindowView
    after: WindowView
    mask_before: int
    mask_after: int
    highest_before: int | None
    highest_after: int
    added_full: int
    shifted_out: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "mask_before": self.mask_before,
            "mask_after": self.mask_after,
            "bitmap_before": self.before.bitmap,
            "bitmap_after": self.after.bitmap,
            "highest_before": self.highest_before,
            "highest_after": self.highest_after,
            "added_full": self.added_full,
            "shifted_out": list(self.shifted_out),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "BitmapChange":
        return cls(
            before=WindowView.from_dict(d["before"]),
            after=WindowView.from_dict(d["after"]),
            mask_before=int(d["mask_before"]),
            mask_after=int(d["mask_after"]),
            highest_before=None
            if d.get("highest_before") is None
            else int(d["highest_before"]),
            highest_after=int(d["highest_after"]),
            added_full=int(d["added_full"]),
            shifted_out=tuple(int(x) for x in d.get("shifted_out", ())),
        )


@dataclass
class Decision:
    """逐报接受判定结果（交付的核心对象）。"""

    event_no: int
    event_kind: str
    channel: str | None
    generation: int | None
    tick: int | None
    verdict: str
    reason: str | None
    ok: bool
    replayed: bool = False
    counted: bool = True
    full_seq: int | None = None
    candidates: tuple[int, ...] = ()
    detail: dict[str, Any] = field(default_factory=dict)
    window_before: WindowView | None = None
    window_after: WindowView | None = None
    original_window: WindowView | None = None
    bitmap_change: BitmapChange | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_no": self.event_no,
            "event_kind": self.event_kind,
            "channel": self.channel,
            "generation": self.generation,
            "tick": self.tick,
            "verdict": self.verdict,
            "reason": self.reason,
            "ok": self.ok,
            "replayed": self.replayed,
            "counted": self.counted,
            "full_seq": self.full_seq,
            "candidates": list(self.candidates),
            "detail": self.detail,
            "window_before": self.window_before.to_dict() if self.window_before else None,
            "window_after": self.window_after.to_dict() if self.window_after else None,
            "original_window": self.original_window.to_dict()
            if self.original_window
            else None,
            "bitmap_change": self.bitmap_change.to_dict() if self.bitmap_change else None,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Decision":
        return cls(
            event_no=int(d["event_no"]),
            event_kind=str(d.get("event_kind", EventKind.DATAGRAM)),
            channel=d.get("channel"),
            generation=None if d.get("generation") is None else int(d["generation"]),
            tick=None if d.get("tick") is None else int(d["tick"]),
            verdict=str(d["verdict"]),
            reason=d.get("reason"),
            ok=bool(d.get("ok", False)),
            replayed=bool(d.get("replayed", False)),
            counted=bool(d.get("counted", True)),
            full_seq=None if d.get("full_seq") is None else int(d["full_seq"]),
            candidates=tuple(int(x) for x in d.get("candidates", ())),
            detail=dict(d.get("detail", {})),
            window_before=WindowView.from_dict(d["window_before"])
            if d.get("window_before")
            else None,
            window_after=WindowView.from_dict(d["window_after"])
            if d.get("window_after")
            else None,
            original_window=WindowView.from_dict(d["original_window"])
            if d.get("original_window")
            else None,
            bitmap_change=BitmapChange.from_dict(d["bitmap_change"])
            if d.get("bitmap_change")
            else None,
        )
