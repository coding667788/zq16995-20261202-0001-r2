# -*- coding: utf-8 -*-
"""接收端防重放审核器。

判定管线（每条事件严格按序经过）：

1. 事件号重放：``event_no`` 已完成过 -> 原样返回历史判定（``replayed=True``），
   不重复施加位图、不增加任何业务次数；
2. 确认事件：登记确认（按事件号幂等），不触碰数据报窗口；
3. 代次挂起：快照恢复后若某代位图缺失，该代后续判定保守挂起；
4. 完整性闸门：``integrity_ok=False`` 直接拒绝并记录原窗与原因；
5. 轮换闸门：新代激活前不可收；旧代结束刻度当刻起不可收；代次间窗口互不继承；
6. 低位重建：在前进/回退允许带内寻找完整序号，0 个越界、>=2 个歧义（不移动窗）；
7. 位图重放判定：命中已置位 -> 重复拒绝；否则接受并更新 H 与有限位图。

所有拒绝/挂起判定都携带接收时刻的原窗快照（``original_window``）与原因码。
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any

from .window import (
    ReplayAuditError,
    SpecViolation,
    WindowPolicy,
    advance_mask,
    candidates_for_low,
    verify_window_from_collected,
)
from .model import (
    BitmapChange,
    ChannelSpec,
    Decision,
    EpochStatus,
    EventKind,
    Record,
    Verdict,
    WindowView,
)

SNAPSHOT_FORMAT = "replay-audit-snapshot/v1"


@dataclass
class EpochState:
    """单个 ``(通道, 代次)`` 的独立审核状态。"""

    channel: str
    generation: int
    policy: WindowPolicy
    highest: int | None = None
    bitmap: int = 0
    accepted: list[int] = field(default_factory=list)
    status: str = EpochStatus.ACTIVE
    suspend_reason: str | None = None

    def key(self) -> tuple[str, int]:
        return self.channel, self.generation

    def window_seqs(self) -> list[int]:
        """当前位图投影（允许带）内的已收完整序号，即位图置位格对应的集合。"""
        if self.highest is None:
            return []
        lo, hi = self.policy.band(self.highest)
        return [s for s in self.accepted if lo <= s <= hi]

    def view(self) -> WindowView:
        return WindowView(
            channel=self.channel,
            generation=self.generation,
            highest=self.highest,
            modulus=self.policy.modulus,
            back=self.policy.back,
            forward=self.policy.forward,
            cells=self.policy.cells,
            mask=self.bitmap,
            status=self.status,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "generation": self.generation,
            "modulus": self.policy.modulus,
            "back": self.policy.back,
            "forward": self.policy.forward,
            "cells": self.policy.cells,
            "highest": self.highest,
            "bitmap": self.bitmap,
            "accepted": list(self.accepted),
            "status": self.status,
            "suspend_reason": self.suspend_reason,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EpochState":
        policy = WindowPolicy(
            modulus=int(d["modulus"]),
            back=int(d.get("back", 0)),
            forward=int(d.get("forward", 0)),
        )
        # 快照中缺 bitmap 键或为 None -> 该代位图缺失，保守挂起
        bitmap_present = "bitmap" in d and d["bitmap"] is not None
        status = str(d.get("status", EpochStatus.ACTIVE))
        suspend_reason = d.get("suspend_reason")
        if not bitmap_present:
            status = EpochStatus.SUSPENDED
            suspend_reason = EpochStatus.SUSPEND_MISSING_BITMAP
        return cls(
            channel=str(d["channel"]),
            generation=int(d["generation"]),
            policy=policy,
            highest=None if d.get("highest") is None else int(d["highest"]),
            bitmap=int(d.get("bitmap", 0)) if bitmap_present else 0,
            accepted=[int(x) for x in d.get("accepted", ())],
            status=status,
            suspend_reason=suspend_reason,
        )


class ReplayAuditor:
    """按通道与代次隔离的接收端防重放审核器。"""

    def __init__(self, specs: list[ChannelSpec] | tuple[ChannelSpec, ...]):
        self._channels: dict[str, ChannelSpec] = {}
        self._states: dict[tuple[str, int], EpochState] = {}
        self._completed: dict[int, Decision] = {}
        self.decisions: list[Decision] = []
        self.counters: dict[str, Any] = {
            "distinct_events": 0,
            "replay_hits": 0,
            "datagram_events": 0,
            "confirmation_events": 0,
            "accepted_datagrams": 0,
            "rejected_datagrams": 0,
            "suspended_datagrams": 0,
            "reasons": {},
        }
        for spec in specs:
            self.add_channel(spec)

    # ------------------------------------------------------------------ 配置
    def add_channel(self, spec: ChannelSpec) -> None:
        if spec.channel in self._channels:
            raise SpecViolation(f"通道 {spec.channel!r} 重复注册")
        if len(self._channels) >= 4:
            raise SpecViolation(f"至多 4 个通道，已注册 {len(self._channels)} 个")
        self._channels[spec.channel] = spec

    def channel_spec(self, channel: str) -> ChannelSpec:
        try:
            return self._channels[channel]
        except KeyError:
            raise ReplayAuditError(f"收到未注册通道 {channel!r}；已注册: {sorted(self._channels)}")

    def state(self, channel: str, generation: int) -> EpochState | None:
        return self._states.get((channel, generation))

    def states(self) -> list[EpochState]:
        return list(self._states.values())

    # ------------------------------------------------------------------ 主入口
    def process(self, record: Record | dict[str, Any]) -> Decision:
        """处理一条事件，返回逐报判定（不抛业务拒绝；结构错误抛 ReplayAuditError）。"""
        rec = record if isinstance(record, Record) else Record.from_dict(record)

        # 1) 事件号重放：已完成记录按事件号回放，不增加次数
        cached = self._completed.get(rec.event_no)
        if cached is not None:
            self.counters["replay_hits"] += 1
            replay = dataclasses.replace(
                cached, replayed=True, counted=False
            )
            self.decisions.append(replay)
            return replay

        self.counters["distinct_events"] += 1

        # 2) 确认事件：幂等登记，与数据报窗口无关
        if rec.kind == EventKind.CONFIRMATION:
            self.counters["confirmation_events"] += 1
            detail = {
                "ref_event_no": rec.ref_event_no,
                "ref_completed": rec.ref_event_no in self._completed
                if rec.ref_event_no is not None
                else None,
            }
            decision = Decision(
                event_no=rec.event_no,
                event_kind=EventKind.CONFIRMATION,
                channel=rec.channel,
                generation=rec.generation,
                tick=rec.tick,
                verdict=Verdict.CONFIRMATION,
                reason=None,
                ok=True,
                counted=True,
                detail=detail,
            )
            self._complete(decision)
            return decision

        assert rec.channel is not None and rec.generation is not None
        assert rec.low_seq is not None and rec.tick is not None
        spec = self.channel_spec(rec.channel)
        policy = spec.policy
        key = (rec.channel, rec.generation)
        state = self._states.get(key)
        before_view = state.view() if state is not None else self._empty_view(
            rec.channel, rec.generation, policy
        )

        def reject(
            verdict: str,
            reason: str,
            *,
            candidates: tuple[int, ...] = (),
            full_seq: int | None = None,
            detail: dict[str, Any] | None = None,
        ) -> Decision:
            self.counters["datagram_events"] += 1
            if verdict == Verdict.SUSPENDED:
                self.counters["suspended_datagrams"] += 1
            else:
                self.counters["rejected_datagrams"] += 1
            self.counters["reasons"][reason] = self.counters["reasons"].get(reason, 0) + 1
            decision = Decision(
                event_no=rec.event_no,
                event_kind=EventKind.DATAGRAM,
                channel=rec.channel,
                generation=rec.generation,
                tick=rec.tick,
                verdict=verdict,
                reason=reason,
                ok=False,
                counted=True,
                full_seq=full_seq,
                candidates=candidates,
                detail=detail or {},
                window_before=before_view,
                window_after=before_view,  # 拒绝/挂起不移动任何窗
                original_window=before_view,
            )
            self._complete(decision)
            return decision

        # 3) 快照恢复导致的代次挂起：保守挂起该代后续全部判定
        if state is not None and state.status == EpochStatus.SUSPENDED:
            return reject(
                Verdict.SUSPENDED,
                state.suspend_reason or EpochStatus.SUSPEND_MANUAL,
                detail={"state_status": state.status},
            )

        # 4) 完整性闸门：完整性失败项不进入重建/位图，只记录原窗与原因
        if not rec.integrity_ok:
            return reject(
                Verdict.REJECT_INTEGRITY,
                Verdict.REJECT_INTEGRITY,
                detail={"integrity_ok": False},
            )

        # 5) 轮换闸门：代次可收刻度区间 [activated_tick, ended_before_tick)
        schedule = spec.schedule_for(rec.generation)
        active, rot_reason = schedule.check(rec.tick)
        if not active:
            # 轮换原因码与判定码一致：activation 前 -> not_active；结束刻度起 -> ended
            return reject(
                rot_reason or Verdict.REJECT_ENDED,
                rot_reason or "rotation_closed",
                detail={
                    "activated_tick": schedule.activated_tick,
                    "ended_before_tick": schedule.ended_before_tick,
                    "tick": rec.tick,
                },
            )

        # 6) 低位序号 -> 完整序号重建
        if state is None or state.highest is None:
            # 该代首条：无锚点，按规范余数建立基准（完整序号 = 低位值，高轮回 0）
            full = rec.low_seq
            candidates = (rec.low_seq,)
            bootstrap = True
        else:
            candidates_list = candidates_for_low(rec.low_seq, policy, state.highest)
            if len(candidates_list) == 0:
                return reject(
                    Verdict.REJECT_OUT_OF_WINDOW,
                    Verdict.REJECT_OUT_OF_WINDOW,
                    candidates=(),
                    detail={
                        "low_seq": rec.low_seq,
                        "modulus": policy.modulus,
                        "band_lo": before_view.band_lo,
                        "band_hi": before_view.band_hi,
                    },
                )
            if len(candidates_list) >= 2:
                # 两个解释并存：保留歧义，新条目不移动任何窗
                return reject(
                    Verdict.REJECT_AMBIGUOUS,
                    Verdict.REJECT_AMBIGUOUS,
                    candidates=tuple(candidates_list),
                    detail={
                        "low_seq": rec.low_seq,
                        "modulus": policy.modulus,
                        "band_lo": before_view.band_lo,
                        "band_hi": before_view.band_hi,
                        "interpretations": candidates_list,
                    },
                )
            full = candidates_list[0]
            candidates = (full,)
            bootstrap = False

        # 7) 位图重放判定
        assert state is not None or bootstrap
        if state is None:
            state = EpochState(
                channel=rec.channel, generation=rec.generation, policy=policy
            )
            self._states[key] = state
            before_view = state.view()  # 空窗视图（H=None, mask=0）

        pos = policy.position(full, state.highest if state.highest is not None else full)
        if state.highest is not None and state.bitmap & (1 << pos):
            return reject(
                Verdict.REJECT_DUPLICATE,
                Verdict.REJECT_DUPLICATE,
                candidates=candidates,
                full_seq=full,
                detail={
                    "low_seq": rec.low_seq,
                    "bitmap_position": pos,
                    "bitmap": state.view().bitmap,
                },
            )

        # ---- 接受：更新 H 与位图，生成位图变化记录
        old_view = state.view()
        mask_before = state.bitmap
        h_before = state.highest
        shifted_out: list[int] = []

        if state.highest is None:
            state.highest = full
            state.bitmap = 1 << policy.back
        elif full > state.highest:
            new_floor = full - policy.back
            shifted_out = [s for s in state.accepted if s < new_floor]
            state.bitmap = advance_mask(state.bitmap, state.highest, full, policy.back)
            state.highest = full
        else:
            state.bitmap |= 1 << pos
        state.accepted.append(full)

        after_view = state.view()
        change = BitmapChange(
            before=old_view,
            after=after_view,
            mask_before=mask_before,
            mask_after=state.bitmap,
            highest_before=h_before,
            highest_after=state.highest,
            added_full=full,
            shifted_out=tuple(shifted_out),
        )
        self.counters["datagram_events"] += 1
        self.counters["accepted_datagrams"] += 1
        decision = Decision(
            event_no=rec.event_no,
            event_kind=EventKind.DATAGRAM,
            channel=rec.channel,
            generation=rec.generation,
            tick=rec.tick,
            verdict=Verdict.ACCEPT,
            reason=None,
            ok=True,
            counted=True,
            full_seq=full,
            candidates=candidates,
            detail={
                "low_seq": rec.low_seq,
                "modulus": policy.modulus,
                "bootstrap": bootstrap,
                "bitmap_position": policy.position(full, state.highest),
            },
            window_before=old_view,
            window_after=after_view,
            bitmap_change=change,
        )
        self._complete(decision)
        return decision

    def process_many(self, records: Iterable[Record | dict[str, Any]]) -> list[Decision]:
        return [self.process(r) for r in records]

    # ------------------------------------------------------------------ 快照
    def snapshot(self) -> dict[str, Any]:
        """导出可序列化快照：通道规格、各代 H/位图/已收集合、完成事件号日志与计数。"""
        return {
            "format": SNAPSHOT_FORMAT,
            "channels": [spec.to_dict() for spec in self._channels.values()],
            "states": {
                f"{ch}|{gen}": st.to_dict() for (ch, gen), st in self._states.items()
            },
            "completed_events": [d.to_dict() for d in self._completed.values()],
            "counters": dict(self.counters),
        }

    @classmethod
    def restore(cls, snapshot: dict[str, Any]) -> "ReplayAuditor":
        """从快照恢复审核器。

        若某个已跟踪代次的状态记录缺少 ``bitmap`` 字段（或为 null），按任务要求
        保守地把该代置为 ``suspended``，后续判定一律挂起，直到人工/快照修复。
        """
        if snapshot.get("format") != SNAPSHOT_FORMAT:
            raise ReplayAuditError(
                f"无法识别的快照格式: {snapshot.get('format')!r}，期望 {SNAPSHOT_FORMAT}"
            )
        specs = [ChannelSpec.from_dict(d) for d in snapshot.get("channels", ())]
        auditor = cls.__new__(cls)
        auditor._channels = {}
        auditor._states = {}
        auditor._completed = {}
        auditor.decisions = []
        auditor.counters = {
            "distinct_events": 0,
            "replay_hits": 0,
            "datagram_events": 0,
            "confirmation_events": 0,
            "accepted_datagrams": 0,
            "rejected_datagrams": 0,
            "suspended_datagrams": 0,
            "reasons": {},
        }
        for spec in specs:
            auditor.add_channel(spec)

        for key, raw_state in snapshot.get("states", {}).items():
            state = EpochState.from_dict(raw_state)
            if key != f"{state.channel}|{state.generation}":
                raise ReplayAuditError(f"快照状态键 {key!r} 与内容 "
                                      f"{state.channel}|{state.generation} 不一致")
            # 若快照里的通道规格与状态参数不一致，以状态策略为准但需可注册
            auditor._states[(state.channel, state.generation)] = state

        for d in snapshot.get("completed_events", ()):
            decision = Decision.from_dict(d)
            auditor._completed[decision.event_no] = decision

        counters = snapshot.get("counters")
        if isinstance(counters, dict):
            merged = dict(auditor.counters)
            merged.update({k: v for k, v in counters.items() if k != "reasons"})
            reasons = counters.get("reasons")
            merged["reasons"] = dict(reasons) if isinstance(reasons, dict) else {}
            auditor.counters = merged
        return auditor

    def suspend_epoch(self, channel: str, generation: int, reason: str = EpochStatus.SUSPEND_MANUAL) -> None:
        """显式挂起某代（例如运维发现快照不可信）。"""
        state = self._states.get((channel, generation))
        if state is None:
            state = EpochState(
                channel=channel,
                generation=generation,
                policy=self.channel_spec(channel).policy,
                status=EpochStatus.SUSPENDED,
                suspend_reason=reason,
            )
            self._states[(channel, generation)] = state
        else:
            state.status = EpochStatus.SUSPENDED
            state.suspend_reason = reason

    # ------------------------------------------------------------------ 验证
    def verify_epoch(self, channel: str, generation: int, *, reported_mask: int | None = None):
        """用该代当前窗口内已收集合独立验证 H 与位图的一致性。"""
        state = self._states[(channel, generation)]
        return verify_window_from_collected(
            state.window_seqs(),
            state.policy,
            channel=channel,
            generation=generation,
            highest=state.highest,
            reported_mask=state.bitmap if reported_mask is None else reported_mask,
        )

    def verify_all_epochs(self):
        return [
            self.verify_epoch(ch, gen)
            for (ch, gen), st in self._states.items()
            if st.status == EpochStatus.ACTIVE
        ]

    # ------------------------------------------------------------------ 内部
    def _complete(self, decision: Decision) -> None:
        self._completed[decision.event_no] = decision
        self.decisions.append(decision)

    @staticmethod
    def _empty_view(channel: str, generation: int, policy: WindowPolicy) -> WindowView:
        return WindowView(
            channel=channel,
            generation=generation,
            highest=None,
            modulus=policy.modulus,
            back=policy.back,
            forward=policy.forward,
            cells=policy.cells,
            mask=0,
            status=EpochStatus.ACTIVE,
        )
