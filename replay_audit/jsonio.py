# -*- coding: utf-8 -*-
"""数据集（JSON）加载、规模约束校验与批量运行。

数据集格式见 ``data/sample_records.json``：

.. code-block:: json

    {
      "channels": [
        {"channel": "CH-A", "modulus": 16, "back": 6, "forward": 4,
         "generations": [{"generation": 1, "activated_tick": 0,
                          "ended_before_tick": null}]}
      ],
      "records": [
        {"event_no": 1, "kind": "datagram", "channel": "CH-A",
         "generation": 1, "low_seq": 5, "tick": 10, "integrity_ok": true}
      ]
    }

任务 envelope：至多 4 通道、24 条记录、窗口 <= 12 格、模数 8 或 16。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .auditor import ReplayAuditor
from .model import ChannelSpec, Record
from .window import (
    MAX_CHANNELS,
    MAX_RECORDS,
    SpecViolation,
    validate_channel_count,
    validate_record_count,
)


def load_payload(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if not isinstance(payload, dict):
        raise SpecViolation(f"数据集根必须是 JSON 对象: {p}")
    return payload


def parse_specs(payload: dict[str, Any]) -> list[ChannelSpec]:
    raw_channels = payload.get("channels")
    if not isinstance(raw_channels, list) or not raw_channels:
        raise SpecViolation("数据集必须包含非空 channels 列表")
    validate_channel_count(len(raw_channels))
    specs = [ChannelSpec.from_dict(c) for c in raw_channels]
    ids = [s.channel for s in specs]
    if len(set(ids)) != len(ids):
        raise SpecViolation(f"通道标识重复: {ids}")
    return specs


def parse_records(payload: dict[str, Any], specs: list[ChannelSpec]) -> list[Record]:
    raw_records = payload.get("records")
    if not isinstance(raw_records, list):
        raise SpecViolation("数据集必须包含 records 列表")
    validate_record_count(len(raw_records))
    by_channel = {s.channel: s for s in specs}
    records: list[Record] = []
    for i, raw in enumerate(raw_records):
        rec = Record.from_dict(raw)
        if rec.kind == "datagram":
            assert rec.channel is not None and rec.generation is not None
            if rec.channel not in by_channel:
                raise SpecViolation(
                    f"第 {i + 1} 条记录事件 {rec.event_no} 引用未声明通道 {rec.channel!r}"
                )
            policy = by_channel[rec.channel].policy
            assert rec.low_seq is not None
            if not (0 <= rec.low_seq < policy.modulus):
                raise SpecViolation(
                    f"事件 {rec.event_no} 的低位序号 {rec.low_seq} 超出通道 "
                    f"{rec.channel} 模数 {policy.modulus}"
                )
        records.append(rec)
    return records


def validate_payload(payload: dict[str, Any]) -> tuple[list[ChannelSpec], list[Record]]:
    """完整校验数据集规模与字段，返回（通道规格, 记录）。"""
    specs = parse_specs(payload)
    records = parse_records(payload, specs)
    return specs, records


def run_payload(payload: dict[str, Any]) -> tuple[ReplayAuditor, list]:
    """校验并运行整个数据集，返回（审核器, 判定列表）。"""
    specs, records = validate_payload(payload)
    auditor = ReplayAuditor(specs)
    decisions = auditor.process_many(records)
    return auditor, decisions


def report_dict(auditor: ReplayAuditor, decisions: list) -> dict[str, Any]:
    """生成可 JSON 序列化的完整审核报告。"""
    return {
        "summary": {
            "counters": auditor.counters,
            "epochs": [
                {
                    "channel": st.channel,
                    "generation": st.generation,
                    "status": st.status,
                    "suspend_reason": st.suspend_reason,
                    "highest": st.highest,
                    "bitmap": st.view().bitmap,
                    "mask": st.bitmap,
                    "window_seqs": st.window_seqs(),
                    "all_accepted": st.accepted,
                }
                for st in auditor.states()
            ],
            "window_verifications": [v.to_dict() for v in auditor.verify_all_epochs()],
        },
        "decisions": [d.to_dict() for d in decisions],
    }


def write_report(report: dict[str, Any], out_path: str | Path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return out
