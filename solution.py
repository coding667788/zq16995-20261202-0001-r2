# -*- coding: utf-8 -*-
"""根目录便捷门面：``from solution import ReplayAuditor, ...``。

完整实现位于 :mod:`replay_audit` 包；本文件只做 re-export 与一个高层
``audit_records`` 便利函数，便于外部脚本/评测直接接入。
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Iterable

# 兼容捆绑/隔离 Python 运行时：直接 `python solution.py` 时显式加入本目录
sys.path.insert(0, str(Path(__file__).resolve().parent))

from replay_audit import (  # noqa: E402
    ALLOWED_MODULI,
    MAX_CHANNELS,
    MAX_RECORDS,
    MAX_WINDOW_CELLS,
    SNAPSHOT_FORMAT,
    BitmapChange,
    ChannelSpec,
    Decision,
    EpochState,
    EpochStatus,
    EventKind,
    ReplayAuditor,
    ReplayAuditError,
    Record,
    RotationSchedule,
    SpecViolation,
    Verdict,
    WindowPolicy,
    WindowVerification,
    WindowView,
    candidates_for_low,
    load_payload,
    render_summary,
    render_table,
    run_payload,
    validate_payload,
    verify_window_from_collected,
)
from replay_audit.jsonio import report_dict, write_report  # noqa: F401


def audit_records(
    records: Iterable[Record | dict[str, Any]] | None = None,
    channels: Iterable[ChannelSpec | dict[str, Any]] | None = None,
    *,
    dataset_path: str | Path | None = None,
) -> tuple[ReplayAuditor, list[Decision]]:
    """高层入口：给定通道规格与记录（或直接给数据集 JSON 路径），运行审核。

    - 若提供 ``dataset_path``，从 JSON 数据集加载并执行规模校验；
    - 否则用 ``channels``（``ChannelSpec`` 或其 dict）构造审核器处理 ``records``。

    返回 ``(auditor, decisions)``；三个交付能力分别对应：
    逐报判定 ``Decision``、位图变化 ``Decision.bitmap_change``、
    窗口验证 ``verify_window_from_collected`` / ``auditor.verify_all_epochs``。
    """
    if dataset_path is not None:
        payload = load_payload(dataset_path)
        return run_payload(payload)

    if channels is None:
        raise SpecViolation("必须提供 channels 或 dataset_path 之一")
    specs = [c if isinstance(c, ChannelSpec) else ChannelSpec.from_dict(c) for c in channels]
    auditor = ReplayAuditor(specs)
    decisions = auditor.process_many(records)
    return auditor, decisions


if __name__ == "__main__":
    import sys

    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass

    if len(sys.argv) != 2:
        print("用法: python -B solution.py data/sample_records.json")
        raise SystemExit(2)
    auditor, decisions = audit_records(dataset_path=sys.argv[1])
    print(render_table(decisions))
    print()
    print(render_summary(auditor))
