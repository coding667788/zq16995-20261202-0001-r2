# -*- coding: utf-8 -*-
"""隔离数据通道的乱序防重放审计模型。

公开 API：

* :class:`ReplayAuditor` —— 逐报审核主入口（``process`` / ``process_many``），
  支持 ``snapshot`` / ``restore`` 快照恢复与缺图挂起；
* :class:`ChannelSpec` / :class:`WindowPolicy` / :class:`RotationSchedule` ——
  通道、窗口与轮换配置；
* :class:`Record` / :class:`Decision` / :class:`WindowView` /
  :class:`BitmapChange` —— 输入记录与交付判定/位图变化对象；
* :func:`verify_window_from_collected` —— 由已收集合独立验证窗口；
* :func:`candidates_for_low` —— 低位回绕的完整序号候选重建（歧义可检）；
* :func:`validate_payload` / :func:`run_payload` / :func:`load_payload` ——
  JSON 数据集校验与批量运行。

任务约束：至多 4 通道、24 条记录、窗口 <= 12 格、模数 ∈ {8,16}。
"""

from .window import (
    ALLOWED_MODULI,
    MAX_CHANNELS,
    MAX_RECORDS,
    MAX_WINDOW_CELLS,
    ReplayAuditError,
    SpecViolation,
    WindowPolicy,
    WindowFinding,
    WindowVerification,
    advance_mask,
    candidates_for_low,
    mask_from_selected,
    verify_window_from_collected,
    validate_channel_count,
    validate_record_count,
)
from .model import (
    BitmapChange,
    ChannelSpec,
    Decision,
    EpochStatus,
    EventKind,
    Record,
    RotationSchedule,
    Verdict,
    WindowView,
)
from .auditor import EpochState, ReplayAuditor, SNAPSHOT_FORMAT
from .jsonio import (
    load_payload,
    parse_records,
    parse_specs,
    report_dict,
    run_payload,
    validate_payload,
    write_report,
)
from .report import decision_line, render_summary, render_table, verdict_cn

__version__ = "1.0.0"

__all__ = [
    # 常量/约束
    "ALLOWED_MODULI",
    "MAX_CHANNELS",
    "MAX_RECORDS",
    "MAX_WINDOW_CELLS",
    "SNAPSHOT_FORMAT",
    # 异常
    "ReplayAuditError",
    "SpecViolation",
    # 窗口纯函数
    "WindowPolicy",
    "WindowFinding",
    "WindowVerification",
    "advance_mask",
    "candidates_for_low",
    "mask_from_selected",
    "verify_window_from_collected",
    "validate_channel_count",
    "validate_record_count",
    # 领域对象
    "BitmapChange",
    "ChannelSpec",
    "Decision",
    "EpochStatus",
    "EventKind",
    "Record",
    "RotationSchedule",
    "Verdict",
    "WindowView",
    "EpochState",
    # 审核器
    "ReplayAuditor",
    # JSON 批量
    "load_payload",
    "parse_records",
    "parse_specs",
    "report_dict",
    "run_payload",
    "validate_payload",
    "write_report",
    # 渲染
    "decision_line",
    "render_summary",
    "render_table",
    "verdict_cn",
]
