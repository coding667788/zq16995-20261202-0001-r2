# -*- coding: utf-8 -*-
"""命令行入口：运行 JSON 数据集并打印逐报判定与窗口验证。

用法：
    python -B run_json.py data/sample_records.json
    python -B run_json.py data/sample_records.json --out .runtime-tmp/report.json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent))

from replay_audit import (  # noqa: E402
    load_payload,
    report_dict,
    render_summary,
    render_table,
    run_payload,
    write_report,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="隔离数据通道乱序防重放审计")
    parser.add_argument("dataset", help="数据集 JSON 路径")
    parser.add_argument("--out", default=None, help="完整 JSON 报告输出路径")
    parser.add_argument("--no-table", action="store_true", help="只打印汇总")
    args = parser.parse_args(argv)

    payload = load_payload(args.dataset)
    auditor, decisions = run_payload(payload)

    print(f"数据集: {args.dataset}")
    print(render_table(decisions))
    print()
    print(render_summary(auditor))

    if args.out:
        out = write_report(report_dict(auditor, decisions), args.out)
        print(f"\n完整 JSON 报告已写入: {out}")

    # 以拒绝/挂起是否都属于“预期内的审计结论”不影响退出码；
    # 本 CLI 只负责运行，验收断言见 run_acceptance.py / tests/。
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
