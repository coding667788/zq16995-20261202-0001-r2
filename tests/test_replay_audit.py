# -*- coding: utf-8 -*-
"""防重放审核模型的单元测试（python -B -m unittest discover -s tests -v）。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from replay_audit import (  # noqa: E402
    ChannelSpec,
    ReplayAuditor,
    Record,
    RotationSchedule,
    SpecViolation,
    Verdict,
    WindowPolicy,
    candidates_for_low,
    verify_window_from_collected,
)


def datagram(no, channel="C", gen=1, low=0, tick=1, integrity=True):
    return Record(event_no=no, channel=channel, generation=gen, low_seq=low,
                  tick=tick, integrity_ok=integrity)


class WindowMathTests(unittest.TestCase):
    def test_unique_wrap_candidate_m8(self):
        p = WindowPolicy(8, 3, 3)
        self.assertEqual(candidates_for_low(0, p, 7), [8])  # 带[4,10]

    def test_two_interpretations_m8_wide_window(self):
        p = WindowPolicy(8, 7, 2)
        self.assertEqual(candidates_for_low(0, p, 6), [0, 8])  # 带[-1,8]

    def test_no_candidate_out_of_band(self):
        p = WindowPolicy(16, 6, 4)
        self.assertEqual(candidates_for_low(15, p, 8), [])  # 带[2,12]

    def test_m16_window_too_narrow_for_ambiguity(self):
        p = WindowPolicy(16, 11, 0)  # W=12, 带宽 11 < 模数 16
        # H=20 带[9,20]，low=4 -> 候选 4,20；只有 20 在带内
        self.assertEqual(candidates_for_low(4, p, 20), [20])

    def test_policy_limits(self):
        with self.assertRaises(SpecViolation):
            WindowPolicy(7, 0, 0)
        with self.assertRaises(SpecViolation):
            WindowPolicy(8, 12, 0)  # 13 格


class AuditorScenarioTests(unittest.TestCase):
    def setUp(self):
        self.a = ReplayAuditor([
            ChannelSpec("ORDER", 16, 6, 4, [RotationSchedule(1, 0, None)]),
            ChannelSpec("WRAP8", 8, 3, 3, [RotationSchedule(1, 0, None)]),
            ChannelSpec("GEN", 16, 5, 5, [
                RotationSchedule(1, 0, 80),
                RotationSchedule(2, 50, None),
            ]),
            ChannelSpec("AMB", 8, 7, 2, [RotationSchedule(1, 0, None)]),
        ])

    def test_out_of_order_fill_and_duplicate(self):
        seq = [datagram(1, "ORDER", low=5, tick=1),
               datagram(2, "ORDER", low=8, tick=2),
               datagram(3, "ORDER", low=3, tick=3),
               datagram(4, "ORDER", low=6, tick=4),
               datagram(5, "ORDER", low=3, tick=5)]
        ds = self.a.process_many(seq)
        self.assertEqual([d.verdict for d in ds[:4]], [Verdict.ACCEPT] * 4)
        self.assertEqual(ds[4].verdict, Verdict.REJECT_DUPLICATE)
        st = self.a.state("ORDER", 1)
        self.assertEqual(st.accepted, [5, 8, 3, 6])
        self.assertEqual(st.bitmap, 90)
        self.assertEqual(ds[2].bitmap_change.mask_after, 74)
        self.assertEqual(ds[3].bitmap_change.mask_after, 90)

    def test_boundary_wraparound_m8(self):
        lows = [4, 6, 7, 0, 0]
        ds = self.a.process_many([datagram(i + 1, "WRAP8", low=l, tick=10 + i)
                                  for i, l in enumerate(lows)])
        self.assertEqual([d.full_seq for d in ds[:4]], [4, 6, 7, 8])
        self.assertEqual(ds[3].verdict, Verdict.ACCEPT)  # 回绕接受
        self.assertEqual(ds[4].verdict, Verdict.REJECT_DUPLICATE)
        self.assertEqual(self.a.state("WRAP8", 1).bitmap, 14)

    def test_same_low_across_generations_independent(self):
        d1 = self.a.process(datagram(1, "GEN", 1, low=3, tick=30))
        d2_rej = self.a.process(datagram(2, "GEN", 2, low=3, tick=48))  # 未激活
        d3 = self.a.process(datagram(3, "GEN", 2, low=3, tick=55))       # 激活
        d4 = self.a.process(datagram(4, "GEN", 2, low=3, tick=62))      # g2 重复
        d5 = self.a.process(datagram(5, "GEN", 1, low=13, tick=85))      # g1 结束
        self.assertEqual(d1.verdict, Verdict.ACCEPT)
        self.assertEqual(d2_rej.verdict, Verdict.REJECT_NOT_ACTIVE)
        self.assertEqual(d3.verdict, Verdict.ACCEPT)
        self.assertEqual(d3.full_seq, 3)
        self.assertEqual(d4.verdict, Verdict.REJECT_DUPLICATE)
        self.assertEqual(d5.verdict, Verdict.REJECT_ENDED)
        # 该探针流中两代都只接受了同名 low=3（mask=1<<back=32），状态各自独立
        self.assertEqual(self.a.state("GEN", 1).bitmap, 32)
        self.assertEqual(self.a.state("GEN", 2).bitmap, 32)
        self.assertEqual(self.a.state("GEN", 1).accepted, [3])
        self.assertEqual(self.a.state("GEN", 2).accepted, [3])

    def test_ambiguity_does_not_move_window(self):
        for i, low in enumerate([2, 4, 6], start=1):
            self.a.process(datagram(i, "AMB", low=low, tick=90 + i))
        before = self.a.state("AMB", 1).to_dict()
        d = self.a.process(datagram(4, "AMB", low=0, tick=93))
        after = self.a.state("AMB", 1).to_dict()
        self.assertEqual(d.verdict, Verdict.REJECT_AMBIGUOUS)
        self.assertEqual(list(d.candidates), [0, 8])
        self.assertEqual(before, after)
        self.assertIsNone(d.bitmap_change)

    def test_integrity_failure_records_window(self):
        self.a.process(datagram(1, "ORDER", low=5, tick=1))
        d = self.a.process(datagram(2, "ORDER", low=5, tick=2, integrity=False))
        self.assertEqual(d.verdict, Verdict.REJECT_INTEGRITY)
        self.assertIsNotNone(d.original_window)
        self.assertEqual(d.original_window.mask, 1 << 6)
        self.assertEqual(self.a.state("ORDER", 1).accepted, [5])

    def test_event_no_replay_no_counts(self):
        d1 = self.a.process(datagram(1, "ORDER", low=5, tick=1))
        again = self.a.process(datagram(1, "ORDER", low=5, tick=1))
        self.assertTrue(again.replayed)
        self.assertFalse(again.counted)
        self.assertEqual(self.a.counters["accepted_datagrams"], 1)
        self.assertEqual(self.a.counters["distinct_events"], 1)
        self.assertEqual(self.a.counters["replay_hits"], 1)
        self.assertEqual(d1.verdict, Verdict.ACCEPT)

    def test_snapshot_missing_bitmap_suspends_epoch(self):
        self.a.process(datagram(1, "ORDER", low=5, tick=1))
        snap = self.a.snapshot()
        snap["states"]["ORDER|1"]["bitmap"] = None
        restored = ReplayAuditor.restore(snap)
        d = restored.process(datagram(2, "ORDER", low=8, tick=2))
        self.assertEqual(d.verdict, Verdict.SUSPENDED)
        self.assertEqual(d.reason, "snapshot_missing_bitmap")
        # 其他代次不受影响
        d_other = restored.process(datagram(3, "WRAP8", low=4, tick=3))
        self.assertEqual(d_other.verdict, Verdict.ACCEPT)

    def test_verify_window_from_collected(self):
        v = verify_window_from_collected([3, 5, 6, 8], WindowPolicy(16, 6, 4))
        self.assertTrue(v.ok)
        self.assertEqual(v.expected_mask, 90)
        v2 = verify_window_from_collected([3, 5, 6, 8], WindowPolicy(16, 6, 4),
                                          reported_mask=91)
        self.assertFalse(v2.ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
