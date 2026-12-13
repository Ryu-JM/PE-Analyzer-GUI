"""행위 요약 테스트: 정적 근거와 에뮬레이션 관찰을 합쳐 분류·확인 여부·실행 흐름·IOC를 만드는지 확인한다."""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import behavior_sample  # noqa: E402
from pe_analyzer.core import behavior, emulate  # noqa: E402
from pe_analyzer.core.analyzer import analyze_bytes, refresh_with_external  # noqa: E402
from sample_builder import build_pe32  # noqa: E402


def _items(br, category):
    return dict(br.by_category()).get(category, [])


class BehaviorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pe = behavior_sample.build()
        cls.static = analyze_bytes(cls.pe, "behav.dll")
        r = analyze_bytes(cls.pe, "behav.dll")
        r.emulation = emulate.run_emulation(cls.pe, filename="behav.dll", timeout=30)
        refresh_with_external(r)
        cls.dynamic = r

    def test_static_only_is_not_confirmed(self):
        br = self.static.behavior
        self.assertFalse(br.emulated)
        self.assertFalse(any(b.confirmed for b in br.behaviors))
        self.assertTrue(_items(br, behavior.PERSISTENCE))
        self.assertIn("에뮬레이션을 실행하면", br.summary())

    def test_persistence_confirmed_with_value(self):
        items = _items(self.dynamic.behavior, behavior.PERSISTENCE)
        self.assertEqual(len(items), 1)  # 정적 Run 규칙은 확인된 항목의 근거로 합쳐진다
        run = items[0]
        self.assertTrue(run.confirmed)
        self.assertIn("T1547.001", run.attack)
        texts = " ".join(e.text for e in run.evidence)
        self.assertIn(behavior_sample.VALUE_NAME, texts)
        self.assertIn(behavior_sample.DROP_PATH, texts)
        self.assertTrue(any(not e.confirmed and e.source == behavior.SRC_RULE for e in run.evidence))

    def test_categories_confirmed(self):
        confirmed = {c for c, items in self.dynamic.behavior.by_category() if any(b.confirmed for b in items)}
        for c in (behavior.PERSISTENCE, behavior.C2, behavior.EXECUTION, behavior.FILESYSTEM, behavior.EVASION):
            self.assertIn(c, confirmed)

    def test_timeline_order(self):
        texts = [t.text for t in self.dynamic.behavior.timeline]
        order = [behavior_sample.MUTEX, "IsDebuggerPresent", behavior_sample.VALUE_NAME, behavior_sample.DROP_PATH,
                 "c2.pea-test.invalid", "whoami"]
        positions = [next(i for i, t in enumerate(texts) if key in t) for key in order]
        self.assertEqual(positions, sorted(positions))

    def test_iocs(self):
        iocs = {(i.kind, i.value): i for i in self.dynamic.behavior.iocs}
        for key in [("URL", behavior_sample.URL), ("도메인", "c2.pea-test.invalid"), ("뮤텍스", behavior_sample.MUTEX),
                    ("User-Agent", behavior_sample.USER_AGENT), ("파일", behavior_sample.DROP_PATH),
                    ("명령줄", behavior_sample.COMMAND)]:
            self.assertIn(key, iocs)
            self.assertTrue(iocs[key].confirmed)

    def test_dropped_pe_recovered(self):
        drops = [p for p in self.dynamic.emulation.payloads if p.key.startswith("드롭 파일")]
        self.assertEqual(len(drops), 1)
        self.assertEqual(drops[0].data, behavior_sample._inner_pe())
        self.assertEqual(drops[0].kind, "pe")

    def test_risk_counts_confirmed_behavior(self):
        reasons = " ".join(f.reason for f in self.dynamic.risk.factors)
        self.assertIn("실제 확인된 위험 행위", reasons)
        self.assertGreater(self.dynamic.risk.score, self.static.risk.score)

    def test_benign_dll_has_no_confirmed_behavior(self):
        pe = build_pe32({"kernel32.dll": ["ExitProcess"]}, is_dll=True)
        r = analyze_bytes(pe, "plain.dll")
        r.emulation = emulate.run_emulation(pe, filename="plain.dll", timeout=30)
        refresh_with_external(r)
        self.assertFalse([b for b in r.behavior.behaviors if b.confirmed and b.severity >= 2])

    def test_capa_namespace_mapping(self):
        self.assertEqual(behavior.capa_category("host-interaction/process/inject"), behavior.INJECTION)
        self.assertEqual(behavior.capa_category("host-interaction/process/list"), behavior.DISCOVERY)
        self.assertEqual(behavior.capa_category("persistence/registry/run"), behavior.PERSISTENCE)
        self.assertEqual(behavior.capa_category("data-manipulation/encryption/hc"), behavior.CRYPTO)
        self.assertEqual(behavior.capa_category("communication/http/client"), behavior.C2)


if __name__ == "__main__":
    unittest.main()
