"""capa / FLOSS 결과 파싱과 재평가 테스트 (실행 파일 없이 JSON 형태만 사용)."""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pe_analyzer.core.analyzer import refresh_with_external  # noqa: E402
from pe_analyzer.core.external import capa_severity, parse_capa, parse_floss  # noqa: E402
from test_detection import _analyze  # noqa: E402
from sample_builder import build_pe32  # noqa: E402


def _feature(kind, value, success=True, captures=None):
    return {"success": success, "node": {"type": "feature", "feature": {"type": kind, kind: value}},
            "children": [], "locations": [], "captures": captures or {}}


CAPA_DOC = {
    "meta": {"version": "10.0.0", "analysis": {"format": "pe", "arch": "i386"}},
    "rules": {
        "inject thread": {
            "meta": {"name": "inject thread", "namespace": "host-interaction/process/inject",
                     "attack": [{"tactic": "Defense Evasion", "technique": "Process Injection", "subtechnique": "",
                                 "id": "T1055"}],
                     "mbc": [], "scopes": {"static": "function"}, "lib": False},
            "matches": [[{"type": "absolute", "value": 0x401000},
                         {"success": True, "node": {"type": "statement", "statement": {"type": "and"}},
                          "children": [_feature("api", "CreateRemoteThread"), _feature("api", "Unused", False),
                                       _feature("string", "/evil/", captures={"evil.exe": []})]}]],
        },
        "lib helper": {"meta": {"name": "lib helper", "namespace": "internal", "lib": True}, "matches": []},
        "no namespace": {"meta": {"name": "no namespace", "attack": [], "mbc": []},
                         "matches": [[{"type": "no address"}, _feature("characteristic", "nzxor")]]},
    },
}

FLOSS_DOC = {
    "metadata": {"version": "v3.2.0", "language": "unknown", "runtime": {"total": 1.5}},
    "strings": {
        "decoded_strings": [{"address": 4096, "string": "vssadmin delete shadows /all", "encoding": "ASCII",
                             "decoding_routine": 4198400}],
        "stack_strings": [{"function": 4198656, "string": "http://203.0.113.50/x", "encoding": "ASCII"}],
        "tight_strings": [], "static_strings": [], "language_strings": [],
    },
}


class ParseTest(unittest.TestCase):
    def test_capa(self):
        res = parse_capa(CAPA_DOC)
        names = [r.name for r in res.rules]
        self.assertEqual(names[0], "inject thread")  # 심각도 높은 것이 먼저
        self.assertNotIn("lib helper", names)
        rule = res.rules[0]
        self.assertEqual(rule.severity, 3)
        self.assertEqual(rule.attack, ["Defense Evasion::Process Injection [T1055]"])
        self.assertEqual(rule.matches[0].location, "0x401000")
        self.assertIn("api: CreateRemoteThread", rule.matches[0].features)
        self.assertNotIn("api: Unused", rule.matches[0].features)
        self.assertTrue(any("evil.exe" in f for f in rule.matches[0].features))

    def test_capa_severity(self):
        self.assertEqual(capa_severity("anti-analysis/anti-debugging"), 2)
        self.assertEqual(capa_severity("load-code/pe"), 1)
        self.assertEqual(capa_severity("impact/inhibit-system-recovery"), 3)

    def test_floss(self):
        res = parse_floss(FLOSS_DOC)
        self.assertEqual(res.language, "")
        self.assertEqual([s.kind for s in res.strings], ["decoded", "stack"])
        self.assertEqual(res.strings[0].routine, "0x401000")

    def test_floss_strings_feed_rules_and_risk(self):
        report = _analyze(build_pe32({"kernel32.dll": ["ExitProcess"]}, ["Hello, world"]))
        before = {c.name for c in report.capabilities}
        self.assertNotIn("볼륨 섀도 복사본 / 백업 삭제", before)
        report.floss = parse_floss(FLOSS_DOC)
        report.capa = parse_capa(CAPA_DOC)
        refresh_with_external(report)
        cap = next(c for c in report.capabilities if c.name == "볼륨 섀도 복사본 / 백업 삭제")
        self.assertTrue(cap.evidence[0].text.startswith("FLOSS decoded"))
        reasons = " ".join(f.reason for f in report.risk.factors)
        self.assertIn("capa '높음'", reasons)
        self.assertIn("난독화된 문자열", reasons)


if __name__ == "__main__":
    unittest.main()
