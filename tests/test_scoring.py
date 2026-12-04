import unittest

from detector.scoring import CanaryEvidence, Event, Rules, Scorer, shannon_entropy


class ScoringTests(unittest.TestCase):
    def test_entropy_references_and_missing_baseline(self):
        self.assertEqual(shannon_entropy(b""), 0)
        self.assertEqual(shannon_entropy(b"A" * 4096), 0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256)) * 16), 8)
        scorer = Scorer(Rules(write_files=2, entropy_files=1))
        scorer.add(Event(5, "created", "new.bin", entropy_after=8))
        self.assertEqual(scorer.assess(5).entropy_changes, 0)
        scorer.add(Event(6, "modified", "existing.bin", entropy_before=0, entropy_after=8))
        self.assertEqual(scorer.assess(6).score, 4)

    def test_distinct_writes_and_renames_expire(self):
        scorer = Scorer(Rules(write_files=2, rename_files=1))
        for _ in range(3):
            scorer.add(Event(10, "modified", "one.txt"))
        self.assertEqual(scorer.assess(10).writes, 1)
        scorer.add(Event(11, "created", "two.txt"))
        scorer.add(Event(11, "renamed", "two.txt", "two.bak"))
        assessment = scorer.assess(11)
        self.assertEqual((assessment.level, assessment.score), ("suspicious", 3))
        self.assertEqual(scorer.assess(16).level, "normal")

    def test_canary_evidence_can_reach_high_risk(self):
        scorer = Scorer(Rules(high_score=6))
        scorer.add(Event(10, "deleted", "decoy.txt", canary=CanaryEvidence("decoy.txt", "deleted")))
        assessment = scorer.assess(10)
        self.assertEqual((assessment.level, assessment.score), ("high", 6))
        self.assertEqual(assessment.signals[0].files, ("decoy.txt",))

    def test_rejects_invalid_thresholds(self):
        for overrides in ({"write_files": True}, {"window_seconds": float("inf")}, {"high_score": 2}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                Rules(**overrides)
