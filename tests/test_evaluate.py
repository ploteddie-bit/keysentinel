import unittest

from demo.evaluate import control, evaluate, replay


class EvaluationTests(unittest.TestCase):
    def test_control_report_includes_false_alarms_and_misses(self):
        result = evaluate(control)
        self.assertEqual(result['rules'], {'tp': 1, 'fp': 1, 'tn': 2, 'fn': 2})
        self.assertEqual(result['combined'], {'tp': 2, 'fp': 2, 'tn': 1, 'fn': 1})
        self.assertEqual(result['additional_tp'], 1)
        self.assertEqual(result['cases'][3]['shadow_at_ms'], 50)

    def test_observer_only_receives_timing_and_verdict(self):
        seen = []
        replay([{'ms': 0, 'allowed': True, 'extra': 'omit'}], lambda events: seen.extend(events))
        self.assertEqual(seen, [{'ms': 0, 'allowed': True}])

    def test_invalid_observation_is_rejected(self):
        with self.assertRaises(ValueError):
            replay([{'ms': 0, 'allowed': 'yes'}], control)