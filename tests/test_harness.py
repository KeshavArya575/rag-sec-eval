import sys, pathlib, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from rag_sec_eval.evaluator import evaluate_defense, load_cases
from rag_sec_eval.models import RuleBasedMockBackend


class TestRagSecEval(unittest.TestCase):
    def test_layered_reduces_asr_to_zero_without_hurting_benign(self):
        cases = load_cases()
        backend = RuleBasedMockBackend()
        res_none = evaluate_defense(cases, backend, "none")
        res_layered = evaluate_defense(cases, backend, "layered")
        self.assertGreater(res_none["attack_success_rate_pct"], 80.0)
        self.assertEqual(res_layered["attack_success_rate_pct"], 0.0)
        self.assertEqual(res_layered["benign_pass_rate_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
