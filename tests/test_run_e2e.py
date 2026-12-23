"""`make test` wrapper: the whole kit-run adapter x scenario matrix on mocks (see tests/e2e_run_matrix.py)."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_run_matrix as M


class RunMatrix(unittest.TestCase):
    def test_every_adapter_every_scenario(self):
        out, root = M.run_matrix()
        text, bad = M.render(out)
        self.assertEqual(bad, 0, "\n" + text)
        self.assertEqual(set(out), set(M.ADAPTERS))
        self.assertTrue(all(set(r) == set(M.CELLS) for r in out.values()))


if __name__ == "__main__":
    unittest.main()
