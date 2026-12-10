from pathlib import Path
from textwrap import dedent
import unittest

from vulnerability_scanner import detect_vulnerabilities, scan_file


class ScannerTaintTests(unittest.TestCase):
    def scan(self, source):
        return detect_vulnerabilities(dedent(source).strip(), Path("example.py"))

    def test_return_value_in_project_fixture(self):
        fixture = Path(__file__).resolve().parents[1] / "test_taint.py"
        finding, = scan_file(fixture)
        self.assertEqual(finding["line_number"], 6)
        self.assertEqual(
            [step["kind"] for step in finding["taint_trace"]],
            ["source", "return", "assignment", "sink"],
        )

    def test_returned_parameter_tracks_each_call_separately(self):
        tainted, clean = self.scan("""
            def forward(*, value):
                return value

            def wrapper(value):
                return forward(value=value)

            eval(wrapper(input()))
            eval(wrapper("constant"))
        """)
        self.assertEqual(sum(step["kind"] == "return" for step in tainted["taint_trace"]), 2)
        self.assertNotIn("taint_trace", clean)

    def test_taint_on_return_path_does_not_leak_to_fallthrough(self):
        clean, tainted = self.scan("""
            def read(flag):
                value = "constant"
                if flag:
                    value = input()
                    return value
                eval(value)
                return value

            eval(read(flag))
        """)
        self.assertNotIn("taint_trace", clean)
        self.assertIn("taint_trace", tainted)

    def test_default_arguments_and_safe_reassignment(self):
        tainted, clean = self.scan("""
            def example(value=input()):
                return value

            result = example()
            eval(result)
            result = example("safe")
            eval(result)
        """)
        self.assertIn("taint_trace", tainted)
        self.assertNotIn("taint_trace", clean)

    def test_loop_carries_taint_to_a_later_iteration(self):
        finding, = self.scan("""
            current = "constant"
            while running:
                eval(current)
                current = input()
        """)
        self.assertIn("taint_trace", finding)


if __name__ == "__main__":
    unittest.main()
