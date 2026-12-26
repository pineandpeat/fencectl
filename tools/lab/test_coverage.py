"""Small controls for the platform coverage gates. No repository or external libraries needed."""
import unittest
from coverage import check, measure, summary, thresholds
from cli_coverage import compare


def profile(*rows, packages=("example/a",)):
    return measure(["mode: set", *rows], "example", set(packages))


class CoverageTests(unittest.TestCase):
    def test_each_target_keeps_its_own_floor(self):
        for target in ("linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"):
            floors, minimum = thresholds(target)
            self.assertGreaterEqual(minimum, 94)
            platform = target.split("/")[0]
            self.assertGreaterEqual(floors["internal/sandbox"], {"linux": 85, "darwin": 92, "windows": 89}[platform])
            self.assertGreaterEqual(floors["internal/cli"], 93)
            report = profile("example/a/x.go:1.2,2.3 1 1", "example/a/x.go:3.2,4.3 1 0")
            report.update(target=target, package_floors={"a": 80}, total_floor=minimum)
            body = "\n".join(summary(report))
            self.assertIn(target, body)
            self.assertIn(f"| {minimum}% |", body)
            self.assertIn("50.00% | 80%", body)

    def test_unique_spans_and_package_counts(self):
        report = profile("example/a/source.go:1.2,2.3 5 0",
                         "example/a/source.go:1.2,2.3 5 1",
                         "example/b/other.go:5.3,9.8 2 0",
                         packages=("example/a", "example/b"))
        self.assertEqual(report["total"], [5, 7])
        self.assertEqual(report["packages"], {"a": [5, 5], "b": [0, 2]})
        self.assertIn("2 untested", "\n".join(summary(report)))
        self.assertEqual(check(report, 71.4, {"b": 1}, 70), ["b"])
        self.assertEqual(check(report, 71.4, {"a": 100}, 71), [])
        self.assertRaises(ValueError, check, report, 80, {}, 10)

    def test_executable_uses_an_identical_universe(self):
        main = "example/cmd/fencectl/main.go:1.2,1.3 1 "
        common = "example/a/sample.go:1.2,2.3 2 1"
        packages = {"example/cmd/fencectl", "example/a"}
        tests = [main+"0", common, common]
        result = compare(tests, [main+"1", common], "example", packages)
        self.assertEqual(result["unit"]["total"], [2, 3])
        self.assertEqual(result["union"]["total"], [3, 3])
        self.assertRaises(ValueError, compare, tests, tests, "example", packages)
        self.assertRaises(ValueError, compare, tests, [main+"1"], "example", packages)

    def test_raw_threshold_before_display_rounding(self):
        report = profile("example/a/x.go:1.1,2.1 89999 1", "example/a/x.go:2.1,4.1 10001 0")
        self.assertEqual(check(report, 90.0, {"a": 90}, 90), ["total", "a"])
        self.assertEqual(check(report, 90.0, {"missing": 10}, 80), ["missing"])

    def test_reject_incomplete_inconsistent_and_malformed_profiles(self):
        row = "example/a/x.go:1.2,2.3 2 1"
        for rows in [(), ("bad",), (row, row.replace("2 1", "8 1")),
                     (row.replace(" 2 1", " 0 0"),), (row.replace("example/", "other/"),)]:
            with self.assertRaises(ValueError):
                profile(*rows)
        self.assertRaises(ValueError, profile, row, packages=("example/a", "example/b"))
        self.assertRaises(ValueError, measure, ["mode: unknown", row], "example", {"example/a"})


if __name__ == "__main__":
    unittest.main()
