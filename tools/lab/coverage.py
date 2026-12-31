"""Count unique Go cover blocks, reconcile the Go total and enforce raw statement floors."""
from argparse import ArgumentParser
from collections import defaultdict
from pathlib import Path
import json
import os
import re
import sys

TOTAL_FLOOR = 94
FLOORS = {
    "adapters/pi": 100,
    "internal/agents": 93, "internal/ast": 95, "internal/audit": 92, "internal/cli": 93,
    "internal/clientfiles": 100, "internal/configlock": 92, "internal/diffgate": 95,
    "internal/fsutil": 70, "internal/hook": 98, "internal/mcpguard": 93,
    "internal/monitor": 98, "internal/policy": 95, "internal/probe": 80,
    "internal/redact": 95, "internal/redteam": 90, "internal/review": 90, "internal/sandbox": 85,
    "internal/sarif": 95, "internal/scanner": 94, "internal/secretbroker": 92,
    "internal/state": 95, "internal/strictjson": 95, "internal/supplychain": 95,
}
BLOCK = re.compile(r"(.+\.go):(\d+\.\d+,\d+\.\d+)\s+(\d+)\s+(\d+)")


def measure(lines, module, expected):
    """A package can occur in more than one test binary. Count a source span once."""
    lines = iter(lines)
    if next(lines, "").strip() not in {"mode: set", "mode: count", "mode: atomic"}:
        raise ValueError("Missing or unknown Go coverage mode")
    spans = {}
    for line in lines:
        match = BLOCK.fullmatch(line.strip())
        if not match:
            raise ValueError("Malformed profile line")
        source, coordinates, weight, hits = match.groups()
        if not source.startswith(module + "/") or source.rsplit("/", 1)[0] not in expected:
            raise ValueError("Profile contains an unexpected package")
        key = (source[len(module) + 1:], coordinates)
        size, covered = spans.get(key, (int(weight), False))
        if size != int(weight):
            raise ValueError("Inconsistent statement count for a repeated span")
        spans[key] = size, covered or int(hits) > 0

    packages, files = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])
    total = [0, 0]
    for (source, _), (size, covered) in spans.items():
        for row in (total, packages[source.rsplit("/", 1)[0]], files[source]):
            row[0] += size if covered else 0
            row[1] += size
    missing = expected - {module + "/" + name for name in packages}
    if missing:
        raise ValueError("Missing package coverage: " + ", ".join(sorted(missing)))
    if not total[1]:
        raise ValueError("Profile has no executable statements")
    return {"total": total, "packages": dict(packages), "files": dict(files)}


def check(report, go_total, floors=FLOORS, total_floor=TOTAL_FLOOR):
    covered, total = report["total"]
    if abs(100 * covered / total - go_total) > 0.050001:
        raise ValueError("Inconsistent with go tool cover -func")
    failed = []
    for name, floor in {"total": total_floor, **floors}.items():
        row = report["total"] if name == "total" else report["packages"].get(name)
        if row is None or not row[1] or 100 * row[0] < floor * row[1]:
            failed.append(name)
    return failed


def thresholds(target):
    # Other backends compile a different set of files. Never add their hits
    # to the Linux profile. The main job uses the default linux/amd64 gate.
    floors = dict(FLOORS)
    if target.startswith("darwin/"):
        floors["internal/sandbox"] = 92
    elif target.startswith("windows/"):
        floors["internal/sandbox"] = 89
    return floors, TOTAL_FLOOR


def summary(report):
    yield "## Go statement coverage on " + report.get("target", "linux/amd64")
    required = report.get("total_floor", TOTAL_FLOOR)
    floors = report.get("package_floors", FLOORS)
    yield ""
    yield "| Package | Covered | Total | Missed | Coverage | Required |"
    yield "| --- | ---: | ---: | ---: | ---: | ---: |"
    for name, (covered, total) in [("All", report["total"]), *sorted(report["packages"].items())]:
        minimum = required if name == "All" else floors.get(name)
        gate = f"{minimum}%" if minimum else "—"
        pct = f"{100 * covered / total:.2f}%" if total else "n/a"
        yield f"| `{name}` | {covered} | {total} | {total-covered} | {pct} | {gate} |"
    yield ""
    yield "### Most untested statements"
    yield ""
    files = sorted(report["files"].items(), key=lambda x: (x[1][0] - x[1][1], x[0]))
    for name, (covered, total) in files[:10]:
        if total > covered:
            yield f"- `{name}` has {total-covered} untested statements out of {total}."
    yield ""
    yield "All packages count toward the total. See the separate OS, package and real client runs for behavior outside this profile."


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("packages", type=Path, help="go list ./... output")
    parser.add_argument("functions", type=Path, help="go tool cover -func output")
    parser.add_argument("--module", required=True)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--target", choices=("linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"), default="linux/amd64")
    args = parser.parse_args()
    expected = set(args.packages.read_text().splitlines())
    with args.profile.open() as fp:
        report = measure(fp, args.module, expected)
    match = re.search(r"^total:\s+\(statements\)\s+(\d+(?:\.\d+)?)%\s*\Z",
                      args.functions.read_text(), re.M)
    if not match:
        raise ValueError("Missing Go coverage total")
    floors, minimum = thresholds(args.target)
    failed = check(report, float(match.group(1)), floors, minimum)
    report.update(target=args.target, total_floor=minimum, package_floors=floors, failures=failed)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    md = "\n".join(summary(report)) + "\n"
    print(md)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as fp:
            fp.write(md)
    if failed:
        sys.exit("Coverage below required minimum: " + ", ".join(failed))


if __name__ == "__main__":
    main()
