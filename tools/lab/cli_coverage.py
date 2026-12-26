"""Measure the built executable separately from Go tests. Compare identical spans only."""
from itertools import chain
import json
import os
from pathlib import Path
import re
import sys

from coverage import BLOCK, measure


def load(path):
    header, *lines = path.read_text().splitlines()
    if header != "mode: set":
        raise ValueError("Expected a set profile")
    return lines


def spans(lines):
    result = set()
    for line in lines:
        row = BLOCK.fullmatch(line)
        if not row:
            raise ValueError("Malformed cover block")
        result.add(row.groups()[:3])
    return result


def compare(unit, cli, module, expected):
    if spans(unit) != spans(cli):
        raise ValueError("Unit tests and CLI did not instrument the same spans")
    def profile(rows):
        return measure(chain(["mode: set"], rows), module, expected)
    tests, binary, combined = profile(unit), profile(cli), profile(chain(unit, cli))
    entry, size = binary["packages"]["cmd/fencectl"]
    if entry != size or not entry:
        raise ValueError("CLI entry point did not run")
    return {"unit": tests, "executable": binary, "union": combined}


def main(directory, module):
    packages = set((directory / "packages.txt").read_text().splitlines())
    report = compare(load(directory / "cover.out"), load(directory / "cli.out"), module, packages)
    summary = ["## Executable coverage on Linux", "",
               "| Run | Covered | Total | Missed | Coverage |",
               "| --- | ---: | ---: | ---: | ---: |"]
    for kind, profile in report.items():
        covered, total = profile["total"]
        if kind == "executable":
            functions = (directory / "cli-functions.txt").read_text()
            match = re.search(r"^total:\s+\(statements\)\s+(\d+(?:\.\d+)?)%\s*\Z", functions, re.M)
            if not match or abs(100 * covered / total - float(match.group(1))) > 0.050001:
                raise ValueError("Executable profile disagrees with Go")
        summary.append(f"| {kind} | {covered} | {total} | {total-covered} | {100*covered/total:.2f}% |")
    extra = report["union"]["total"][0] - report["unit"]["total"][0]
    summary += ["", f"CLI runs exercised {extra} statements outside the Go tests. "
                "Only Go tests count toward the required minimum. The executable runs use "
                "disposable CLI fixtures and the bundled evaluation. Client sessions are separate."]
    md = "\n".join(summary) + "\n"
    print(md)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a") as fp:
            fp.write(md)
    (directory / "executable.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
