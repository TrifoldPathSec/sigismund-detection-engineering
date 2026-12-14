"""CLI:  python -m sigismund COMMAND

  validate                     lint rules (pySigma validators + house rules)
  build                        write dist/wazuh/sigismund_rules.xml, the Navigator layer
                               and docs/COVERAGE.md
  check                        like build, but fail if the committed files are stale (CI)
  logtest-export CASES         raw-log test cases for wazuh-logtest (phase 3, CI)
  logtest-report CASES RESULTS compare wazuh-logtest results with expectations + simulator
"""

from __future__ import annotations

import argparse
import sys

from sigismund import DIST_DIR, REPO_ROOT
from sigismund.coverage import markdown_table, navigator_layer
from sigismund.loader import load_rules
from sigismund.validate import validate
from sigismund.wazuh import convert_all

OUTPUTS = {
    DIST_DIR / "wazuh" / "sigismund_rules.xml": convert_all,
    DIST_DIR / "navigator" / "sigismund_layer.json": navigator_layer,
    REPO_ROOT / "docs" / "COVERAGE.md": markdown_table,
}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sigismund")
    p.add_argument("command", choices=["validate", "build", "check", "logtest-export", "logtest-report"])
    p.add_argument("paths", nargs="*")
    args = p.parse_args(argv)

    if args.command.startswith("logtest-"):
        from pathlib import Path

        from sigismund import logtest
        if args.command == "logtest-export" and len(args.paths) == 1:
            return logtest.export(Path(args.paths[0]))
        if args.command == "logtest-report" and len(args.paths) == 2:
            return logtest.report(Path(args.paths[0]), Path(args.paths[1]))
        p.error("logtest-export CASES | logtest-report CASES RESULTS")

    rules = load_rules()
    issues = validate(rules)
    if issues:
        print(f"{len(issues)} issue(s):")
        for i in issues:
            print(f"  - {i}")
        return 1
    print(f"validate: {len(rules)} rules OK")
    if args.command == "validate":
        return 0

    stale = []
    for path, render in OUTPUTS.items():
        content = render(rules)
        rel = path.relative_to(REPO_ROOT)
        if args.command == "check":
            if not path.exists() or path.read_text() != content:
                stale.append(str(rel))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            print(f"wrote {rel}")
    if stale:
        print("stale generated files (run `python -m sigismund build` and commit):")
        for s in stale:
            print(f"  - {s}")
        return 1
    if args.command == "check":
        print("check: generated files are up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
