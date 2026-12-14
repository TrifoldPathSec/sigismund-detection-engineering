"""CLI:  python -m sigismund {validate,build,check}

  validate   lint rules (pySigma validators + house rules)
  build      write dist/wazuh/sigismund_rules.xml, dist/navigator/layer.json, docs/COVERAGE.md
  check      like build, but fail if the committed dist/ files are stale (used in CI)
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
    p.add_argument("command", choices=["validate", "build", "check"])
    args = p.parse_args(argv)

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
