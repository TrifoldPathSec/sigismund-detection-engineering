"""sigismund-detection-engineering: Sigma rules as code, compiled to Wazuh.

Author: @alex_mh (TrifoldPathSec)
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
EVENTS_DIR = REPO_ROOT / "tests" / "events"
DIST_DIR = REPO_ROOT / "dist"
# 101100-101189 for rules; 101190-101199 reserved for CI-only probe rules (ci/wazuh/)
WAZUH_RULE_ID_RANGE = range(101100, 101190)
