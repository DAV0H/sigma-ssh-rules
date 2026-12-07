#!/usr/bin/env python3
"""Run the keyword-based Sigma rules against tests/sample_auth.log.

A tiny stand-in for a SIEM: it loads each rule in rules/linux_auth/, applies its
keywords (case-insensitive "contains", OR'ed together, which is how Sigma keyword
lists work) and checks the number of matching lines against what we expect.

    python3 tests/test_rules.py
"""

import sys
from pathlib import Path

import yaml  # pip install pyyaml (installed with sigma-cli)

ROOT = Path(__file__).resolve().parent.parent
LOG = (ROOT / "tests" / "sample_auth.log").read_text().splitlines()

# rule file -> number of lines in sample_auth.log it should match
EXPECTED = {
    "ssh_failed_password.yml": 5,
    "ssh_invalid_user.yml": 3,
    "ssh_root_login_success.yml": 1,
    "ssh_password_login_success.yml": 1,
    "linux_new_local_user.yml": 1,
    "linux_user_added_to_admin_group.yml": 1,
    "linux_sudo_auth_failure.yml": 1,
}

failed = 0
for path in sorted((ROOT / "rules" / "linux_auth").glob("*.yml")):
    rule = yaml.safe_load(path.read_text())
    keywords = [k.lower() for k in rule["detection"]["keywords"]]
    hits = [line for line in LOG if any(k in line.lower() for k in keywords)]
    want = EXPECTED.get(path.name)
    ok = want is not None and len(hits) == want
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {rule['level']:<6} {rule['title']:<45} {len(hits)} hit(s), expected {want}")
    for h in hits:
        print(f"        {h[:100]}")

print(f"\n{len(EXPECTED) - failed}/{len(EXPECTED)} rules passed")
sys.exit(1 if failed else 0)
