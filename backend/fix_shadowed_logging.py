"""
Production Stabilization Fix: Remove shadowed 'import logging' inside functions.

Root Cause:
  Python treats 'import logging' inside a function body as a local variable
  assignment. This makes ALL references to 'logging' in that function local.
  If any code path references 'logging' BEFORE the import executes (e.g., in
  the try block before the except), Python raises UnboundLocalError.

Fix:
  Remove all INDENTED 'import logging' lines. The module-level 'import logging'
  (already present at the top of both files) provides the correct binding.

Safety:
  - This is a purely mechanical removal of redundant imports
  - No logic, no behavior, no output is changed
  - The module-level 'import logging' remains untouched
"""
import os
import sys


def fix_shadowed_logging_imports(filepath):
    """Remove indented 'import logging' lines that shadow the module-level import."""
    with open(filepath, 'r', encoding='utf-8', newline='') as f:
        lines = f.readlines()

    new_lines = []
    removed_lines = []

    for i, line in enumerate(lines):
        stripped = line.strip()
        # Only remove lines that are:
        # 1. Exactly 'import logging' (nothing else on the line)
        # 2. Indented (starts with space or tab = inside a function/block)
        if stripped == 'import logging' and len(line) > len(stripped) and line[0] in (' ', '\t'):
            removed_lines.append(i + 1)  # 1-indexed
            continue
        new_lines.append(line)

    if removed_lines:
        with open(filepath, 'w', encoding='utf-8', newline='') as f:
            f.writelines(new_lines)
        print(f"[FIXED] {os.path.basename(filepath)}: removed {len(removed_lines)} shadowed 'import logging' at lines: {removed_lines}")
    else:
        print(f"[OK] {os.path.basename(filepath)}: no shadowed imports found")

    return removed_lines


if __name__ == '__main__':
    base = os.path.dirname(os.path.abspath(__file__))
    targets = [
        os.path.join(base, 'api.py'),
        os.path.join(base, 'dashboard.py'),
    ]
    total = 0
    for target in targets:
        if os.path.exists(target):
            removed = fix_shadowed_logging_imports(target)
            total += len(removed)
        else:
            print(f"[SKIP] {target}: file not found")

    if total > 0:
        print(f"\n[DONE] Total: {total} shadowed imports removed across {len(targets)} files.")
    else:
        print("\n[DONE] No changes needed.")
