import re
import os

def patch_file(filepath):
    if not os.path.exists(filepath):
        print(f"File not found: {filepath}")
        return

    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    new_lines = []
    i = 0
    modifications = 0
    while i < len(lines):
        line = lines[i]
        
        # Check if line contains `except: pass` or `except Exception: pass`
        match_single = re.match(r'^(\s*)except(?:\s+Exception)?(?:\s+as\s+\w+)?:?\s+pass\s*$', line)
        if match_single:
            indent = match_single.group(1)
            new_lines.append(f"{indent}except Exception as _e:\n")
            new_lines.append(f"{indent}    import logging\n")
            new_lines.append(f"{indent}    logging.error(f\"[SYSTEM_HARDENING] Suppressed exception: {{_e}}\", exc_info=True)\n")
            modifications += 1
            i += 1
            continue

        match_except = re.match(r'^(\s*)except(?:\s+Exception)?(?:\s+as\s+\w+)?:\s*(#.*)?$', line)
        if match_except:
            indent = match_except.group(1)
            # Look ahead for pass
            j = i + 1
            is_empty = True
            comments = []
            pass_line_idx = -1
            
            while j < len(lines):
                next_line = lines[j]
                if next_line.strip() == '':
                    comments.append(next_line)
                    j += 1
                    continue
                elif next_line.strip().startswith('#'):
                    comments.append(next_line)
                    j += 1
                    continue
                elif next_line.strip() == 'pass':
                    pass_line_idx = j
                    break
                else:
                    is_empty = False
                    break
            
            if is_empty and pass_line_idx != -1:
                # Replace the except line and the pass line
                new_except_line = re.sub(r'except(?:\s+Exception)?(?:\s+as\s+\w+)?:', 'except Exception as _e:', line)
                new_lines.append(new_except_line)
                for c in comments:
                    new_lines.append(c)
                
                pass_indent = re.match(r'^(\s*)pass', lines[pass_line_idx]).group(1)
                new_lines.append(f"{pass_indent}import logging\n")
                new_lines.append(f"{pass_indent}logging.error(f\"[SYSTEM_HARDENING] Suppressed exception: {{_e}}\", exc_info=True)\n")
                
                modifications += 1
                i = pass_line_idx + 1
                continue
                
        new_lines.append(line)
        i += 1

    if modifications > 0:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.writelines(new_lines)
        print(f"Patched {modifications} instances in {filepath}")
    else:
        print(f"No instances found in {filepath}")

patch_file('api.py')
patch_file('dashboard.py')
