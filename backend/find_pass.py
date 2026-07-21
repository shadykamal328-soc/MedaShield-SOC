import ast
import os

files_to_check = ['api.py', 'dashboard.py']

for filepath in files_to_check:
    if not os.path.exists(filepath):
        continue
    with open(filepath, 'r', encoding='utf-8') as f:
        source = f.read()
    
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        print(f"Syntax error in {filepath}: {e}")
        continue

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            # Check if the body contains only 'pass'
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                print(f"File: {filepath}, Line: {node.lineno}, Col: {node.col_offset}")
