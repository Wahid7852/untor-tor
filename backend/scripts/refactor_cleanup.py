import os
import argparse
import ast
from pathlib import Path

class UsageCollector(ast.NodeVisitor):

    def __init__(self):
        self.used = set()

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            self.used.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        if isinstance(node.value, ast.Name):
            self.used.add(node.value.id)
        self.generic_visit(node)

def strip_docstring_from_body(body):
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        return body[1:]
    return body

def remove_string_exprs(body):
    new_body = []
    for node in body:
        if isinstance(node, ast.Expr) and isinstance(getattr(node, 'value', None), ast.Constant) and isinstance(node.value.value, str):
            continue
        new_body.append(node)
    return new_body

def clean_imports(tree, used_names):
    new_body = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            kept_aliases = []
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                if name in used_names:
                    kept_aliases.append(alias)
            if kept_aliases:
                node.names = kept_aliases
                new_body.append(node)
        elif isinstance(node, ast.ImportFrom):
            if node.module == '__future__':
                new_body.append(node)
                continue
            kept_aliases = []
            for alias in node.names:
                name = alias.asname or alias.name
                if name in used_names:
                    kept_aliases.append(alias)
            if kept_aliases:
                node.names = kept_aliases
                new_body.append(node)
        else:
            new_body.append(node)
    tree.body = new_body
    return tree

def process_file(path: Path) -> bool:
    try:
        src = path.read_text(encoding='utf-8')
    except Exception:
        return False
    try:
        tree = ast.parse(src)
    except Exception:
        return False
    tree.body = strip_docstring_from_body(tree.body)
    tree.body = remove_string_exprs(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef) or isinstance(node, ast.ClassDef):
            node.body = strip_docstring_from_body(node.body)
            node.body = remove_string_exprs(node.body)
    usage = UsageCollector()
    usage.visit(tree)
    tree = clean_imports(tree, usage.used)
    try:
        new_src = ast.unparse(tree)
    except Exception:
        return False
    if new_src != src:
        path.write_text(new_src + ('\n' if not new_src.endswith('\n') else ''), encoding='utf-8')
        return True
    return False

def walk_and_process(root: Path) -> int:
    changed = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if any((seg in dirpath for seg in (os.sep + 'venv', os.sep + '.venv', os.sep + '__pycache__'))):
            continue
        for fn in filenames:
            if fn.endswith('.py'):
                p = Path(dirpath) / fn
                if process_file(p):
                    changed += 1
    return changed

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--path', default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    root = Path(args.path)
    if not args.apply:
        print(str(root))
        return
    changed = walk_and_process(root)
    print(str(changed))
if __name__ == '__main__':
    main()
