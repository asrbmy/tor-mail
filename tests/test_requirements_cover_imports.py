"""Every third-party package the application imports must be listed in requirements.in and in the hash-pinned lock.
(A package that only happens to be installed on the developer's machine breaks a clean install.)"""
import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# import name -> distribution name, where they differ
DIST = {"argon2": "argon2-cffi", "psycopg": "psycopg", "jose": "python-jose", "yaml": "pyyaml", "multipart": "python-multipart"}


def _imports(folder: str) -> set[str]:
    found = set()
    for path in (ROOT / folder).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                found |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                found.add(node.module.split(".")[0])
    return found


def _names(path: pathlib.Path) -> set[str]:
    out = set()
    for line in path.read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)", line.strip())
        if m and not line.startswith(("#", " ", "-")):
            out.add(m.group(1).lower().replace("_", "-"))
    return out


def test_third_party_imports_are_in_requirements_and_lock():
    local = {"app", "scripts", "migrations", "tests"}
    third = {n for n in _imports("app") | _imports("scripts") if n not in sys.stdlib_module_names and n not in local}
    wanted = {DIST.get(n, n).lower().replace("_", "-") for n in third}
    wanted -= {"anyio", "starlette"}          # installed by FastAPI (they stay in the lock)
    wanted |= {"uvicorn"}
    for name in ("requirements.in", "requirements.txt", "requirements.lock"):
        have = _names(ROOT / name)
        missing = sorted(w for w in wanted if w not in have)
        assert not missing, f"{name} does not list: {missing}"
