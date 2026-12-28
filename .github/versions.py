"""Check plugin manifests and local Cargo.lock versions using Python 3.11+."""
import json
from pathlib import Path
import re
import tomllib

versions = {}


def record(path, value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?", value):
        raise SystemExit(f"Invalid version in {path}")
    versions[str(path)] = value


for pattern in ("manifest.json", "package.json", "plugin.json", "extensions/*/package.json"):
    for path in Path().glob(pattern):
        record(path, json.loads(path.read_text())["version"])
if Path("standalone.json").exists():
    record("standalone.json", json.loads(Path("standalone.json").read_text())["release"]["version"])
for pattern in ("plugin.yml", "provider/plugin.yml", "manifest.yml", "reservations.yml", "manifests/*/plugin.yml"):
    for path in Path().glob(pattern):
        values = re.findall(r"""^version:[ \t]*['"]?([^\s'"]+)['"]?[ \t]*(?:#.*)?$""", path.read_text(), re.M)
        if len(values) != 1:
            raise SystemExit(f"Expected a single top-level version in {path}")
        record(path, values[0])
for path in Path().glob("extensions/*/src/manifest.ts"):
    values = re.findall(r"""\bversion:\s*['"]([^'"]+)['"]""", path.read_text())
    if len(values) != 1:
        raise SystemExit(f"Expected one manifest version in {path}")
    record(path, values[0])

cargo = Path("Cargo.toml")
if cargo.exists():
    root = tomllib.loads(cargo.read_text())
    workspace = root.get("workspace", {})
    if "package" in workspace:
        record("workspace.package", workspace["package"]["version"])
    lock = Path("Cargo.lock")
    locked = tomllib.loads(lock.read_text())["package"] if lock.exists() else []
    for path in [cargo] + [Path(m, "Cargo.toml") for m in workspace.get("members", [])]:
        if path.is_absolute() or ".." in path.parts or path.is_symlink():
            raise SystemExit(f"Unexpected Cargo member {path}")
        pkg = tomllib.loads(path.read_text()).get("package")
        if not pkg:
            continue
        if pkg["version"] != {"workspace": True}:
            record(path, pkg["version"])
        if lock.exists():
            local = [p for p in locked if p["name"] == pkg["name"] and "source" not in p]
            if len(local) != 1:
                raise SystemExit(f"Missing or ambiguous local package {pkg['name']}")
            record("Cargo.lock:" + pkg["name"], local[0]["version"])

if len(set(versions.values())) != 1:
    raise SystemExit(f"Missing or conflicting plugin versions: {versions}")
print(next(iter(versions.values())))
