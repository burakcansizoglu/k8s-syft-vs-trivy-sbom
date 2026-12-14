"""Print one local order receipt. No network or credentials required."""
import importlib.metadata as md
import importlib.util
import tomllib
from pathlib import Path

from jinja2 import Template

order = tomllib.loads(Path("order.toml").read_text())
receipt = Template("Order #{{ order }}").render(**order)
if receipt != "Order #42" or any(importlib.util.find_spec(n) for n in ("tomli_w", "roman")):
    raise RuntimeError("Unexpected order or build-only module in runtime")
for name in ("Jinja2", "MarkupSafe"):
    package = md.distribution(name)
    print(package.name, package.version, package.locate_file(""))
print("Required by Jinja2:", [r for r in md.requires("Jinja2") if r.lower().startswith("markupsafe")])
print(receipt, "| no top-level tomli_w or roman")
