"""Inspect this lab's Linux image and compare the two CycloneDX inventories."""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
from urllib.parse import parse_qsl

OUT = Path(__file__).resolve().parent / "out"
JINJA = "pkg:pypi/jinja2@3.1.6"
MARKUP = "pkg:pypi/markupsafe@3.0.4"
WRITER = "pkg:pypi/tomli-w@1.2.0"


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(name):
    return json.loads((OUT / name).read_bytes())


def package_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def inspect_archive():
    # Narrowly scoped to this image. Read files in memory, never extract layers.
    archive = OUT / "orders.tar"
    check(sha(archive.read_bytes()) == (OUT / "archive.sha256").read_text().split()[0], "Archive changed")
    meta = read("build.json")
    vendor = "usr/local/lib/python3.14/site-packages/pip/_vendor/"
    status = "var/lib/dpkg/status"
    tracked = {}
    paths = {}
    with tarfile.open(archive) as image:
        manifest, = json.load(image.extractfile("manifest.json"))
        cfg = image.extractfile(manifest["Config"]).read()
        check("sha256:" + sha(cfg) == meta["containerimage.config.digest"], "Wrong image")
        config = json.loads(cfg)
        check((config["os"], config["architecture"]) == ("linux", "amd64"), "Wrong platform")
        ids = config["rootfs"]["diff_ids"]
        check(len(ids) == len(manifest["Layers"]), "Unexpected layer count")
        for diff_id, layer in zip(ids, manifest["Layers"]):
            data = image.extractfile(layer).read()
            with tarfile.open(fileobj=io.BytesIO(data)) as fs:
                for m in fs:
                    name = m.name.removeprefix("./")
                    if not m.isfile():
                        continue
                    if name.startswith(("app/", "usr/local/lib/python3.14/site-packages/", "var/lib/dpkg/")):
                        check("/.wh." not in name, "Whiteout in tracked paths, inspect a merged rootfs")
                    paths[name] = diff_id
                    if name in (vendor + "vendor.txt", status, "app/order.toml") or name.endswith(".dist-info/METADATA"):
                        tracked[name] = fs.extractfile(m).read().decode(errors="replace")
    check(tracked["app/order.toml"].strip() == "order = 42", "Wrong order")
    check(not any(re.search(r"/(roman[/-]|roman\.py$)", p) for p in paths), "Build-only package in image")
    vendor_text = tracked[vendor + "vendor.txt"]
    (OUT / "vendor.txt").write_text(vendor_text)
    vendored = {"pkg:pypi/" + package_name(n) + "@" + v
                for n, v in re.findall(r"^\s*([\w.-]+)==([^\s]+)", vendor_text, flags=re.M)}
    origin = paths[vendor + "tomli_w/_writer.py"]
    check(paths[vendor + "vendor.txt"] == origin and WRITER in vendored, "Vendor evidence missing")
    jinja = tracked["app/vendor/jinja2-3.1.6.dist-info/METADATA"]
    check("Requires-Dist: MarkupSafe>=2.0" in jinja, "Jinja2 dependency changed")
    check("app/vendor/markupsafe-3.0.4.dist-info/METADATA" in tracked, "Missing MarkupSafe")
    installed = []
    for para in tracked[status].split("\n\n"):
        fields = dict(line.split(": ", 1) for line in para.splitlines() if ": " in line and not line.startswith(" "))
        if fields.get("Status") == "install ok installed":
            installed.append((fields["Package"], fields["Version"], fields["Architecture"]))
    check(installed, "Missing dpkg inventory")
    (OUT / "dpkg.json").write_text(json.dumps(sorted(installed), indent=2))
    print("Archive:", meta["containerimage.digest"][:23], " linux/amd64")
    print("From pip:", vendor + "tomli_w/_writer.py")
    print("From Jinja2:", next(line for line in jinja.splitlines() if line.startswith("Requires-Dist: MarkupSafe")))
    return set(installed), vendored, origin


def report(document):
    rows = document["components"]
    check(document["bomFormat"] == "CycloneDX" and not any(r.get("components") for r in rows),
          "This example expects flat CycloneDX components")
    purls = [r["purl"] for r in rows if r.get("purl")]
    py = {p for p in purls if p.startswith("pkg:pypi/")}
    deb = set()
    for r in rows:
        if r.get("purl", "").startswith("pkg:deb/debian/"):
            attrs = dict(parse_qsl(r["purl"].partition("?")[2]))
            # Both tools put the full Debian version including any epoch in version.
            deb.add((r["name"], r["version"], attrs["arch"]))
        if r.get("purl") in (JINJA, MARKUP):
            check(r["purl"] == f'pkg:pypi/{package_name(r["name"])}@{r["version"]}', "Version mismatch")
    check({JINJA, MARKUP} <= py, "Missing runtime package")
    check(not any(p.startswith("pkg:pypi/roman@") for p in py), "Build-only package reported")
    refs = {r["bom-ref"]: r.get("purl") for r in rows}
    check(len(refs) == len(rows), "Duplicate bom-ref")
    nodes = [d for d in document.get("dependencies", []) if refs.get(d["ref"]) == JINJA]
    check(len(nodes) <= 1, "Ambiguous Jinja2 node")
    link = "unknown"
    if nodes:
        links = [refs[dest] for dest in nodes[0].get("dependsOn", [])]
        link = "present" if MARKUP in links else ("empty" if not links else "missing")
    return dict(components=len(rows), files=sum(c["type"] == "file" for c in rows),
                purls=sorted(purls), python=sorted(py), debian=sorted(deb), jinja_link=link,
                types=dict(Counter(r["type"] for r in rows)), spec=document["specVersion"])


def main():
    installed, vendor, layer = inspect_archive()
    results = {}
    for tool in ("syft", "trivy"):
        data = read(tool + ".json")
        result = report(data)
        check(set(result["debian"]) == installed, tool + " differs from dpkg")
        returned = report(read(tool + ".return.json"))
        check(result == returned, tool + " changed on import")
        result["bytes"] = (OUT / (tool + ".json")).stat().st_size
        results[tool] = result
    a, b = results.values()
    extra = set(b["python"]) - set(a["python"])
    check(extra == vendor and set(a["python"]) <= set(b["python"]), "Review differences with pip vendor.txt")
    check(WRITER in extra, "Expected vendored writer")
    item, = [c for c in read("trivy.json")["components"] if c.get("purl") == WRITER]
    props = {k["name"]: k["value"] for k in item["properties"]}
    check(props["aquasecurity:trivy:LayerDiffID"] == layer, "Wrong layer for tomli-w")
    common = len(set(a["purls"]) & set(b["purls"]))
    print()
    print(f'{"Measure":<34}{"Syft":>12}{"Trivy":>12}')
    print("-" * 58)
    for label, key in [("CycloneDX", "spec"), ("Components", "components"), ("File entries", "files"),
                       ("Debian packages", "debian"), ("PyPI packages", "python"),
                       ("Jinja2 -> MarkupSafe", "jinja_link"), ("JSON bytes", "bytes")]:
        def cell(x):
            return len(x) if isinstance(x, list) else x
        print(f"{label:<34}{cell(a[key]):>12}{cell(b[key]):>12}")
    print()
    print("Exact package URLs in common:", common)
    print("Both match dpkg name/version/arch:", len(installed))
    print("Trivy-only PyPI entries matched in pip/vendor list:", len(extra))
    print("Build-only roman absent from both. Import checks passed.")
    results.update(shared_purls=common, pip_vendor_extra=sorted(extra), writer_diff_id=layer,
                   manifest=read("build.json")["containerimage.digest"])
    (OUT / "summary.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
