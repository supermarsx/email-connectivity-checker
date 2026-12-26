"""Allocate versions and verify exact ECC release payloads."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

BASE = "d6af35040fc44d7e33c8f0a284c748b84a2d7d92"
NAME = "email-connectivity-checker"


def allocate(history, base=BASE):
    years = []
    for line in history:
        oid, stamp = line.split()
        if oid == base:
            break
        years.append(datetime.fromtimestamp(int(stamp), timezone.utc).year)
    else:
        raise ValueError("Version baseline is absent from first-parent history")
    if not years or years[0] != max(years) or not 2010 <= years[0] <= 2099:
        raise ValueError("Invalid or regressing release year")
    sequence = years.count(years[0])
    if sequence > 65535:
        raise ValueError("Version exceeds MSI numeric limits")
    return f"0.{years[0] % 100:02d}.{sequence}"


def version_ok(version):
    if not re.fullmatch(r"0\.[1-9]\d\.[1-9]\d*", version) or int(version.split(".")[-1]) > 65535:
        raise ValueError("Expected 0.YY.N within MSI numeric limits")


def stamp(root, version):
    version_ok(version)
    manifest = root / "Cargo.toml"
    lock = root / "Cargo.lock"
    m, l = manifest.read_bytes(), lock.read_bytes()
    package = tomllib.loads(m.decode())["package"]
    if package["name"] != NAME:
        raise ValueError("Unexpected root package")
    local = [p for p in tomllib.loads(l.decode())["package"] if "source" not in p and p["name"] == NAME]
    if len(local) != 1 or local[0]["version"] != package["version"]:
        raise ValueError("Root package and lock do not match")
    old = re.escape(package["version"].encode())
    pat_m = rb'(\[package\]\r?\n(?:(?!\[)[^\r\n]*\r?\n)*?version\s*=\s*")' + old + rb'(")'
    pat_l = rb'(\[\[package\]\]\r?\nname = "email-connectivity-checker"\r?\nversion = ")' + old + rb'(")'
    new_m, a = re.subn(pat_m, lambda x: x[1] + version.encode() + x[2], m)
    new_l, b = re.subn(pat_l, lambda x: x[1] + version.encode() + x[2], l)
    if (a, b) != (1, 1):
        raise ValueError("Unexpected version stanza")
    manifest.write_bytes(new_m)
    lock.write_bytes(new_l)


def inventory(version):
    version_ok(version)
    groups = {}
    for arch, deb, rpm in [("x64", "amd64", "x86_64"), ("arm64", "arm64", "aarch64")]:
        linux, mac, win = (f"{os}-{arch}" for os in ["linux", "macos", "windows"])
        groups[f"ecc-{linux}"] = {f"ecc-{version}-{linux}.tar.gz", f"{NAME}_{version}_{deb}.deb",
                                    f"{NAME}-{version}-1.{rpm}.rpm"}
        groups[f"ecc-{mac}"] = {f"ecc-{version}-{mac}.tar.gz", f"{NAME}-{version}-{mac}.dmg"}
        prefix = f"ecc-{version}-{win}"
        groups[f"ecc-{win}"] = {prefix + ext for ext in (".zip", ".msi", "-setup.exe")}
    return groups


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(version, packages, output):
    groups = inventory(version)
    if {p.name for p in packages.iterdir()} != set(groups):
        raise ValueError("Missing or unexpected runner groups")
    pairs = []
    for group, names in groups.items():
        directory = packages / group
        wanted = names | {n + ".sha256" for n in names}
        if directory.is_symlink() or {p.name for p in directory.iterdir()} != wanted:
            raise ValueError(f"Unexpected payload inventory for {group}")
        for name in sorted(names):
            artifact = directory / name
            sidecar = directory / (name + ".sha256")
            if any(not p.is_file() or p.is_symlink() or not p.stat().st_size for p in (artifact, sidecar)):
                raise ValueError(f"Missing or invalid package bytes: {name}")
            check = digest(artifact)
            if sidecar.read_text(encoding="ascii").strip() != f"{check}  {name}":
                raise ValueError(f"Bad runner checksum: {name}")
            pairs.append((artifact, check))
    output.mkdir()
    with (output / "SHA256SUMS.txt").open("x", encoding="ascii", newline="\n") as sums:
        for artifact, check in sorted(pairs, key=lambda x: x[0].name):
            shutil.copyfile(artifact, output / artifact.name)
            sums.write(f"{check}  {artifact.name}\n")


def check_draft(sha, folder, receipt):
    release = json.loads(receipt.read_text(encoding="utf-8"))
    local = {p.name: (p.stat().st_size, "sha256:" + digest(p)) for p in folder.iterdir()}
    published = {p["name"]: (p["size"], p.get("digest")) for p in release["assets"]}
    if (not release["draft"] or release["prerelease"] or release["target_commitish"] != sha
            or len(release["assets"]) != len(local) or published != local):
        raise ValueError("Draft target or uploaded files do not match the verified payload")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    subs.add_parser("plan").add_argument("sha")
    subs.add_parser("stamp").add_argument("version")
    create = subs.add_parser("stage")
    create.add_argument("version")
    create.add_argument("packages", type=Path)
    create.add_argument("output", type=Path)
    check = subs.add_parser("check-draft")
    check.add_argument("sha")
    check.add_argument("folder", type=Path)
    check.add_argument("receipt", type=Path)
    args = parser.parse_args()
    if args.action == "plan":
        if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
            parser.error("Expected exact commit SHA")
        log = subprocess.check_output(
            ["git", "log", "--first-parent", "--format=%H %ct", args.sha], text=True,
        )
        print(allocate(log.splitlines()))
    elif args.action == "stamp":
        stamp(Path("."), args.version)
    elif args.action == "stage":
        stage(args.version, args.packages, args.output)
    else:
        check_draft(args.sha, args.folder, args.receipt)


if __name__ == "__main__":
    main()
