#!/usr/bin/env python3
"""Build/check native ECC CI artifacts; never install into the host."""
import argparse
import hashlib
import pathlib
import plistlib
import re
import shutil
import subprocess
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGE = "email-connectivity-checker"
DISPLAY = "Email Connectivity Checker"
BINS = ("ectool", "ecc-gui")
LINUX_FILES = (
    "usr/bin/ectool",
    "usr/bin/ecc-gui",
    f"usr/share/doc/{PACKAGE}/copyright",
    f"usr/share/applications/{PACKAGE}.desktop",
)
LINUX_ARCH = {"linux-x64": ("amd64", "x86_64"), "linux-arm64": ("arm64", "aarch64")}


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def same_tree(source, extracted, files):
    for name in files:
        if (extracted / name).read_bytes() != (source / name).read_bytes():
            raise ValueError(f"Package payload differs: {name}")


def digest(path):
    path.with_name(path.name + ".sha256").write_text(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n",
        encoding="ascii",
    )


def linux(binary_dir, out, platform, version, work):
    deb_arch, rpm_arch = LINUX_ARCH[platform]
    pkgroot = work / "deb"
    for p in LINUX_FILES:
        (pkgroot / p).parent.mkdir(parents=True, exist_ok=True)
    for name in BINS:
        shutil.copy2(binary_dir / name, pkgroot / "usr/bin" / name)
    shutil.copyfile(ROOT / "license.md", pkgroot / LINUX_FILES[2])
    (pkgroot / LINUX_FILES[3]).write_text(
        f"[Desktop Entry]\nType=Application\nName={DISPLAY}\n"
        "Exec=ecc-gui\nTerminal=false\nCategories=Network;Email;\n",
        encoding="utf-8",
    )
    (pkgroot / "DEBIAN").mkdir()
    (pkgroot / "DEBIAN/control").write_text(
        f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: {deb_arch}\n"
        "Section: net\nPriority: optional\nMaintainer: supermarsx\n"
        "Depends: libc6 (>= 2.39), libgcc-s1, libx11-6, libxcb1, libxkbcommon0, "
        "libxkbcommon-x11-0, libwayland-client0, libgl1, libegl1\n"
        f"Description: {DISPLAY} CLI and desktop app\n",
        encoding="utf-8",
    )
    deb = out / f"{PACKAGE}_{version}_{deb_arch}.deb"
    run("dpkg-deb", "--root-owner-group", "--build", pkgroot, deb)
    actual_arch = run("dpkg-deb", "-f", deb, "Architecture", capture_output=True, text=True)
    if actual_arch.stdout.strip() != deb_arch:
        raise ValueError("Unexpected DEB architecture")
    deb_unpack = work / "deb-extracted"
    run("dpkg-deb", "-x", deb, deb_unpack)
    same_tree(pkgroot, deb_unpack, LINUX_FILES)
    run(deb_unpack / "usr/bin/ectool", "--version")
    digest(deb)

    rpmroot = work / "rpm"
    for name in ("SOURCES", "RPMS", "SPECS", "BUILD", "BUILDROOT", "SRPMS"):
        (rpmroot / name).mkdir(parents=True, exist_ok=True)
    for index, name in enumerate(LINUX_FILES):
        shutil.copy2(pkgroot / name, rpmroot / "SOURCES" / f"payload{index}")
    spec = rpmroot / "SPECS/ecc.spec"
    # Preserve the already linked (and smoke tested) binaries byte-for-byte.
    spec.write_text(
        "%global _build_id_links none\n%global __os_install_post %{nil}\n"
        f"Name: {PACKAGE}\nVersion: {version}\nRelease: 1\nSummary: {DISPLAY}\n"
        "License: MIT\n"
        "Requires: libX11, libxcb, libxkbcommon, libxkbcommon-x11, libwayland-client, libglvnd-glx, libglvnd-egl\n"
        + "".join(f"Source{i}: payload{i}\n" for i in range(len(LINUX_FILES)))
        + f"\n%description\n{DISPLAY} CLI and desktop app.\n\n%install\n"
        + "".join(
            f'install -Dm{mode} "%{{SOURCE{i}}}" "%{{buildroot}}/{name}"\n'
            for i, (name, mode) in enumerate(zip(LINUX_FILES, ("755", "755", "644", "644")))
        )
        + "\n%files\n"
        + "".join(("%license " if i == 2 else "") + f"/{name}\n" for i, name in enumerate(LINUX_FILES)),
        encoding="utf-8",
    )
    run("rpmbuild", "-bb", "--define", f"_topdir {rpmroot}", "--target", rpm_arch, spec)
    built = rpmroot / "RPMS" / rpm_arch / f"{PACKAGE}-{version}-1.{rpm_arch}.rpm"
    rpm = out / built.name
    shutil.copy2(built, rpm)
    metadata = run("rpm", "-qp", "--qf", "%{ARCH}", rpm, capture_output=True, text=True)
    if metadata.stdout != rpm_arch:
        raise ValueError("Unexpected RPM architecture")
    rpm_unpack = work / "rpm-extracted"
    rpm_unpack.mkdir()
    with tempfile.TemporaryFile() as cpio:
        run("rpm2cpio", rpm, stdout=cpio)
        cpio.seek(0)
        run("cpio", "-id", "--no-absolute-filenames", cwd=rpm_unpack, stdin=cpio)
    same_tree(pkgroot, rpm_unpack, LINUX_FILES)
    run(rpm_unpack / "usr/bin/ectool", "--version")
    digest(rpm)


def macos(binary_dir, out, platform, version, work):
    stage = work / "image"
    mount = work / "mounted"
    contents = stage / f"{DISPLAY}.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    mount.mkdir()
    plist = {
        "CFBundleIdentifier": "com.github.supermarsx.ecc",
        "CFBundleName": DISPLAY,
        "CFBundleExecutable": "ecc-gui",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "NSHighResolutionCapable": True,
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    shutil.copy2(binary_dir / "ecc-gui", contents / "MacOS/ecc-gui")
    shutil.copy2(binary_dir / "ectool", stage / "ectool")
    shutil.copyfile(ROOT / "license.md", stage / "license.md")
    (stage / "Applications").symlink_to("/Applications", target_is_directory=True)
    dmg = out / f"{PACKAGE}-{version}-{platform}.dmg"
    run("hdiutil", "create", "-volname", DISPLAY, "-format", "UDZO", "-fs", "HFS+", "-srcfolder", stage, dmg)
    run("hdiutil", "verify", dmg)
    run("hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, dmg)
    try:
        same_tree(stage, mount, (
            "ectool", "license.md", f"{DISPLAY}.app/Contents/Info.plist",
            f"{DISPLAY}.app/Contents/MacOS/ecc-gui",
        ))
        run(mount / "ectool", "--version")
    finally:
        run("hdiutil", "detach", mount)
    digest(dmg)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=[*LINUX_ARCH, "macos-x64", "macos-arm64"])
    parser.add_argument("binaries", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Native artifact packaging requires a three-part numeric version")
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ecc-build-") as directory:
        package = linux if args.platform in LINUX_ARCH else macos
        package(args.binaries.resolve(), args.output.resolve(), args.platform, version, pathlib.Path(directory))


if __name__ == "__main__":
    main()
