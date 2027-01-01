"""Build local Windows packages. No installation, signing or publishing."""
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["package"]["version"]
NAME = f"AskWall_V{VERSION}"
OUT = ROOT / "发布"
ARTIFACTS = ("AskWall.exe", f"{NAME}.zip", f"{NAME}.tar.gz", f"{NAME}.sha256")
RELEASE_FILE = re.compile(r"AskWall_V[0-9]+\.[0-9]+\.[0-9]+\.(?:exe|zip|tar\.gz|sha256)")
NOTICES = ["LICENSE", "NOTICE", "assets/icons/README.md"]
GUIDES = {"README.md": "docs/guide.md", "README.zh-CN.md": "docs/guide.zh-CN.md"}


def build():
    env = os.environ.copy()
    if not env.get("CARGO_ENCODED_RUSTFLAGS") and not env.get("RUSTFLAGS"):
        # Keep the project's MSVC static CRT when adding flags to the build process.
        host = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
        flags = ["-Cstrip=symbols", f"--remap-path-prefix={Path.home()}=home",
                 f"--remap-path-prefix={ROOT}=AskWall"]
        if "host: x86_64-pc-windows-msvc" in host:
            flags.append("-Ctarget-feature=+crt-static")
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    target = Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked", "--bin", "AskWall",
                    "--target-dir", target], cwd=ROOT, env=env, check=True)
    data = (ROOT / target / "release" / "AskWall.exe").read_bytes()
    if data[:2] != b"MZ" or f"{VERSION}\0".encode("utf-16-le") not in data:
        raise ValueError("Missing Windows executable or unexpected version")
    for folder in (Path.home(), ROOT):
        for name in (str(folder), folder.as_posix()):
            if any(name.encode(enc).lower() in data.lower() for enc in ("utf-8", "utf-16-le")):
                raise ValueError("Local build path found. Check Rust path remapping.")
    return data


def sources():
    names = set(NOTICES + [*GUIDES, *GUIDES.values(), ".gitignore", ".cargo/config.toml", "Cargo.toml", "Cargo.lock",
                           "build.rs", "package.py", "tests/test_package.py", "assets/amwall.rc", "assets/manifest.xml",
                           "assets/profile_internal.xml"])
    for view in ("apps", "prompt", "notifications"):
        for language in ("en", "zh-CN"):
            for theme in ("light", "dark"):
                names.add(f"docs/screenshots/{view}-{language}-{theme}.png")
    for pattern in ["src/**/*.rs", "tests/**/*.rs", "examples/**/*.rs",
                    "assets/icons/askwall/*.png", "assets/icons/askwall/*.ico",
                    "assets/icons/askwall/*.svg", "assets/icons/askwall/render.cjs", "locales/*.toml"]:
        names.update(p.relative_to(ROOT).as_posix() for p in ROOT.glob(pattern))
    for name in sorted(names):
        path = ROOT / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"Missing or linked source file: {name}")
        yield f"AskWall/{name}", path.read_bytes()


def prepare(stage):
    exe, portable_zip, source_tar, sums = (stage / name for name in ARTIFACTS)
    binary = build()
    files = dict(sources())
    portable = {f"AskWall/{n}": files[f"AskWall/{n}"] for n in NOTICES}
    # The portable ZIP carries the offline guides without the GitHub image gallery.
    portable.update({f"AskWall/{name}": files[f"AskWall/{guide}"] for name, guide in GUIDES.items()})
    portable.update({f"AskWall/{exe.name}": binary, "AskWall/AskWall.ini": b""})

    exe.write_bytes(binary)
    with ZipFile(portable_zip, "x", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in portable.items():
            archive.writestr(name, data)
    with tarfile.open(source_tar, "x:gz") as archive:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))

    with ZipFile(portable_zip) as archive:
        if archive.testzip() or {n: archive.read(n) for n in archive.namelist()} != portable:
            raise ValueError("Portable verification failed")
    with tarfile.open(source_tar) as archive:
        if {item.name: archive.extractfile(item).read() for item in archive} != files:
            raise ValueError("Source verification failed")
    if exe.read_bytes() != binary:
        raise ValueError("Executable verification failed")
    with sums.open("x", encoding="ascii", newline="\n") as out:
        for path in (exe, portable_zip, source_tar):
            print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep="  ", file=out)


def publish(stage):
    OUT.mkdir(exist_ok=True)
    if OUT.resolve() != OUT:
        raise ValueError(f"Linked release directory: {OUT}")
    previous = stage / "previous"
    previous.mkdir()
    obsolete = []
    for path in OUT.iterdir():
        if path.name not in ARTIFACTS and not RELEASE_FILE.fullmatch(path.name):
            continue
        if not path.is_file() or path.resolve() != path:
            raise ValueError(f"Unexpected package path: {path}")
        if path.name in ARTIFACTS:
            shutil.copy2(path, previous / path.name)
        else:
            obsolete.append(path)

    # A running Windows executable can block replacement. Publish the manifest last.
    changed = []
    try:
        for path in obsolete:
            path.replace(previous / path.name)
            changed.append(path.name)
        for name in ARTIFACTS:
            (stage / name).replace(OUT / name)
            changed.append(name)
    except OSError:
        for name in reversed(changed):
            saved = previous / name
            if saved.exists():
                saved.replace(OUT / name)
            else:
                (OUT / name).unlink()
        raise


def main():
    with TemporaryDirectory(dir=ROOT, prefix=".AskWall-") as scratch:
        stage = Path(scratch)
        prepare(stage)
        publish(stage)
    for name in ARTIFACTS:
        print((OUT / name).relative_to(ROOT))


if __name__ == "__main__":
    executable = OUT / ARTIFACTS[0]
    refresh_icon = os.name == "nt" and executable.is_file()
    main()
    if refresh_icon:
        # Explorer may still display the previous build's icon for this path.
        import ctypes
        notify = ctypes.WinDLL("shell32").SHChangeNotify
        notify.restype = None
        SHCNE_UPDATEITEM, SHCNF_PATHW = 0x2000, 0x0005
        notify(SHCNE_UPDATEITEM, SHCNF_PATHW, ctypes.c_wchar_p(str(executable)), None)
