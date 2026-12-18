"""native-mirror-installer-ctrl: put the installer into a native-mirror copy, keep it current, test it.

    native-mirror-installer-ctrl install <copy>            copy this checkout's extensions/ into <copy>/extensions/
    native-mirror-installer-ctrl update <copy> [--check]   the same from GitHub, keeping local edits unless --force
    native-mirror-installer-ctrl test                      the Java and C++ checks against tests/fixtures/

<copy> is a native-mirror copy (the folder holding __ctrl__/ and android/), version 1.4.0 or later. The installer's
files land in <copy>/extensions/android/ and <copy>/extensions/windows/, and <copy>/extensions/installer.lock.json
records what was put there, exactly like the parent kit's kit.lock.json: an update can tell a local edit from an
upstream change, and never removes a file it did not install.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "soshyant-joshaghani/Native-Mirror-Installer"
DEFAULT_REF = "master"
LOCK_NAME = "installer.lock.json"
NAME = "native-mirror-installer-ctrl"


class Stop(Exception):
    """A refusal with what to do about it."""


def echo(text: str = "") -> None:
    print(text, flush=True)


# --- what the installer owns in a copy --------------------------------------------------------------------


def digest(path: Path) -> str:
    """sha256, with CRLF read as LF for text, as the parent kit does: a Windows checkout and a tarball agree."""
    data = path.read_bytes()
    if b"\x00" not in data[:8192]:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def scan(extensions: Path) -> dict[str, str]:
    """{path relative to extensions/: sha256} for the installer's own files in a kit tree."""
    out: dict[str, str] = {}
    for item in sorted(extensions.rglob("*")):
        relative = item.relative_to(extensions).as_posix()
        if item.is_file() and "__pycache__" not in relative.split("/"):
            out[relative] = digest(item)
    return out


def check_copy(copy: Path) -> Path:
    copy = copy.resolve()
    if not (copy / "__ctrl__" / "lib").is_dir() or not (copy / "android").is_dir():
        raise Stop(f"{copy} is not a native-mirror copy (no __ctrl__/lib or android/ in it)")
    if not (copy / "__ctrl__" / "lib" / "extensions.py").is_file():
        raise Stop(
            f"{copy} holds a native-mirror older than 1.4.0, which has no extensions.\n"
            f"       Update it first:  {copy / '__ctrl__' / 'native-mirror-ctrl'} update"
        )
    return copy


def load_lock(copy: Path) -> dict:
    path = copy / "extensions" / LOCK_NAME
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}


def write_lock(copy: Path, source: str, ref: str, commit: str, files: dict[str, str]) -> None:
    payload = {
        "_comment": (
            f"Written by {NAME}. Which installer version this copy holds, and the hash of every file it put in "
            "extensions/: how the next update tells a local edit from an upstream change. Commit it."
        ),
        "repo": f"https://github.com/{REPO}",
        "source": source,
        "ref": ref,
        "commit": commit,
        "updated": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
    }
    (copy / "extensions" / LOCK_NAME).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def plan(upstream: dict[str, str], copy: Path, lock: dict) -> dict[str, list[str]]:
    target = copy / "extensions"
    installed: dict[str, str] = lock.get("files", {})
    out: dict[str, list[str]] = {"added": [], "updated": [], "unchanged": [], "edited": [], "removed": []}
    for relative, remote in upstream.items():
        path = target / relative
        local = digest(path) if path.is_file() else None
        if local is None:
            out["added"].append(relative)
        elif local == remote:
            out["unchanged"].append(relative)
        elif installed.get(relative) not in (None, local):
            out["edited"].append(relative)
        else:
            out["updated"].append(relative)
    for relative in sorted(installed):
        if relative not in upstream and (target / relative).is_file():
            out["removed"].append(relative)
    return out


def report(steps: dict[str, list[str]]) -> None:
    labels = {"added": "new", "updated": "updated", "removed": "removed upstream", "edited": "CHANGED HERE"}
    for key, label in labels.items():
        if steps[key]:
            echo(f"  {label} ({len(steps[key])})")
            for relative in steps[key]:
                echo(f"    extensions/{relative}")
    if not any(steps[key] for key in labels):
        echo("  already up to date")


def apply(source_extensions: Path, copy: Path, steps: dict[str, list[str]], force: bool) -> None:
    target = copy / "extensions"
    for relative in steps["added"] + steps["updated"] + (steps["edited"] if force else []):
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_extensions / relative, target / relative)
    for relative in steps["removed"]:
        (target / relative).unlink(missing_ok=True)
        parent = (target / relative).parent
        while parent != target and parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()
            parent = parent.parent


def sync(source_extensions: Path, copy: Path, *, source: str, ref: str, commit: str, check: bool, force: bool) -> int:
    lock = load_lock(copy)
    upstream = scan(source_extensions)
    steps = plan(upstream, copy, lock)
    report(steps)
    if steps["edited"] and not force:
        raise Stop(
            f"{len(steps['edited'])} installer file(s) were changed in this copy; an update would overwrite them.\n"
            f"       Keep them and skip, or take the kit's and lose yours: add --force"
        )
    if check:
        echo("")
        echo("  nothing written")
        return 0
    apply(source_extensions, copy, steps, force)
    write_lock(copy, source, ref, commit, upstream)
    echo("")
    echo(f"  installer {ref} @ {commit[:7] or '?'} in {copy / 'extensions'}")
    echo("")
    echo("  Next, in the copy:")
    echo("    - an \"installer\" block in __ctrl__/static/app.json, or in a store's \"app\" (see this kit's README)")
    echo("    - \"extensions\": true on the stores.json entries that should carry it")
    echo("")
    return 0


# --- the commands -----------------------------------------------------------------------------------------


def git_commit() -> str:
    try:
        done = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
        return done.stdout.strip() if done.returncode == 0 else ""
    except OSError:
        return ""


def cmd_install(args: argparse.Namespace) -> int:
    copy = check_copy(Path(args.copy))
    echo("")
    echo(f"  installing from this checkout ({ROOT}) into {copy}")
    echo("")
    return sync(ROOT / "extensions", copy, source="local", ref="local", commit=git_commit(),
                check=args.check, force=args.force)


def download(ref: str, into: Path) -> Path:
    archive = into / "installer.tar.gz"
    last: Exception | None = None
    for kind in ("heads", "tags"):
        url = f"https://codeload.github.com/{REPO}/tar.gz/refs/{kind}/{ref}"
        request = urllib.request.Request(url, headers={"User-Agent": NAME})
        try:
            with urllib.request.urlopen(request, timeout=120) as response, archive.open("wb") as out:
                shutil.copyfileobj(response, out)
            break
        except urllib.error.HTTPError as err:
            last = err
            if err.code != 404:
                raise Stop(f"could not download {url}: {err}") from None
        except (urllib.error.URLError, OSError) as err:
            raise Stop(f"could not reach GitHub ({err}). The kit lives at https://github.com/{REPO}") from None
    else:
        raise Stop(f"no branch or tag {ref!r} in {REPO} ({last})")
    unpacked = into / "unpacked"
    unpacked.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(unpacked, filter="data")
    roots = [item for item in unpacked.iterdir() if item.is_dir()]
    if len(roots) != 1 or not (roots[0] / "extensions").is_dir():
        raise Stop("unexpected archive layout")
    return roots[0]


def resolve(ref: str) -> str:
    request = urllib.request.Request(f"https://api.github.com/repos/{REPO}/commits/{ref}", headers={"User-Agent": NAME})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8")).get("sha", "")
    except (urllib.error.URLError, OSError, ValueError):
        return ""


def cmd_update(args: argparse.Namespace) -> int:
    copy = check_copy(Path(args.copy))
    lock = load_lock(copy)
    ref = args.ref or (lock.get("ref") if lock.get("ref") not in (None, "local") else None) or DEFAULT_REF
    echo("")
    echo(f"  {copy}: installer {lock.get('ref', 'not installed')} @ {(lock.get('commit') or '?')[:7]}")
    echo(f"  upstream: https://github.com/{REPO} ({ref})")
    echo("")
    commit = resolve(ref)
    with tempfile.TemporaryDirectory(prefix="native-mirror-installer-") as workspace:
        tree = download(ref, Path(workspace))
        return sync(tree / "extensions", copy, source="github", ref=ref, commit=commit, check=args.check,
                    force=args.force)


# --- test -------------------------------------------------------------------------------------------------


def find_javac() -> Path | None:
    names = ("javac.exe", "javac") if os.name == "nt" else ("javac",)
    homes = [os.environ.get("JAVA_HOME", "")]
    if os.name == "nt":
        homes += [
            str(Path.home() / "Android" / "jdk-17"),
            r"C:\Program Files\Android\Android Studio\jbr",
        ]
    for home in filter(None, homes):
        for name in names:
            if (Path(home) / "bin" / name).is_file():
                return Path(home) / "bin" / name
    found = shutil.which("javac")
    return Path(found) if found else None


def vcvars() -> Path | None:
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.is_file():
        return None
    done = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath"],
        capture_output=True, text=True, check=False,
    )
    first = done.stdout.strip().splitlines()[0] if done.stdout.strip() else ""
    script = Path(first) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat" if first else None
    return script if script and script.is_file() else None


def cmd_test(args: argparse.Namespace) -> int:
    fixtures = ROOT / "tests" / "fixtures"
    failed = []
    with tempfile.TemporaryDirectory(prefix="native-mirror-installer-test-") as workspace:
        out = Path(workspace)

        javac = find_javac()
        if javac is None:
            echo("java: skipped, no JDK (set JAVA_HOME)")
            failed.append("java (no JDK)")
        else:
            java = javac.with_name("java.exe" if javac.suffix == ".exe" else "java")
            package = ROOT / "extensions" / "android" / "java" / "app" / "nativemirror" / "installer"
            sources = [package / name for name in ("Ed25519.java", "Descriptor.java", "Hex.java")]
            compiled = subprocess.run(
                [str(javac), "-d", str(out / "java"), *map(str, sources), str(ROOT / "tests" / "java" / "InstallerTest.java")],
                check=False,
            )
            ran = compiled.returncode == 0 and subprocess.run(
                [str(java), "-cp", str(out / "java"), "InstallerTest", str(fixtures)], check=False
            ).returncode == 0
            if not ran:
                failed.append("java")

        if os.name != "nt":
            echo("c++: skipped, the Windows code builds with MSVC on Windows")
        else:
            script = vcvars()
            if script is None:
                echo("c++: skipped, no MSVC (Visual Studio's C++ build tools)")
                failed.append("c++ (no MSVC)")
            else:
                windows = ROOT / "extensions" / "windows" / "installer"
                command = (
                    f'call "{script}" >nul 2>&1 && cl /nologo /std:c++17 /EHsc /W4 /O2 /utf-8 /I"{windows}" '
                    f'"{ROOT / "tests" / "cpp" / "installer_test.cpp"}" "{windows / "installer_core.cpp"}" '
                    f'/Fo"{out}\\\\" /Fe"{out / "installer_test.exe"}" bcrypt.lib >"{out / "cl.log"}"'
                )
                built = subprocess.run(command, shell=True, check=False).returncode == 0
                if not built:
                    echo((out / "cl.log").read_text(errors="replace"))
                ran = built and subprocess.run([str(out / "installer_test.exe"), str(fixtures)], check=False).returncode == 0
                if not ran:
                    failed.append("c++")
    echo("")
    if failed:
        echo(f"  FAILED: {', '.join(failed)}")
        return 1
    echo("  both sides agree with the shared vector and every case")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog=NAME, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, func, text in (
        ("install", cmd_install, "copy this checkout's installer into a copy's extensions/"),
        ("update", cmd_update, "refresh a copy's installer from GitHub"),
    ):
        command = sub.add_parser(name, help=text)
        command.add_argument("copy", help="the native-mirror copy (the folder holding __ctrl__/)")
        command.add_argument("--check", action="store_true", help="report what would change and write nothing")
        command.add_argument("--force", action="store_true", help="overwrite installer files changed in the copy")
        if name == "update":
            command.add_argument("--ref", help="branch or tag (default: the lock's, else master)")
        command.set_defaults(func=func)
    sub.add_parser("test", help="run the Java and C++ checks").set_defaults(func=cmd_test)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Stop as stop:
        echo(f"Error: {stop}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
