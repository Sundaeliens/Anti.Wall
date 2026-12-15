# Build with: python -m PyInstaller --noconfirm antigravity_node_picker.spec
import runpy
import ssl
import os
import hashlib
import shutil
import subprocess
from pathlib import Path
from PyInstaller.config import CONF


entry = Path(SPECPATH) / "antigravity_node_picker.py"
core_source = Path(os.environ.get("ANTIWALL_CORE_DIR", entry.parent / "Antigravity便携版" / "core"))
core_files = ("mihomo.exe", "geosite.dat", "Country.mmdb")
for name in core_files:
    if not (core_source / name).is_file():
        raise FileNotFoundError(f"请将 ANTIWALL_CORE_DIR 指向含 {name} 的便携内核目录。")
brand = runpy.run_path(str(entry.with_name("antigravity_brand.py")))
# This Python distribution's ssl module loads this PEM next to ssl.py,
# including when urllib builds its default opener for a plain HTTP URL.
ssl.create_default_context()
ssl_data = Path(ssl.__file__).with_name("codex-rejected-cas.pem")
datas = [(str(ssl_data), ".")] if ssl_data.is_file() else []
datas.append((str(brand["ICON_PATH"]), "antigravity_assets"))
guard_build = Path(CONF["workpath"]) / "guard-build"
guard_build.mkdir(parents=True, exist_ok=True)
guard_exe = guard_build / "AntiWallGuard.exe"
compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64", "/optimize+",
                "/out:" + str(guard_exe), str(entry.with_name("AntiWallGuard.cs")),
                str(entry.with_name("AntiWallListeners.cs"))], check=True)
guard_hash = hashlib.sha256(guard_exe.read_bytes()).hexdigest()
core_hash = hashlib.sha256((core_source / "mihomo.exe").read_bytes()).hexdigest()
(guard_build / "antigravity_guard_digest.py").write_text(
    f"EXPECTED_SHA256 = {guard_hash!r}\nTUN_CORE_SHA256 = {core_hash!r}\n", encoding="ascii")
datas.append((str(guard_exe), "."))

a = Analysis([str(entry)], pathex=[str(guard_build)], binaries=[], datas=datas, hiddenimports=["antigravity_guard_digest"],
             hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=[], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name=brand["APP_NAME"], icon=str(brand["ICON_PATH"]),
          debug=False, strip=False, upx=False, console=False)
core_out = Path(CONF["distpath"]) / "core"
core_out.mkdir(parents=True, exist_ok=True)
if core_out.resolve() != core_source.resolve():
    for name in core_files:
        shutil.copy2(core_source / name, core_out / name)
