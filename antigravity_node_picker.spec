# Build with: python -m PyInstaller --noconfirm antigravity_node_picker.spec
import runpy
import ssl
import os
import hashlib
import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from PyInstaller.config import CONF
from PyInstaller.utils.win32 import versioninfo as vi


entry = Path(SPECPATH) / "antigravity_node_picker.py"
core_source = Path(os.environ.get("ANTIWALL_CORE_DIR", entry.parent / "Antigravity便携版" / "core"))
core_files = ("mihomo.exe", "geosite.dat", "Country.mmdb")
for name in core_files:
    if not (core_source / name).is_file():
        raise FileNotFoundError(f"请将 ANTIWALL_CORE_DIR 指向含 {name} 的便携内核目录。")
brand = runpy.run_path(str(entry.with_name("antigravity_brand.py")))
version = brand["APP_VERSION"]
build_name = brand["BUILD_NAME"]
version_numbers = tuple(map(int, version.split("."))) + (0,)
notes = entry.with_name("Anti.Wall-版本记录.txt")
if len(version_numbers) != 4 or not notes.read_text(encoding="utf-8-sig").startswith(brand["APP_TITLE"] + " "):
    raise ValueError("请先在 Anti.Wall-版本记录.txt 顶部补充当前版本说明。")
version_info = vi.VSVersionInfo(
    ffi=vi.FixedFileInfo(filevers=version_numbers, prodvers=version_numbers),
    kids=[vi.StringFileInfo([vi.StringTable("080404B0", [
        vi.StringStruct("FileDescription", brand["APP_TITLE"]),
        vi.StringStruct("FileVersion", version),
        vi.StringStruct("OriginalFilename", build_name + ".exe"),
        vi.StringStruct("ProductName", brand["APP_NAME"]),
        vi.StringStruct("ProductVersion", version),
    ])]), vi.VarFileInfo([vi.VarStruct("Translation", [0x0804, 1200])])])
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

# The elevated service may only launch its own embedded, hash-pinned worker.
# Its entry point has no GUI, installer, or alternate executable arguments.
worker_analysis = Analysis([str(entry.with_name("antigravity_service_worker.py"))],
                  pathex=[str(guard_build)], binaries=[], datas=[(str(ssl_data), ".")] if ssl_data.is_file() else [],
                  hiddenimports=["antigravity_guard_digest"], excludes=["tkinter", "antigravity_tun_service"])
worker_pyz = PYZ(worker_analysis.pure)
worker = EXE(worker_pyz, worker_analysis.scripts, worker_analysis.binaries, worker_analysis.datas, [],
             name="AntiWall.TunWorker", debug=False, strip=False, upx=False, console=True)
worker_path = Path(CONF["distpath"]) / "AntiWall.TunWorker.exe"
service_source = guard_build / "ServiceBuild.cs"
service_exe = guard_build / "AntiWallService.exe"
hashes = dict(Version=version, CoreHash=core_hash,
              WorkerHash=hashlib.sha256(worker_path.read_bytes()).hexdigest(),
              CountryHash=hashlib.sha256((core_source / "Country.mmdb").read_bytes()).hexdigest(),
              GeoHash=hashlib.sha256((core_source / "geosite.dat").read_bytes()).hexdigest())
service_source.write_text("internal static class ServiceBuild {\n" + "".join(
    f'internal const string {k} = "{v}";\n' for k, v in hashes.items()) + "}\n", encoding="ascii")
subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64", "/optimize+",
                "/r:System.ServiceProcess.dll", "/main:AntiWallService",
                "/resource:" + str(worker_path) + ",AntiWallWorker", "/out:" + str(service_exe),
                str(service_source), str(entry.with_name("AntiWallService.cs")),
                str(entry.with_name("AntiWallServiceSetup.cs"))], check=True, timeout=45)
service_hash = hashlib.sha256(service_exe.read_bytes()).hexdigest()
(guard_build / "antigravity_service_digest.py").write_text(f"SERVICE_SHA256 = {service_hash!r}\n", encoding="ascii")
datas.append((str(service_exe), "."))

# Keep the embedded worker in dist. Publish the main program and its companion
# files to release by default, while honoring a custom PyInstaller --distpath.
if Path(CONF["distpath"]).resolve() == (entry.parent / "dist").resolve():
    release = entry.parent / "release"
    release.mkdir(exist_ok=True)
    CONF["distpath"] = str(release)

a = Analysis([str(entry)], pathex=[str(guard_build)], binaries=[], datas=datas,
             hiddenimports=["antigravity_guard_digest", "antigravity_service_digest"],
             hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=[], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name=build_name, version=version_info, icon=str(brand["ICON_PATH"]),
          debug=False, strip=False, upx=False, console=False)
core_out = Path(CONF["distpath"]) / "core"
core_out.mkdir(parents=True, exist_ok=True)
if core_out.resolve() != core_source.resolve():
    for name in core_files:
        shutil.copy2(core_source / name, core_out / name)

# Only release files are allowed in a portable archive, even if the chosen
# output directory already has a personal config, providers, or logs.
dist = Path(CONF["distpath"])
shutil.copy2(notes, dist / (build_name + "-版本记录.txt"))
with ZipFile(dist / (build_name + "-无配置.zip"), "w", compression=ZIP_DEFLATED) as archive:
    archive.write(dist / (build_name + ".exe"), build_name + ".exe")
    archive.write(notes, notes.name)
    for name in core_files:
        archive.write(core_out / name, "core/" + name)
