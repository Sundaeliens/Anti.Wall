# Anti.Wall

Windows x64 应用代理管理工具。每个应用可使用独立端口和节点，也可启用系统代理或 TUN。订阅更新、节点测速和连接日志都在主窗口管理。

## 构建

主程序使用 Python 和 Tkinter。打包脚本调用 Windows 的 .NET Framework 4.x 编译器构建防直连组件和可选的 TUN 服务，再用 PyInstaller 生成 EXE。

1. 使用带 Tkinter 的 64 位 Python 3.12。v1.3.1 构建时使用 Python 3.12.16、PyInstaller 6.22.3。
2. 从配套的无配置发布包中取出整个 core 目录，放到仓库根目录下的「Antigravity便携版」中。也可以将环境变量 ANTIWALL_CORE_DIR 指向包含 mihomo.exe、geosite.dat 和 Country.mmdb 的目录。
3. 在仓库根目录运行下面的 PowerShell 命令。

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install PyInstaller==6.22.3
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm antigravity_node_picker.spec
~~~

默认打包结果位于 `release/`，包括带版本号的 EXE、无配置 ZIP、版本记录和配套的 `core/`。使用 `--distpath` 指定其他输出目录时，成品写入指定目录。中间文件留在 `build/` 和 `dist/`。

首次使用请解压完整的无配置 ZIP，其中已包含配套内核。升级前从托盘退出旧程序，保留个人 `config/` 目录。已使用旧版 TUN 服务时，在新版设置中修复一次服务。

## 测试

~~~powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
~~~

部分测试需要 Windows 桌面、已安装的 Clash Verge 或配套的本地内核。未满足运行条件的测试可能跳过。源码调试与打包后的服务权限、TUN 驱动验证是分开的。

## 版本与文件

- [版本记录](Anti.Wall-版本记录.txt) 列出各版本功能和升级步骤。早期具名版本的原使用说明保存在 docs 目录。
- [历史版本核对表](docs/历史版本.md) 记录早期发布文件的名称、日期及校验值。
- [发布目录](release/) 和 [历史版本](release/历史版本/) 收录 Anti.Wall 的 EXE、无配置 ZIP 和版本记录。单独的 `core/` 目录、用户配置、订阅缓存和日志留在本机。
- 日常更新只增加版本号末位。发布时同步更新 `antigravity_brand.py` 和 `Anti.Wall-版本记录.txt`，再重新打包。
