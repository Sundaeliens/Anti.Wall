# Anti.Wall

Windows x64 应用代理管理工具。每个应用可使用独立端口和节点，也可启用系统代理或 TUN。订阅更新、节点测速、域名监控和连接日志都在主窗口管理。

## 域名监控

运行时默认在后台记录，关闭监控窗口或缩到托盘仍会继续。点击主窗口的「域名监控」，选择日期和应用，可按域名、IP、进程或节点搜索。选中记录可查看首次及最近时间、端口和可用的代理链。

- 「内核域名」来自专用代理、系统代理或 TUN 的连接快照。共享入口没有明确的进程归属时按入口展示。浏览器命中了应用的域名规则，也不能据此确定发起进程。
- 「公网 TCP」覆盖应用列表中能按路径识别的进程和可追踪的子进程，即使专用代理开关关闭也会采样。公网套接字可能仍由 TUN 转发。系统 DNS 缓存只提供候选域名，多个程序或网站可能共用同一 IP。无法识别时保留 IP。
- 短连接、进程权限受限、程序自带 DNS 和未经过内核的 UDP 都可能漏记。观测次数按连接快照或进程端点汇总，同一连接可能从两个入口被观测，不能换算成请求次数。
- 「当前规则」按现在的域名规则表匹配，实际去向以当时内核提供的代理链为准。核实域名和目标应用后可点击「添加精确规则」并确认。未确认不会新增规则，已有匹配项请在「规则管理」修改。
- 记录只写在本机 `config/logs/domains.sqlite3`，不采集网址路径、请求正文或请求头。按自然日保留最近 30 天，定期裁剪至最近 5 万条汇总记录。可以暂停或清空，普通连接日志独立保留。分享配置文件夹前请移除日志目录。

## 构建

主程序使用 Python 和 Tkinter。打包脚本调用 Windows 的 .NET Framework 4.x 编译器构建防直连组件和可选的 TUN 服务，再用 PyInstaller 生成 EXE。

1. 使用带 Tkinter 的 64 位 Python 3.12。v1.3.4 构建时使用 Python 3.12.16、PyInstaller 6.22.3。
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
- [发布目录](release/) 和 [历史版本](release/历史版本/) 只跟踪无配置 ZIP 和版本记录。独立 EXE、单独的 `core/` 目录、用户配置、订阅缓存和日志留在本机。
- 日常更新只增加版本号末位。发布时同步更新 `antigravity_brand.py` 和 `Anti.Wall-版本记录.txt`，再重新打包。
