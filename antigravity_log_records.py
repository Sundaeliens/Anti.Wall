"""Bounded diagnostic archives and the shared viewer/export classifications."""

from datetime import date, timedelta
import os
from pathlib import Path
import re

from antigravity_clients import CLIENT_NAMES
from antigravity_settings import atomic_write


CATEGORIES = ("代理连接", "进程监测", "更新接回", "防直连", "订阅额度", "网络出口", "其他操作")
HISTORY = re.compile(r"(normal|issues)-(\d{4}-\d{2}-\d{2})\.log(?:\.[12])?")
PROBLEM = re.compile("错误|失败|异常|超时|失效|不一致|未完成|未确认|未能|未接入|未受保护|无法|"
                     "停止放行|暂停放行|停止该应用|检测到其他|其他本地代理$|不可用|损坏|明文|保留断网|"
                     "意外退出|已停止自动接回|无法确认|节点已变化|已停止该应用|撤销失败")
SIGNALS = ("自动接回", "等待退出", "请求正常关闭", "独立启动", "停止监测", "主进程",
           "进程已退出", "进程均已退出", "更新后", "意外退出", "校验失败", "采样恢复", "采样失败",
           "其他本地代理", "公网对端", "回滚", "已停止", "未校验", "超时", "失败", "异常", "已开启", "已关闭")
KNOWN_APPS = set(CLIENT_NAMES.values()) | {"Anti.Wall", "系统代理", "TUN 虚拟网卡"}


def classify(action, detail=""):
    issue = bool(PROBLEM.search(action) or "公网对端" in detail or "回滚" in action)
    if action == "观察到代理连接":
        return CATEGORIES[0], False
    if any(word in action for word in ("接回", "更新窗口", "重启", "主进程", "检测到更新", "原进程", "更新后",
                                       "更新进程", "同名后台", "已带专用代理")):
        return CATEGORIES[2], issue
    if any(word in action for word in ("防直连", "保护", "节点锁", "放行", "拦截")):
        return CATEGORIES[3], issue
    if any(word in action for word in ("订阅", "额度", "下载")):
        return CATEGORIES[4], issue
    if "网卡" in action or "网络出口" in action:
        return CATEGORIES[5], issue
    if any(word in action for word in ("TCP", "进程", "端口", "采样", "本地代理", "监测")):
        return CATEGORIES[1], issue
    return CATEGORIES[-1], issue


def parse_line(line):
    parts = line.split(" | ", 3)
    if len(parts) < 3:
        return None
    stamp, app, action = parts[:3]
    detail = parts[3] if len(parts) == 4 else ""
    category, issue = classify(action, detail)
    return stamp, app, action, category, issue


def summary(lines):
    # Export a fixed vocabulary only. Subscriber names, arbitrary actions,
    # URLs, executable paths, hosts, addresses and process IDs stay local.
    yield "时间\t应用\t类型\t状态\t事件"
    for line in lines:
        parsed = parse_line(line)
        if not parsed:
            continue
        stamp, app, action, category, issue = parsed
        if not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:[+-]\d\d:\d\d)?", stamp):
            continue
        app = app if app in KNOWN_APPS else "自定义应用"
        signal = next((s for s in SIGNALS if s in action or s == "公网对端" and s in line), category)
        yield "\t".join((stamp, app, category, "需核对" if issue else "记录", signal))


def retention(directory):
    try:
        days = int((directory / "log-days.txt").read_text(encoding="ascii").strip())
        if 1 <= days <= 30:
            return days
    except (OSError, ValueError):
        pass
    return 7


def save_retention(directory, days):
    if type(days) is not int or not 1 <= days <= 30:
        raise ValueError("普通日志保留时间为 1 至 30 天。")
    atomic_write(directory / "log-days.txt", str(days).encode("ascii"))


def files_for(path):
    return [Path(str(path) + suffix) for suffix in (".2", ".1", "")]


def history(directory):
    folder = directory / "history"
    if not folder.is_dir() or folder.is_junction() or folder.is_symlink():
        return
    for path in folder.iterdir():
        match = HISTORY.fullmatch(path.name)
        if match and path.is_file() and not path.is_symlink():
            try:
                day = date.fromisoformat(match[2])
            except ValueError:
                continue
            yield path, match[1], day


def archive(path, today, days):
    folder = path.parent / "history"
    if folder.is_symlink() or folder.is_junction():
        raise OSError("历史目录不可重定向")
    for file in files_for(path):
        if not file.is_file() or file.is_symlink():
            continue
        previous = date.fromtimestamp(file.stat().st_mtime)
        if previous < today:
            folder.mkdir(exist_ok=True)
            target = folder / ("normal-" + previous.isoformat() + file.name[len(path.stem):])
            os.replace(file, target)
    for file, kind, day in history(path.parent):
        if day <= today - timedelta(days=30 if kind == "issues" else days):
            file.unlink(missing_ok=True)
