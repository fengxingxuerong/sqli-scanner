#!/usr/bin/env python3
# ============================================================================
# e2e/run-with-sandbox.py —— 通用「隔离 MySQL 沙箱 + 靶场」运行器
# ============================================================================
# 用途：把任意需要真 MySQL 的 e2e 靶场套上隔离沙箱跑起来，无需占用宿主 3306。
#
# 背景：e2e/run-all.mjs 用端口探测（3306）判断依赖，本机无 MySQL 服务常驻，
#       导致 9 个靶场长期被标记「缺依赖」而跳过。而项目其实自带了隔离 MySQL
#       沙箱（e2e/udf-lab/mysql_sandbox.py），可以按需起停。
#
# 关键约束（踩过坑）：
#   宿主会在命令结束后回收后台进程 → 不能「先起沙箱、再另起命令用」，
#   必须把「起 → 用 → 停」收在同一进程内（launch() 的 with 块）。
#
# 用法：
#   python e2e/run-with-sandbox.py e2e/real-mysql-lab/verify.mjs
#   python e2e/run-with-sandbox.py e2e/pentest-lab/verify.mjs
#   python e2e/run-with-sandbox.py --list          # 列出推荐的沙箱靶场
#   python e2e/run-with-sandbox.py --drop-dir <entry>   # 用后销毁沙箱 datadir
# ============================================================================
import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE / "udf-lab"))

import mysql_sandbox  # noqa: E402

# 推荐用沙箱跑的靶场（纯 MySQL 依赖，不涉及 PG）
SANDBOX_LABS = [
    ("real-mysql-lab", "e2e/real-mysql-lab/verify.mjs"),
    ("pentest-lab", "e2e/pentest-lab/verify.mjs"),
    ("csrf-lab", "e2e/csrf-lab/e2e.mjs"),
    ("crawl-lab", "e2e/crawl-lab/e2e.mjs"),
    ("redteam-lab", "e2e/redteam-lab/run-with-env.mjs"),
    ("waf-real", "e2e/waf-real/selftest.mjs"),
    # 文件读写闭环：宿主 mysqld 默认 secure_file_priv=NULL 只能 SKIP，套上沙箱（限定目录）就能真跑
    ("file-read", "e2e/fileops/exploit-file-read.e2e.mjs"),
    ("file-write", "e2e/fileops/exploit-file-write.e2e.mjs"),
    # 召回基线里的 2 条真实 MySQL 场景：直跑会因"没有 mysqld 在监听"整组 SKIP（自 09-10
    # 起如此）。沙箱注入 MYSQL_HOST/PORT/USER/PASSWORD 后驱动就连得上 —— 实测 16 → 18 全绿。
    ("recall-lab", "e2e/recall-lab/recall.e2e.js"),
    # [2026-10-01] E2 全链路（UI→REST→引擎→真实拖库一条链）：需真浏览器（Edge/Chrome，
    # 无则按 SKIP 口径零断言退出）+ dist 生产构建（缺失时现场 vite build）
    ("fullchain-lab", "e2e/fullchain-lab/run.mjs"),
]


def _find_node() -> str:
    managed = Path.home() / ".workbuddy" / "binaries" / "node"
    cands = sorted(managed.glob("versions/*/node.exe"), reverse=True)
    return str(cands[0]) if cands else "node"


def _load_pg_runner():
    """按路径加载 e2e/run-with-pg.py（文件名带连字符，不能 import）。
    那个模块顶层只有常量与函数定义（main 由 __main__ 守卫），exec_module 不会启动 PG。"""
    import importlib.util

    p = HERE / "run-with-pg.py"
    spec = importlib.util.spec_from_file_location("run_with_pg", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PG_ENV_KEYS = ("PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "PGPASSWORD", "PG_BASE_JSON")


def with_pg_env(mod, port: int) -> dict:
    """只取 PG 那几个键 —— 整份 env 拿来会把我们注入的 MYSQL_* 冲掉。"""
    full = mod._pg_env(port)
    return {k: full[k] for k in PG_ENV_KEYS if k in full}


def sandbox_env(inst: dict) -> dict:
    """把沙箱连接信息注入环境变量，供靶场读取。"""
    env = dict(os.environ)
    env.update({
        "MYSQL_HOST": inst["host"],
        "MYSQL_PORT": str(inst["port"]),
        "MYSQL_USER": inst["user"],
        "MYSQL_PASSWORD": inst["password"] or "",
        "MYSQL_DATABASE": "sqli_lab",
        # 沙箱把 secure_file_priv 指向这个目录（见 mysql_sandbox.py 的 my.cnf 模板）。
        # 文件读/写两套件要靠它把标记文件放进"被允许的那个目录"，否则在默认配置的机器上
        # 只能报 SKIP —— 而"限定一个目录"也正是现实里 DBA 唯一会批准的放行方式。
        "MYSQL_SECURE_FILE_DIR": str(inst.get("pluginDir") or ""),
        # 本地回环不走代理
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
    })
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    return env


def main() -> int:
    ap = argparse.ArgumentParser(description="隔离 MySQL 沙箱 + e2e 靶场运行器")
    ap.add_argument("entry", nargs="?", help="靶场入口脚本（相对项目根）")
    ap.add_argument("--list", action="store_true", help="列出推荐用沙箱跑的靶场")
    ap.add_argument("--drop-dir", action="store_true", help="退出时销毁沙箱 datadir")
    ap.add_argument("--extra-arg", action="append", default=[], help="透传给靶场的额外参数")
    ap.add_argument(
        "--with-pg",
        action="store_true",
        help="同时起本机 PostgreSQL（复用 e2e/run-with-pg.py 的起→真就绪探测→停），"
        "给「PG + 隔离 MySQL 沙箱」双依赖的靶场用（oob-real-lab / concurrent-isolation）",
    )
    args = ap.parse_args()

    if args.list:
        print("推荐用隔离沙箱运行的靶场（纯 MySQL 依赖）：")
        for name, entry in SANDBOX_LABS:
            print(f"  {name:16} {entry}")
        return 0

    if not args.entry:
        ap.error("需要靶场入口路径，或用 --list 查看推荐列表")

    entry_path = PROJECT / args.entry
    if not entry_path.exists():
        print(f"[sandbox-run] 入口不存在：{entry_path}", file=sys.stderr)
        return 2

    node = _find_node()
    print(f"[sandbox-run] node = {node}")
    print(f"[sandbox-run] entry = {args.entry}")

    with mysql_sandbox.launch(keep_dir=not args.drop_dir) as inst:
        print(f"[sandbox-run] 沙箱就绪：{inst['host']}:{inst['port']} "
              f"user={inst['user']} db=sqli_lab")

        # PG 侧：起不来就**直接失败**，不带病继续 —— 否则靶场会在"缺 PG"的状态下报错，
        # 那会被读成产品缺陷（本仓 §S 的教训：环境问题记成 FAIL 与反过来，两种都要防）。
        pg = None
        pg_proc = None
        env = sandbox_env(inst)
        if args.with_pg:
            pg = _load_pg_runner()
            probe_js = pg._materialize_probe()
            pg_proc = pg.start_pg(PROJECT / "logs" / "pg-composed.log", probe_js)
            if pg_proc is None:
                print(
                    "[sandbox-run] --with-pg 但 PostgreSQL 没起来 ⇒ 本轮不跑"
                    "（缺的是环境，不是被测代码；日志见 logs/pg-composed.log）",
                    file=sys.stderr,
                )
                return 2
            if not pg.ensure_database(pg.PG_PORT, pg.PG_DB):
                print("[sandbox-run] --with-pg 但备库失败 ⇒ 本轮不跑", file=sys.stderr)
                pg.stop_pg(pg_proc)
                return 2
            env.update(with_pg_env(pg, pg.PG_PORT))
            print(f"[sandbox-run] PostgreSQL 就绪：127.0.0.1:{pg.PG_PORT} db={pg.PG_DB}")

        try:
            cmd = [node, str(entry_path), *args.extra_arg]
            # [D365 F-1 附带坑] 显式给 stdin=DEVNULL：在「上级以 CREATE_NO_WINDOW 启动本进程」
            # 的无控制台宿主下，若 stdio 一个都不传（close_fds 默认），孙进程拿不到父的管道
            # 句柄 ⇒ 输出静默消失（Node 对不可用 stdout 装黑洞流，不报错）。实测对照：
            # 不传 creationflags→到达；CREATE_NO_WINDOW 且不传 stdio→丢失；+stdin=DEVNULL→到达。
            # stdout/stderr 保持 None = 继承，让靶场断言文本照常回到调用方。
            proc = subprocess.run(cmd, env=env, cwd=str(PROJECT), text=True,
                                  stdin=subprocess.DEVNULL)
            print(f"[sandbox-run] 退出码 = {proc.returncode}")
            rc = proc.returncode
        finally:
            if pg is not None and pg_proc is not None:
                pg.stop_pg(pg_proc)
    print("[sandbox-run] 沙箱实例已停止")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
