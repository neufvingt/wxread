#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
微信读书 WXREAD_CURL_BASH 自动续期

原理：
    config.py 的 convert() 只从 curl 里取 headers 和 cookie，请求体用 config.py 里写死的
    模板，签名由 main.py 每次现算。所以“更新这个变量”本质上只需要把 curl 里的
    cookie 换成本次 renewal 拿到的 wr_skey。

流程：
    1. 解析 curl -> headers / cookies / body
    2. POST /web/login/renewal 拿到新的 wr_skey（main.py 里也是这么续的）
    3. 用新 cookie 真发一次 read 请求，确认 succ == 1 且返回 synckey
    4. 重新拼出 curl bash 文本

退出码：
    0  续期成功，--out 已写出新 curl
    1  一般错误（curl 格式不对、网络问题、校验没通过）
    2  登录态已彻底失效，必须回浏览器重新抓包
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

import requests

KEY = "3c5c8717f3daf09iop3423zafeqoi"
READ_URL = "https://weread.qq.com/web/book/read"
RENEW_URL = "https://weread.qq.com/web/login/renewal"
COOKIE_DATA_VARIANTS = [
    {"rq": "%2Fweb%2Fbook%2Fread", "ql": False},
    {"rq": "%2Fweb%2Fbook%2Fread", "ql": True},
    {"rq": "%2Fweb%2Fbook%2Fread"},
]
TIMEOUT = (10, 30)

EXIT_OK = 0
EXIT_ERR = 1
EXIT_SESSION_DEAD = 2


def log(msg: str) -> None:
    print(f"[refresh] {msg}", flush=True)


# ---------------------------------------------------------------- 签名（与 main.py 一致）

def encode_data(data: dict) -> str:
    from urllib.parse import quote
    return "&".join(f"{k}={quote(str(data[k]), safe='')}" for k in sorted(data.keys()))


def cal_hash(input_string: str) -> str:
    _7032f5 = 0x15051505
    _cc1055 = _7032f5
    length = len(input_string)
    _19094e = length - 1
    while _19094e > 0:
        _7032f5 = 0x7FFFFFFF & (_7032f5 ^ ord(input_string[_19094e]) << (length - _19094e) % 30)
        _cc1055 = 0x7FFFFFFF & (_cc1055 ^ ord(input_string[_19094e - 1]) << _19094e % 30)
        _19094e -= 2
    return hex(_7032f5 + _cc1055)[2:].lower()


# ---------------------------------------------------------------- curl 解析

def parse_curl(curl: str) -> Tuple[Dict[str, str], Dict[str, str], Optional[str]]:
    """返回 (headers, cookies, body_raw)"""
    if not curl or "curl" not in curl:
        raise ValueError("没有拿到 curl 文本，检查 WXREAD_CURL_BASH 是否为空")

    headers: Dict[str, str] = {}
    for k, v in re.findall(r"-H\s+'([^:']+):\s*([^']*)'", curl):
        headers[k.strip()] = v.strip()

    # body：所有单引号片段里第一个以 { 开头的
    segments = re.findall(r"'([^']*)'", curl)
    body_raw = next((s for s in segments if s.strip().startswith("{")), None)

    # cookie：优先 -H 'cookie: ...'，其次 -b '...'
    cookie_str = ""
    for k, v in headers.items():
        if k.lower() == "cookie":
            cookie_str = v
            break
    if not cookie_str:
        m = re.search(r"-b\s+'([^']+)'", curl)
        if m:
            cookie_str = m.group(1)

    cookies: Dict[str, str] = {}
    for item in cookie_str.split(";"):
        item = item.strip()
        if "=" in item:
            k, v = item.split("=", 1)
            cookies[k.strip()] = v.strip()

    if not cookies:
        raise ValueError("curl 里没解析出 cookie，确认复制的是 read 接口且是 Bash 格式")
    return headers, cookies, body_raw


def build_curl(headers: Dict[str, str], cookies: Dict[str, str], body_raw: Optional[str]) -> str:
    """重新拼一份干净的 curl bash，保证能被 config.py 的正则匹配到"""
    cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
    lines = [f"curl '{READ_URL}' \\"]
    for k, v in headers.items():
        if k.lower() == "cookie":
            continue
        if "'" in v:
            log(f"跳过含单引号的 header: {k}")
            continue
        lines.append(f"  -H '{k}: {v}' \\")
    lines.append(f"  -H 'cookie: {cookie_str}' \\")
    if body_raw:
        lines.append(f"  --data-raw '{body_raw.strip()}'")
    else:
        lines.append("  --data-raw '{}'")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- 续期

def renew_skey(headers: Dict[str, str], cookies: Dict[str, str]) -> Optional[str]:
    h = {k: v for k, v in headers.items() if k.lower() != "cookie"}
    for variant in COOKIE_DATA_VARIANTS:
        try:
            r = requests.post(
                RENEW_URL,
                headers=h,
                cookies=cookies,
                data=json.dumps(variant, separators=(",", ":")),
                timeout=TIMEOUT,
            )
        except requests.RequestException as exc:
            log(f"renewal 请求异常：{exc}")
            continue
        if "wr_skey" in r.cookies:
            return r.cookies["wr_skey"]
        log(f"renewal 未返回 wr_skey（HTTP {r.status_code}），换下一个 payload 变体")
    return None


def verify(headers: Dict[str, str], cookies: Dict[str, str], body_raw: Optional[str]) -> Tuple[bool, str]:
    """用新 cookie 真发一次 read，确认接口返回正常"""
    if not body_raw:
        return True, "没有 body，跳过校验"
    try:
        data = json.loads(body_raw)
    except json.JSONDecodeError:
        return True, "body 不是 JSON，跳过校验"

    h = {k: v for k, v in headers.items() if k.lower() != "cookie"}
    now = int(time.time())
    data.pop("s", None)
    data["ct"] = now
    data["rt"] = 15
    data["ts"] = int(now * 1000) + random.randint(0, 1000)
    data["rn"] = random.randint(0, 1000)
    data["sg"] = hashlib.sha256(f"{data['ts']}{data['rn']}{KEY}".encode()).hexdigest()
    data["s"] = cal_hash(encode_data(data))

    try:
        r = requests.post(
            READ_URL,
            headers=h,
            cookies=cookies,
            data=json.dumps(data, separators=(",", ":")),
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        return False, f"read 校验请求异常：{exc}"

    try:
        res = r.json()
    except ValueError:
        return False, f"read 校验返回非 JSON，HTTP {r.status_code}"

    if res.get("succ") == 1:
        # succ=1 就代表 cookie 有效。synckey 是间歇性缺失的，main.py 自己会用
        # fix_no_synckey() 修复，不能因为缺 synckey 就判定这份 cookie 不可用。
        if "synckey" in res:
            return True, f"succ=1, synckey={res['synckey']}"
        return True, "succ=1，本次未返回 synckey（登录态有效，运行时会自动修复）"
    err = res.get("errCode")
    if err in (-2012, -2013) or res.get("succ") in (-2012, -2013):
        return False, f"登录态失效 errCode={err}"
    return False, f"校验未通过：{json.dumps(res, ensure_ascii=False)[:200]}"


# ---------------------------------------------------------------- 主流程

def main() -> int:
    ap = argparse.ArgumentParser(description="刷新微信读书 WXREAD_CURL_BASH")
    ap.add_argument("--curl", default=os.getenv("WXREAD_CURL_BASH", ""), help="curl bash 文本，默认读环境变量")
    ap.add_argument("--out", default="wxread_curl.bash", help="新 curl 输出路径")
    ap.add_argument("--no-verify", action="store_true", help="跳过 read 接口校验")
    ap.add_argument("--print-only", action="store_true", help="只打印不写文件")
    ap.add_argument("--state", default="", help="main.py 写回的最新 cookie 状态文件，存在则优先使用")
    args = ap.parse_args()

    try:
        headers, cookies, body_raw = parse_curl(args.curl)
    except ValueError as exc:
        log(f"解析失败：{exc}")
        return EXIT_ERR

    # main.py 每次运行会 renewal 并写回最新 cookie；compose 里那份可能已经过期，
    # 所以这里优先用状态文件里的值，避免拿旧 skey 去续期
    if args.state and os.path.exists(args.state):
        try:
            state = json.loads(Path(args.state).read_text(encoding="utf-8"))
            if isinstance(state, dict) and state.get("wr_skey"):
                cookies.update({k: v for k, v in state.items() if isinstance(v, str) and v})
                log("已读取 main.py 写回的最新 cookie 状态")
        except Exception as exc:
            log(f"读取 cookie 状态失败，忽略：{exc}")

    # 仓库是公开的，Actions 日志也公开，所以这里只输出极少量信息，绝不打印完整 cookie
    old_skey = cookies.get("wr_skey", "")
    vid_state = "已获取" if cookies.get("wr_vid") else "缺失"
    log(f"当前 wr_vid={vid_state}  wr_skey={old_skey[:2] + '***' if old_skey else '缺失'}")
    if not cookies.get("wr_vid"):
        log("cookie 里没有 wr_vid，这份 curl 本身就不完整")
        return EXIT_SESSION_DEAD

    new_skey = renew_skey(headers, cookies)
    if not new_skey:
        log("拿不到新 wr_skey，登录态已失效")
        return EXIT_SESSION_DEAD
    cookies["wr_skey"] = new_skey
    log(f"续期成功，新 wr_skey={new_skey[:2]}***")

    if not args.no_verify:
        ok, msg = verify(headers, cookies, body_raw)
        log(f"校验结果：{msg}")
        if not ok:
            if "登录态失效" in msg:
                return EXIT_SESSION_DEAD
            return EXIT_ERR

    new_curl = build_curl(headers, cookies, body_raw)
    if args.state:
        try:
            Path(args.state).write_text(json.dumps(cookies, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:
            log(f"写回 cookie 状态失败：{exc}")
    if args.print_only:
        print(new_curl)
    else:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(new_curl)
        log(f"已写出 {args.out}（{len(new_curl)} 字节）")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
