#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地一次性抓包：自动走完「搜索《三体》-> 打开阅读 -> 点下一页」，截获 read 请求，
直接输出可粘贴到 WXREAD_CURL_BASH 的 curl bash 文本。

只在本地跑（需要你的微信扫码登录），GitHub Actions 里跑不了。

用法：
    pip install playwright requests
    python tools/capture_curl.py
    # 弹出 Chrome 后用微信扫码登录，脚本会自动继续，最后把 curl 打到控制台并写文件

产物：
    wxread_curl.bash   —— 全文复制，粘贴到 Settings -> Secrets -> WXREAD_CURL_BASH
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from urllib.parse import quote, urljoin

try:
    from playwright.async_api import async_playwright
except ImportError:
    print("缺少依赖，先执行： pip install playwright", file=sys.stderr)
    sys.exit(1)

READ_PATH = "/web/book/read"
DROP_HEADERS = {
    "cookie", "content-length", "host", "connection",
    "accept-encoding", "priority",
}


def build_curl(headers: dict, cookie_str: str, body: str) -> str:
    lines = ["curl 'https://weread.qq.com/web/book/read' \\"]
    for k, v in headers.items():
        if "'" in v:
            continue
        lines.append(f"  -H '{k}: {v}' \\")
    lines.append(f"  -H 'cookie: {cookie_str}' \\")
    lines.append(f"  --data-raw '{body}'")
    return "\n".join(lines) + "\n"


async def wait_login(context, timeout_s: int = 300) -> bool:
    print("\n>>> 如果还没登录，请在弹出的浏览器里用微信扫码。等待登录中…")
    for _ in range(timeout_s):
        cookies = await context.cookies("https://weread.qq.com")
        if any(c["name"] == "wr_vid" and c["value"] for c in cookies):
            print(">>> 已检测到登录态")
            return True
        await asyncio.sleep(1)
    return False


async def open_book(page, keyword: str) -> None:
    print(f">>> 搜索《{keyword}》")
    await page.goto(
        f"https://weread.qq.com/web/search/books?keyword={quote(keyword)}",
        wait_until="domcontentloaded",
    )
    link = page.locator('a[href*="/web/reader/"]').first
    await link.wait_for(timeout=20000)
    href = await link.get_attribute("href")
    target = urljoin(page.url, href or "")
    print(f">>> 打开书籍 {target}")
    await page.goto(target, wait_until="domcontentloaded")


async def turn_pages(page, turns: int) -> None:
    for i in range(turns):
        try:
            await page.click(".readerFooter_button", timeout=1200)
        except Exception:
            try:
                await page.click("text=下一页", timeout=1200)
            except Exception:
                await page.keyboard.press("ArrowRight")
        print(f">>> 翻页 {i + 1}/{turns}")
        await asyncio.sleep(1.5)


async def run(args) -> int:
    captured = []

    async def on_response(resp):
        if READ_PATH not in resp.url:
            return
        if resp.request.method.upper() != "POST":
            return
        try:
            data = await resp.json()
        except Exception:
            return
        if data.get("succ") != 1 or "synckey" not in data:
            print(f">>> 收到 read 响应但格式不对：{json.dumps(data, ensure_ascii=False)[:120]}")
            return
        print(f">>> 抓到 read 请求，succ=1, synckey={data['synckey']}")
        captured.append({"request": resp.request, "response": data})

    profile = Path(args.profile).resolve()
    async with async_playwright() as p:
        context = await p.chromium.launch_persistent_context(
            user_data_dir=str(profile),
            channel=args.channel,
            headless=False,
            viewport={"width": 1440, "height": 900},
            args=["--disable-blink-features=AutomationControlled"],
        )
        page = context.pages[0] if context.pages else await context.new_page()
        context.on("response", lambda r: asyncio.create_task(on_response(r)))

        await page.goto("https://weread.qq.com/", wait_until="domcontentloaded")
        if not await wait_login(context):
            print("登录超时，退出", file=sys.stderr)
            await context.close()
            return 1

        await open_book(page, args.keyword)
        await asyncio.sleep(2)
        if not captured:
            await turn_pages(page, args.turns)
        await asyncio.sleep(2)

        if not captured:
            print("没抓到 read 请求，试着多翻几页或检查登录态", file=sys.stderr)
            await context.close()
            return 1

        item = captured[0]
        req = item["request"]
        try:
            raw_headers = await req.all_headers()
        except Exception:
            raw_headers = dict(req.headers)

        headers = {
            k: v for k, v in raw_headers.items()
            if not k.startswith(":") and k.lower() not in DROP_HEADERS
        }
        cookies = await context.cookies("https://weread.qq.com")
        cookie_str = "; ".join(f"{c['name']}={c['value']}" for c in cookies)
        # 不同 Playwright 版本属性名不同：新版是 post_data，旧版是 postdata
        body = getattr(req, "post_data", None) or getattr(req, "postdata", None) or "{}"

        curl = build_curl(headers, cookie_str, body)
        Path(args.out).write_text(curl, encoding="utf-8", newline="\n")
        await context.close()

    print("\n" + "=" * 60)
    print(curl)
    print("=" * 60)
    print(f"已写入 {args.out}，整段复制到 WXREAD_CURL_BASH 即可。")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keyword", default="三体")
    ap.add_argument("--profile", default=".userdata", help="浏览器用户目录，复用登录态")
    ap.add_argument("--channel", default="chrome", help="chrome / msedge")
    ap.add_argument("--out", default="wxread_curl.bash")
    ap.add_argument("--turns", type=int, default=6)
    args = ap.parse_args()
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
