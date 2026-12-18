#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把新的 curl 写入 docker-compose.yml 的 WXREAD_CURL_BASH 块（手动恢复时用）

用法：
    python3 set_curl.py /tmp/new_curl.bash [docker-compose.yml]
只替换 WXREAD_CURL_BASH: | 下面的块内容，保留原有缩进，其它内容不动。
"""
import sys
import time
import shutil

def main() -> int:
    if len(sys.argv) < 2:
        print("用法: set_curl.py <new_curl_file> [docker-compose.yml]")
        return 1
    src = sys.argv[1]
    path = sys.argv[2] if len(sys.argv) > 2 else "docker-compose.yml"

    new_curl = open(src, encoding="utf-8").read().rstrip("\n")
    lines = open(path, encoding="utf-8").read().split("\n")
    idx = next(i for i, l in enumerate(lines) if l.strip().startswith("WXREAD_CURL_BASH:"))
    key_indent = len(lines[idx]) - len(lines[idx].lstrip())

    i = idx + 1
    old_count = 0
    while i < len(lines):
        ln = lines[i]
        if ln.strip() == "":
            break
        if len(ln) - len(ln.lstrip()) <= key_indent:
            break
        old_count += 1
        i += 1

    new_lines = [" " * (key_indent + 2) + l for l in new_curl.split("\n")]
    lines[idx + 1:i] = new_lines

    shutil.copyfile(path, f"{path}.bak.{time.strftime('%Y%m%d%H%M%S')}")
    open(path, "w", encoding="utf-8").write("\n".join(lines))
    print(f"{path}: WXREAD_CURL_BASH 块 {old_count} 行 -> {len(new_lines)} 行")
    return 0


if __name__ == "__main__":
    sys.exit(main())
