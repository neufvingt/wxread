#!/bin/bash
# aliyun 上 wxread 的 WXREAD_CURL_BASH 自动续期
# 流程：从运行中的容器取当前 curl -> tools/refresh_curl.py 续期并校验 -> 写回 docker-compose.yml -> 重建容器
# 续期失败则通过容器里的 push.py 推送提醒
set -uo pipefail

DIR=/opt/wxread
CONTAINER=wxread
COMPOSE=docker-compose.yml
LOG=/var/log/wxread-refresh.log
STATE=/opt/wxread/state/cookie.json

cd "$DIR" || exit 1

log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

# 日志超过 1MB 就截断，只留最后 200 行
if [ -f "$LOG" ] && [ "$(stat -c%s "$LOG" 2>/dev/null || echo 0)" -gt 1048576 ]; then
    tail -n 200 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

# 1. 取容器环境变量里的当前 curl（docker inspect 是 JSON，换行不会被截断）
CURL=$(docker inspect "$CONTAINER" | python3 -c '
import json, sys
for e in json.load(sys.stdin)[0]["Config"]["Env"]:
    if e.startswith("WXREAD_CURL_BASH="):
        sys.stdout.write(e.split("=", 1)[1])
        break
')
if [ -z "${CURL:-}" ]; then
    log "取不到容器环境里的 WXREAD_CURL_BASH，退出"
    exit 1
fi

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

# 2. 续期：内部会拿新 cookie 真发一次 read，校验 succ=1 才输出
WXREAD_CURL_BASH="$CURL" python3 "$DIR/tools/refresh_curl.py" --out "$TMP" --state "$STATE" >> "$LOG" 2>&1
RC=$?

if [ "$RC" -ne 0 ]; then
    log "续期失败（退出码 $RC），推送提醒"
    docker exec "$CONTAINER" python -c '
import os, sys
sys.path.insert(0, "/app")
try:
    from push import push
    push("微信读书 curl 自动续期失败（aliyun），登录态可能已失效，请重新抓包后更新 docker-compose.yml。",
         os.getenv("PUSH_METHOD"), is_success=False)
except Exception as exc:
    print("push failed:", exc)
' >> "$LOG" 2>&1
    exit "$RC"
fi

# 3. 内容没变就不用动容器
NEW=$(cat "$TMP")
if [ "$NEW" = "$CURL" ]; then
    log "curl 未变化，跳过重建"
    exit 0
fi

# 4. 写回 docker-compose.yml（只替换 WXREAD_CURL_BASH 块的内容，保留缩进）
cp "$COMPOSE" "$COMPOSE.bak.$(date +%Y%m%d%H%M%S)"
# 只保留最近 3 份备份，避免每天续期后 .bak 无限堆积
ls -t "$COMPOSE".bak.* 2>/dev/null | tail -n +4 | xargs -r rm -f
NEW_CURL="$NEW" python3 - <<'PY' >> "$LOG" 2>&1
import os

path = "docker-compose.yml"
lines = open(path, encoding="utf-8").read().split("\n")
idx = next(i for i, l in enumerate(lines) if l.strip().startswith("WXREAD_CURL_BASH:"))
key_indent = len(lines[idx]) - len(lines[idx].lstrip())

i = idx + 1
block = []
while i < len(lines):
    ln = lines[i]
    if ln.strip() == "":
        break
    if len(ln) - len(ln.lstrip()) <= key_indent:
        break
    block.append(ln)
    i += 1

new_lines = [" " * (key_indent + 2) + l for l in os.environ["NEW_CURL"].rstrip("\n").split("\n")]
lines[idx + 1:i] = new_lines
open(path, "w", encoding="utf-8").write("\n".join(lines))
print(f"compose 已更新：{len(block)} 行 -> {len(new_lines)} 行")
PY

# 5. 重建容器（环境变量变了，force-recreate 保证新 curl 生效）
docker compose up -d --force-recreate >> "$LOG" 2>&1
log "容器已重建，新 curl 生效"
