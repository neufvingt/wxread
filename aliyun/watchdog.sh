#!/bin/bash
# 看门狗：检查今天有没有真的跑过阅读任务，没跑就补跑一次并推送提醒
# 依赖 main.py 的 DAILY_TARGET_MINUTES 逻辑：今日已达标会自动跳过，所以补跑是安全的
set -uo pipefail

DIR=/opt/wxread
CONTAINER=wxread
LOG=/var/log/wxread-watchdog.log
MARK=/opt/wxread/.last_watchdog_trigger
TODAY=$(date '+%F')

cd "$DIR" || exit 1

log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

if [ -f "$LOG" ] && [ "$(stat -c%s "$LOG" 2>/dev/null || echo 0)" -gt 1048576 ]; then
    tail -n 200 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

# 1) 容器在不在跑
if ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    log "容器未运行，尝试启动"
    docker compose up -d >> "$LOG" 2>&1
    sleep 10
fi

# 2) 今天是否成功跑完（scheduler 的 "定时阅读任务执行成功" 或 main.py 的 "阅读脚本已完成"）
#    注意：只看"是否启动"会把失败当成功（2026-12-18 就是这样漏掉的）
SINCE=$(date -d 'today 00:00' +%s)
LOGS=$(docker logs --since "$SINCE" "$CONTAINER" 2>&1)
if echo "$LOGS" | grep -qE '定时阅读任务执行成功|阅读脚本已完成'; then
    log "今日阅读任务已成功完成，正常"
    exit 0
fi

# 3) 今天是否已经补跑过（避免 08:30 触发后 10:30 再触发一次）
if [ -f "$MARK" ] && [ "$(cat "$MARK" 2>/dev/null)" = "$TODAY" ]; then
    log "今日已补跑过，跳过"
    exit 0
fi

# 4) 是否正在跑（避免重复触发）
if docker exec "$CONTAINER" python -c '
import glob, os, sys
me = os.getpid()
for p in glob.glob("/proc/[0-9]*/cmdline"):
    try:
        pid = int(p.split("/")[2])
    except ValueError:
        continue
    if pid == me:
        continue
    try:
        args = open(p, "rb").read().decode("utf-8", "ignore").split("\0")
    except OSError:
        continue
    if any(a.endswith("main.py") for a in args):
        sys.exit(0)
sys.exit(1)
' 2>/dev/null; then
    log "今日任务正在执行中，跳过"
    exit 0
fi

# 5) 补跑：输出重定向到容器 PID 1 的 stdout，这样 docker logs 能看到，后续判断才认得到
log "今日尚未成功完成阅读任务，触发补跑"
echo "$TODAY" > "$MARK"
docker exec -d "$CONTAINER" sh -c 'python main.py >> /proc/1/fd/1 2>&1'
docker exec "$CONTAINER" python -c '
import os, sys
sys.path.insert(0, "/app")
try:
    from push import push
    push("微信读书今日阅读任务没有按计划启动（aliyun 看门狗），已自动补跑一次。",
         os.getenv("PUSH_METHOD"), is_success=False)
except Exception as exc:
    print("push failed:", exc)
' >> "$LOG" 2>&1
