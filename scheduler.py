import os
import sys
import time
import random
import logging
import subprocess
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger

# 每天实际开始阅读的时间窗口（容器时区，compose 里为 Asia/Shanghai）
# cron 负责在窗口开始前把任务拉起来，真正的启动时刻由 wait_until_random_start() 随机决定
START_WINDOW_BEGIN = (5, 30)
START_WINDOW_END = (6, 0)

# 配置日志输出到标准输出
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)


def wait_until_random_start():
    """在 05:30~06:00 之间随机挑一个时刻再开始，避免每天固定同一秒启动。

    如果拉起时已经过了窗口（比如容器重启导致补跑），则立即开始，不再等待。
    """
    tz = ZoneInfo(os.getenv("TZ", "Asia/Shanghai"))
    now = datetime.now(tz)
    begin = now.replace(hour=START_WINDOW_BEGIN[0], minute=START_WINDOW_BEGIN[1], second=0, microsecond=0)
    end = now.replace(hour=START_WINDOW_END[0], minute=START_WINDOW_END[1], second=0, microsecond=0)
    span = int((end - begin).total_seconds())
    target = begin + timedelta(seconds=random.randint(0, span - 1))
    delay = (target - now).total_seconds()
    if delay > 0:
        logging.info(f"随机等待 {int(delay)} 秒，将于 {target:%H:%M:%S} 开始阅读")
        time.sleep(delay)
    else:
        logging.info("已过随机启动窗口，立即开始阅读")


def run_job():
    wait_until_random_start()
    logging.info("开始执行定时阅读任务...")
    try:
        # 以子进程运行 main.py，以保持运行环境的独立和纯净
        subprocess.run(
            [sys.executable, "main.py"],
            capture_output=False,
            check=True
        )
        logging.info("定时阅读任务执行成功。")
    except subprocess.CalledProcessError as e:
        logging.error(f"定时任务执行失败，退出码：{e.returncode}")
    except Exception as e:
        logging.error(f"运行任务时发生异常: {e}")

if __name__ == "__main__":
    cron_schedule = os.getenv("CRON_SCHEDULE", "0 1 * * *")
    timezone = os.getenv("TZ", "Asia/Shanghai")
    
    logging.info(f"使用时区: {timezone}")
    logging.info(f"解析定时规则 (CRON_SCHEDULE): {cron_schedule}")
    
    try:
        # 将 cron 表达式解析为 CronTrigger 参数
        # 标准 cron 格式为: 分 时 日 月 周
        fields = cron_schedule.strip().split()
        if len(fields) != 5:
            raise ValueError(f"无效的 cron 表达式，必须包含 5 个字段: {cron_schedule}")
            
        trigger = CronTrigger(
            minute=fields[0],
            hour=fields[1],
            day=fields[2],
            month=fields[3],
            day_of_week=fields[4],
            timezone=timezone
        )
        
        scheduler = BlockingScheduler()
        scheduler.add_job(run_job, trigger)
        
        # 计算下一次运行时间并记录日志
        next_run = trigger.get_next_fire_time(None, datetime.now(trigger.timezone))
        logging.info(f"调度器已启动。下一次任务执行时间: {next_run}")
        
        scheduler.start()
    except Exception as e:
        logging.critical(f"启动调度器失败: {e}")
        sys.exit(1)
