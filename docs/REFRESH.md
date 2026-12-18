# WXREAD_CURL_BASH 自动续期

给这个 fork 加一个定时任务：**每 7 天自动刷新 `WXREAD_CURL_BASH`**，
登录态彻底失效时主动推送提醒，提醒你重新抓包。

`main.py`、`push.py`、`config.py`、`.github/workflows/deploy.yml` **一行都不用改**。

---

## 为什么能全自动

看源码可以确认两件事：

1. `config.py` 的 `convert()` 只从 curl 里正则提取 **headers 和 cookie**，请求体用的是
   `config.py` 里写死的 `data` 模板，curl 里的 body 根本不参与。
2. `main.py` 每次请求都自己重算 `ts` / `sg` / `s`，并且启动时会 POST
   `/web/login/renewal` 拿新的 `wr_skey`。

所以"更新这个变量"= **只把 curl 里的 cookie 换成新的 `wr_skey`**，签名、body、headers 全都不动。
不需要跑浏览器，也不怕官网改签名算法。

```
旧 curl --解析--> cookies --renewal--> 新 wr_skey --回填--> 新 curl --写回--> Secret
```

---

## 文件说明

| 路径 | 作用 |
| --- | --- |
| `tools/refresh_curl.py` | CI 里跑：解析 → 续期 → 真发一次 read 校验 → 重新拼 curl |
| `tools/capture_curl.py` | 本地跑：登录态死掉后，用浏览器重新抓包 |
| `.github/workflows/refresh-curl.yml` | 每天跑一次，满 7 天才真正执行 |

原来的 `deploy.yml` 照常读 `secrets.WXREAD_CURL_BASH`，无需改动。

---

## 一次性配置

### 1. 加一个 PAT

`gh secret set` 需要仓库管理员权限，`GITHUB_TOKEN` 没有，所以必须给一个 PAT。

Settings → Developer settings → **Personal access tokens (fine-grained)**，只授权这一个仓库：

| 权限 | 级别 |
| --- | --- |
| Secrets | Read and write |
| Variables | Read and write |
| Metadata | Read |

（classic PAT 勾 `repo` 即可。）

存成 secret：**`GH_PAT`**。

### 2. 确认 workflow 已启用

Actions 页面如果有 "I understand my workflows, go ahead and enable them" 的提示，
要点一次。不点的话定时任务永远不会跑。

### 3. 手动跑一次验证

Actions → `refresh-wxread-curl` → Run workflow（默认勾了 force，跳过 7 天门控）。
日志里应该看到：

```
[refresh] 当前 wr_vid=已获取  wr_skey=ab***
[refresh] 续期成功，新 wr_skey=cd***
[refresh] 校验结果：succ=1, synckey=564589834
[refresh] 已写出 new_curl.bash（xxx 字节）
WXREAD_CURL_BASH 已更新
```

---

## 登录态彻底失效怎么办

workflow 失败时会走 `push.py` 推一条提醒（复用你已有的 `PUSH_METHOD`）。这时本地重抓：

```bash
pip install playwright requests
python tools/capture_curl.py
```

脚本会拉起 Chrome：没登录就微信扫码，然后自动搜索《三体》→ 打开 → 点下一页 →
截获 `/web/book/read`，把 curl 打到控制台并写入 `wxread_curl.bash`。
整段复制，粘贴回 `WXREAD_CURL_BASH` 即可。

`.userdata/` 是浏览器用户目录，留着可以复用登录态，下次不用再扫码（已在 `.gitignore` 里）。

---

## 隐私相关

这个仓库是**公开**的，所以：

- **cookie 全程不落盘到 git**。curl 里是完整的账号凭证，只能存在 Secret 里。
  `wxread_curl.bash`、`new_curl.bash`、`.userdata/` 都已加入 `.gitignore`。
- **日志脱敏**。公开仓库的 Actions 日志是公开的，`refresh_curl.py` 只打印 `wr_skey` 的前 2 位
  （和 `main.py` 的做法一致），`wr_vid` 只输出"已获取/缺失"，不会泄露账号标识。
- **提交邮箱用 noreply**。避免把真实邮箱写进公开的 commit 历史。
  建议在 GitHub Settings → Emails 里勾上 *Keep my email addresses private* 和
  *Block command line pushes that expose my email*。
- **PAT 不进仓库**。`GH_PAT` 只存在于 Secrets，workflow 里通过 `${{ secrets.GH_PAT }}` 引用，
  GitHub 会在日志里自动打码。
- **阿里云脚本不含任何凭证**。`aliyun/*.sh` 只从容器环境变量和 compose 读取，代码里没有
  cookie / token；含 cookie 的 `docker-compose.yml` 不入库、文件权限 600。

---

## 阅读任务的定时会被 GitHub 静默停掉

`wxread`（`deploy.yml`）的 schedule 在 2026-10-08 之后连续 56 天没触发，`workflow` 状态却是
`active`、cron 也在，属于 GitHub 侧对 fork 定时任务的静默停用，不会通知。

所以 `refresh-curl.yml` 里加了一层看门狗：每天检查一次 `deploy.yml` 最近一次 completed run 的时间，
**超过 48 小时就自动补跑一次**；只有补跑也失败时才推送提醒。

补跑用的是 `gh workflow run deploy.yml`，需要 `GH_PAT` 带 **Actions: Read and write** 权限。
没给这个权限也不影响看门狗检测，只是补跑会失败并转为推送提醒。

---

## 几个坑

- **7 天不是 `cron: 0 3 */7 * *`**。那个表达式在月末会跳日子，所以这里用每天跑 + 读
  `WXREAD_REFRESH_AT` 变量判断是否满 7 天。
- **secret 读不回明文**。CI 里能用 `secrets.X`，但没有任何接口能读出明文，所以"上次刷新时间"
  只能存在 **Variables** 里（`WXREAD_REFRESH_AT`）。
- **免费 runner 连续 60 天无提交会停掉定时任务**。这个仓库本来每天有阅读任务在跑，
  一般不会触发；如果阅读任务也挂了，记得回来看一眼。
- 校验步骤会真发一次 read 请求，相当于多读 30 秒，不影响阅读时长统计。
- **`read` 会间歇性只返回 `{"succ": 1}`，没有 `synckey`**。这不代表 cookie 失效——
  `main.py` 遇到这种情况会用 `fix_no_synckey()` 自己修，所以校验只要 `succ == 1` 就算通过，
  不要用 `synckey` 作为判断依据。

---

## 阿里云部署（当前主力）

GitHub Actions 的 schedule 会被静默停用（见上），所以日常运行放在一台阿里云 VPS 的 docker
容器里，GitHub 只留代码和手动触发的余地。

| 路径 | 作用 |
| --- | --- |
| `aliyun/refresh-curl.sh` | 每天 03:30：从容器环境变量取当前 curl → `tools/refresh_curl.py` 续期 → 写回 `docker-compose.yml` → 重建容器 |
| `aliyun/watchdog.sh` | 每天 08:30 / 10:30：检查当天有没有跑过阅读任务，没跑就补跑并推送 |

宿主机 crontab：

```
30 3 * * *  /opt/wxread/refresh-curl.sh >/dev/null 2>&1
30 8 * * *  /opt/wxread/watchdog.sh >/dev/null 2>&1
30 10 * * * /opt/wxread/watchdog.sh >/dev/null 2>&1
```

和 GitHub 版的区别：curl 存在 `docker-compose.yml`（权限 600，不入库），脚本用
`docker inspect wxread` 读容器环境变量，写回后 `docker compose up -d --force-recreate`。

踩过的坑：

- **`docker compose up -d --build` 不会构建**。compose 里只有 `image: wxread:local` 没有 `build:`
  段，`--build` 是空操作，容器跑的还是旧镜像。要手动 `docker build -t wxread:local .` 再
  `docker compose up -d --force-recreate`。
- **`docker exec -d` 的输出不会进 `docker logs`**。补跑要把 stdout 重定向到容器 PID 1：
  `docker exec -d wxread sh -c 'python main.py >> /proc/1/fd/1 2>&1'`，否则看门狗下一轮认不到，
  会重复补跑。
- 补跑是安全的：`main.py` 配了 `DAILY_TARGET_MINUTES` + `WEREAD_API_KEY`，今日已达标会直接跳过。
- **`main.py` 会把最新 cookie 写回 `/app/state/cookie.json`**（compose 挂载 `/opt/wxread/state`），
  `refresh-curl.sh` 续期时优先读它。否则 compose 里的 `wr_skey` 会被 `main.py` 每次启动的
  renewal 轮换掉，03:30 的续期脚本拿着旧值必然失败（2026-12-18 就是这样把登录态拖死的）。
- 看门狗判断"今天成功"用 `定时阅读任务执行成功` / `阅读脚本已完成`，不能只看"是否启动"——
  否则任务启动后失败也会被当成正常。
