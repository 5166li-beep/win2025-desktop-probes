# Windows 2025 桌面探针

在一次性 Windows x64 机器上编译一个通用探针，先查发布包的静态依赖，再用真实 Win32 API 做四组实验。只使用自建窗口、合成按键和临时测试数据。无需仓库密钥。

**先看边界。** [windows-2025 镜像](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md) 是 Windows Server 2025。它与 Windows 11 24H2 同属 26100 构建系列，桌面外壳、输入法和会话条件可能不同。以报告里的实际 OS 和镜像版本为准。运行器能启动进程，仍有可能拿不到输入桌面、前台或插入光标。此时报告为 `BLOCKED`，任务返回失败。

## 费用与隐私

- [GitHub 标准托管运行器](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)在公开仓免费且不限分钟。私有仓依赖账号的剩余额度。缓存、Artifact 及其他共享存储有各自的[计费规则](https://docs.github.com/en/billing/concepts/product-billing/github-actions)。这里使用标准机、短期报告、无付费服务。要严格控制支出，先查看账号用量和预算，确认超额会停用付费使用。YAML 不能替账号保证零账单。
- 公开仓的源文件、日志和报告可被他人看到。只允许独立的通用验证仓。不要放入产品、账号资料、私有依赖或本机数据。示例命令只建空仓，不上传任何本地文件。禁止上传的环境应停留在本地检查阶段。
- 自动任务仅有仓库读取权限，签出后不保留凭据。缓存为该次云机获取的 Rust 工具链、公共依赖索引和下载包。报告只上传 JSON 和 Markdown，不上传可执行文件、屏幕、原剪贴板、凭据内容或用户按键。

## 从空仓到报告

以下命令在已登录 GitHub CLI 的终端使用。将 `OWNER` 换成自己的账号或组织。按需二选一建空仓，每种只需一条命令。

```sh
gh repo create OWNER/win-probe-lab --public
# 或者
gh repo create OWNER/win-probe-lab --private
```

空仓没有工作流。以下步骤假定远端默认分支已经通过获准的方式具备本项目完整结构，包括隐藏的 `.github`、两个 Cargo 清单、`Cargo.lock`、`crates` 和 `scripts`。检查仓库 Settings → Actions 已允许官方 Actions。每次 push 自动运行，同一分支有更新会取消旧任务。也可在 Actions → Windows 2025 probes → Run workflow 手动运行。手动触发要求[默认分支已有工作流](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)。

```sh
REPO=OWNER/win-probe-lab
gh workflow run win2025-probe-ci.yml -R "$REPO"
gh run list -R "$REPO" --workflow win2025-probe-ci.yml --limit 5 --json databaseId,headSha,status,conclusion,createdAt
```

按提交和时间选中目标 `databaseId`，换掉下面的数字。失败时也继续执行下载命令。报告保留 1 天，重跑时按 `attempt` 区分。

```sh
RUN=123456789
gh run watch "$RUN" -R "$REPO"
ATTEMPT=$(gh run view "$RUN" -R "$REPO" --json attempt --jq .attempt)
OUT="reports/$RUN-$ATTEMPT"
gh run download "$RUN" -R "$REPO" -n "win2025-probes-$RUN-$ATTEMPT" -D "$OUT"
cat "$OUT/report.md"
python3 -m json.tool "$OUT/report.json"
```

在网页 Summary 可直接读简报。先核对 `commit`、`run`、`attempt`、`image_version`、`binary_sha256`，再看 `checks` 中各行的 `status` 和 `data`。生成报告前后复核同一 EXE 的 SHA-256。只有全部行均为 `PASS` 才算这次云机通过。构建、DLL、静态编解码器或桌面前提不满足时，后续标为 `BLOCKED`。单组失败会继续运行其余独立组。每组独立进程最多 30 秒。取消、整机超时或签出失败可能没有报告，可用 `gh run view "$RUN" -R "$REPO" --log-failed` 查日志。

## 验收门槛

| 报告项 | 什么算通过 |
|---|---|
| build | Rust 1.93.1 MSVC x64、锁定依赖，`cargo check --workspace --all-targets`、`cargo test --workspace`、静态 Release 构建全部成功。 |
| dependencies / codec | `+crt-static` 生效，启用 `static-opus`，实际读到 libopus 版本且能创建、销毁解码器。dumpbin 普通导入和延迟导入只能有清单内的系统库或 API Set。遇到 opus、VCRUNTIME、MSVCP、动态 UCRT、未知库、同目录遮蔽、空或截断输出均失败。 |
| desktop | 能打开输入桌面，前台为自建宿主，焦点及插入光标都属于其 EDIT。 |
| 1 · hotkeys | `IsWow64Process2` 返回 nativeMachine 0x8664、processMachine 0。读取当前布局并扫描 BMP 的 Ctrl+Alt 映射。低级钩子安装和卸载成功。Right Alt 按下和抬起都被拦截，菜单命令为 0。单按 Caps 不切换，Shift+Caps 两个消息到达编辑框，恢复初始状态。Ctrl+Win 配对后，在任一键抬起前观察到 0xFF 的按下和抬起。全程无失焦。 |
| 2 · capsule | 四个扩展样式齐全，GDI+ 离屏绘制并更新分层窗口，WM_MOUSEACTIVATE 返回 MA_NOACTIVATE。SendInput 实点按钮 10 次，10 对消息全部命中，10 次前台、焦点及插入光标坐标不变，失焦事件为 0。记录同进程宿主和胶囊合计工作集 `rss_mb`，单位 1,000,000 字节，无自定内存上限。 |
| 3 · privacy | ES_PASSWORD 和 UIA IsPassword 均识别正确，密码框 1/1 拒绝，普通框 1/1 放行。进程名测试黑名单和标题分别能单独拦截。每次属性查询严格小于 180 ms。中英日葡及表情按 UTF-16 完整回读，密码框保持空白。临时通用凭据由子进程比对，删除后复读必须得到 ERROR_NOT_FOUND。 |
| 4 · clipboard | 对前台进程读取 TokenIntegrityLevel 共 100 次，RID 一致，每次耗时均小于 50 ms，报告 P95 与最大值。文本写入后能回读和还原。另一次独立写入改变序列号后，过期还原必须被拒，新内容保持不变，最终恢复实验前状态。 |

## 这些结果能说明什么

- `windows` 用于 COM 和 UIA，`windows-sys` 用于 Win32 回调及原始句柄。纯判断在 `policy.rs`。热键只处理带本探针标记的注入事件。[VkKeyScanExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-vkkeyscanexw) 的 Ctrl+Alt 映射是 AltGr 线索。自动策略保护这类布局，受控测试另外强制验证单键路径。菜单与开始菜单防误触以命令、按键顺序和失焦事件为证据，未做画面识别。
- [UIA 在独立 MTA 线程运行](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-threading)。建连单独限时 5 秒，属性请求含元素定位，175 ms 开始超时保护，异常或超时停止输入。100% 仅针对本次样本。凭据使用唯一名称和会话级持久性，删除验证限于凭据 API 可见性。
- [SendInput 受 UIPI 限制](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput)。此处验证完整性读取和同级窗口输入，不覆盖管理员窗口注入、真实 IME 或浏览器。剪贴板只接受空或纯文本，遇到富文本、图片等会停止。空剪贴板先建立合成原文，结束恢复为空。每次还原在锁内比对[剪贴板序列号](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getclipboardsequencenumber)，外部改动优先保留。
- [dumpbin /dependents](https://learn.microsoft.com/en-us/cpp/build/reference/dependents?view=msvc-170) 核对这个 EXE 声明的依赖，不覆盖任意运行时代码加载或其他产品的安装包。新增系统导入先确认来源，再按名称更新脚本。可用 `pwsh -NoProfile -File scripts/check-dependencies.ps1 -SelfTest` 单独测解析器。
- 自动实测只适用于一次性隔离会话，会操作鼠标、热键、剪贴板和临时凭据。不要在日常桌面设置 `WIN_PROBE_DISPOSABLE=1`。只在 Windows 云机编译并运行该探针。

## 手动桌面诊断

`gh workflow run win2025-interactive-debug.yml -R "$REPO"` 只输出 OS、架构和会话信息，通常立即结束，30 分钟是强制上限。结束后托管 VM 回收。[GitHub 条款](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features)禁止用 Actions 提供远程桌面。此工作流不启动远程登录、不安装隧道。需要人眼检查 Chrome 或动画时，使用独立于 Actions 的自有隔离机，按文件注释限制访问和撤销授权。独立机的成本和资源清理不在本工作流内。
