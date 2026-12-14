# 中国移动云盘(139) Cloudreve 驱动 — 交接文档

> 最后更新：2026-11-03 22:55
> 仓库：`E:\code\go\cloudreve`（Cloudreve v4.14.0，branch `master`）
> 关联记忆文档：Mnemon `5986f730-4a04-499d-acc3-ad4b9168dee5`（标题「中国移动云盘(139) Cloudreve 驱动：直传实现与令牌管理」）

---

## 0. 一句话现状

驱动已完成并在真机跑通：浏览器**直传**到移动云盘对象存储，Cloudreve 服务器不接触文件内容；上传/下载/移动/重命名/删除/列目录全部可用。
**令牌续期与登录都已解决**：`/user/auth/refreshToken` 是明文 JSON，驱动内定时自动续期；令牌彻底过期时用 `contrib/yun139-login` 走**短信验证码登录**（滑块验证码自动求解）重新取令牌，不再需要抓包。

---

## 1. 设计约束（不可妥协）

| 约束 | 说明 |
|---|---|
| **必须浏览器直传** | 文件内容绝不经过 Cloudreve 服务器 |
| **不考虑中转上传** | 用户明确否决 Relay 方案 |
| **跨仓库不是障碍** | 允许改前端（已 fork 到 `assets/` 子模块并构建） |

由于移动云盘要求**创建上传会话时就提交全文件 SHA-256**，而 Cloudreve 的凭证接口拿不到文件内容，所以摘要只能由浏览器计算 —— 这是整个前端补丁存在的原因。

---

## 2. 代码地图

### 2.1 后端（本仓库，已改）

| 文件 | 改动 |
|---|---|
| `pkg/filemanager/driver/yun139/types.go` | **新增** API 数据结构 + `refreshTokenData` |
| `pkg/filemanager/driver/yun139/client.go` | **新增** HTTP 客户端、路径→fileId 解析、任务轮询、令牌过期检测、**`RefreshToken()` 明文续期**、`shouldRefreshToken()` 节流判断 |
| `pkg/filemanager/driver/yun139/login.go` | **新增** 登录：`SendSMSCode`(含滑块自动求解) / `SMSLogin` / `SliderCaptcha` / `DecryptLoginPayload` / `DetectChannel` |
| `pkg/filemanager/driver/yun139/qrlogin.go` | **新增** 扫码登录：`StartQRLogin` / `PollQRLogin`（端到端未验证） |
| `pkg/filemanager/driver/yun139/driver.go` | **新增** `driver.Handler` 实现 + **`RefreshStoredTokens()` 批量续期并回写** + **`ensureFreshToken()` 驱动入口同步续期**（见 §4.4） |
| `pkg/filemanager/driver/yun139/retry.go` | **新增** 传输层重试与本地文件占用等待：`withTransportRetry()` / `isFileOccupiedErr()` / `openFileWithOccupiedRetry()`（见 §4.6） |
| `pkg/filemanager/driver/yun139/operations_test.go` | **新增** 操作对齐测试：批量删除分组、递归列目录复用 ID、空文件拒绝、下载名、任务轮询（见 §4.7） |
| `pkg/filemanager/driver/yun139/*_test.go` | **新增** 10 组测试（含真机集成、真机续期、登录/解密）+ `retry_test.go` 重试/占用单测 |
| `contrib/yun139-login/main.go` | **新增** 登录 CLI，可写回存储策略 |
| `inventory/types/types.go` | 加 `PolicyTypeYun139 = "yun139"`；`PolicySetting` 加 `YunChannel` |
| `inventory/policy.go` | 加 `UpdateSecretKey()`（回写令牌 + 清缓存），抽出 `dropPolicyCache()` |
| `inventory/setting.go` | 默认设置加 `cron_yun139_token_refresh = @every 72h` |
| `pkg/setting/types.go` | 加 `CronTypeYun139TokenRefresh` |
| `application/application.go` | 注册 `cron_yun139_token_refresh` 定时任务 |
| `pkg/filemanager/manager/fs.go` | `GetStorageDriver` 加 yun139 分支 |
| `pkg/filemanager/fs/fs.go` | `UploadProps` 加 `ContentHash` / `ClientChunkSize` / `PartHashes` |
| `pkg/filemanager/fs/dbfs/upload.go` | **`PrepareUpload` 必须同步拷贝上述 3 字段**（坑，见 §7.1） |
| `service/explorer/upload.go` | `CreateUploadSessionService` 接收 `content_hash` / `chunk_size` / `part_hashes` |
| `service/admin/yun139.go` | **新增** 管理端验证码登录服务：`Yun139SendCodeService` / `Yun139LoginService` |
| `routers/controllers/admin.go` | **新增** `AdminYun139SendCode` / `AdminYun139Login` |
| `routers/router.go` | 新增 `GET /callback/yun139/:sessionID/:key`（**必须 GET**，见 §7.2）；新增 `POST /admin/policy/yun139/{sms,login}` |

### 2.2 前端（`assets/` 子模块，已改并构建）

| 文件 | 改动 |
|---|---|
| `src/api/explorer.ts` | `PolicyType` 加 `yun139`；`UploadSessionRequest` 加 3 字段 |
| `src/component/Uploader/core/uploader/base.ts` | 新增 `sessionExtras()` 钩子，并在 `run()` 中合并 |
| `src/component/Uploader/core/uploader/sha256.ts` | **新增** 可快照中间状态的 SHA-256 |
| `src/component/Uploader/core/uploader/yun139.ts` | **新增** 上传器（哈希 + 自适应分片 + PUT + 回调） |
| `src/component/Uploader/core/index.ts` | 注册 `case PolicyType.yun139` |
| `src/component/Admin/StoragePolicy/StoragePolicySetting.tsx` | `PolicyPropsMap` 加条目（**不加会崩页面**，见 §7.3）；yun139 挂上 `wizard` |
| `src/component/Admin/StoragePolicy/Wizards/Yun139/Yun139Wizard.tsx` | **新增** 添加策略向导：手机号 → 获取验证码 → 登录 → 自动填充并创建 |
| `src/api/api.ts`、`src/api/dashboard.ts` | 新增 `yun139SendSMSCode` / `yun139Login` 与相关类型；`PolicySetting` 加 `yun_channel` |
| `public/locales/{zh-CN,en-US}/dashboard.json` | 加 `policy.yun139*` 文案（含验证码登录相关） |

`contrib/yun139-frontend/` 保存了同一份补丁的独立副本（`sha256.ts` / `yun139.ts` / `README.md`），可另行应用到自己的 fork。

---

## 3. 协议关键事实（全部真机实测）

### 3.1 接口面板

API host：`personal-kd-njs.yun.139.com`，全 POST + 明文 JSON，网关 APISIX。
`hcy/*`（文件操作）**明文**；`user-njs.yun.139.com` 上的登录类接口中，`thirdlogin`/`querySpecTokenV2` 走 App 加密层，但 **`/user/auth/refreshToken` 是明文**（见 §4.3）。

| 操作 | 端点 | 备注 |
|---|---|---|
| 列目录 | `/hcy/file/list` | v1，游标分页 `nextPageCursor` |
| 新建文件夹 | `/hcy/file/create` | v1，`{name,parentFileId,type:"folder"}` |
| 创建上传 | `/hcy/file/create` | **v2**，见 §3.2 |
| 传分片 | `PUT <uploadUrl>` | `application/octet-stream`，Content-Length 必须精确 |
| 完成 | `/hcy/file/complete` | v2，`{contentHash,contentHashAlgorithm,fileId,uploadId}` |
| 下载 | `/hcy/file/getDownloadUrl` | 预签名 GET，900s |
| 移动 | `/hcy/file/batchMove` | → taskId，异步 |
| 重命名 | `/hcy/file/update` | `fileRenameMode:"refuse"` |
| 删除 | `/hcy/recyclebin/batchTrash` | → taskId，**仅移入回收站** |
| 任务轮询 | `/hcy/task/get` | Running / Succeed / Failed |
| 续期 | `user-njs` `/user/auth/refreshToken` | 明文，见 §4.3 |
| 发验证码 | `user-njs` `/user/sms/getSmsCode` | 明文；可能要求 `puzzleVerfycode`，见 §4.5 |
| 滑块验证码 | `user-njs` `/user/verfycode` | `puzzleLeft` 解密即答案，见 §4.5.2 |
| 短信登录 | `user-njs` `/user/thirdlogin` | `pintype=5`，响应 `data` 为 hex 密文 |
| 扫码登录 | `user-njs` `/user/thirdlogin` | `pintype=21`，见 §4.5.3（未验证） |

### 3.2 上传三要素

1. **contentHash**（全文件 SHA-256）**必填且服务端强校验**。错摘要 → complete 报 `04010327 文件内容摘要值不匹配`。
2. **分片 ≤ 100 个**。实测 100 通过、101 报 `04000002 分片信息列表数量不符合标准`。所以分片要随文件放大：
   ```
   chunkSize = size <= 8MiB*100 ? 8MiB : ceil(ceil(size/100)/64)*64
   ```
   实测 2.10 GiB → 21.50 MiB → 100 片，正常。
3. **`parallelHashCtx.h`** = 对**原始前缀字节、不含 padding** 做完整 64 字节块压缩后的 8 个 SHA-256 状态字（等价 OpenSSL `SHA256_CTX.h[0..7]`）。第 1 片不传 `h`，只需 `{partOffset:0}`。

### 3.3 其他实测规则

- 分片大小任意，**必须是 64 的整数倍**；尾片可不满，按**实际**大小声明 `partSize`/`end`（按名义大小报 `04000002`）。
- 秒传去重：内容已存在时 create 返回 `rapidUpload:true` 且不下发 partInfos。**写测试必须掺随机因子**，否则第二次跑被短路。
- 存储 host 动态分配（上传走呼和浩特、下载走东莞），**必须原样使用接口返回的完整 URL**；`t/u/ot/oi/f/ext/X-Amz-*` 全部参与签名。
- CORS 完全放开：任意 Origin 精确回显、允许 PUT、`Expose-Headers: ETag`。

### 3.4 最小请求头（实测二分）

必需：`Authorization: Basic base64("mobile:<手机号>:<token>")`、`x-yun-uni`、`x-yun-app-channel`（**须与令牌内嵌渠道一致**，缺则 `04000003`）、`x-yun-api-version`、`x-yun-net-type`、`x-yun-svc-type`、`x-yun-module-type`、`x-yun-client-info`、`x-yun-device-id`（后两者缺任一 → `04000005`）、`x-yun-user-agent`。

- 设备信息头**不校验**，驱动内置合成值，无需用户提供。
- **不要手动设 `Accept-Encoding: gzip`**，会阻断 Go 的透明解压。

---

## 4. 令牌与续期（已解决）

### 4.1 令牌结构

```
kUWd048U|1|RCS|1796295166463|B_zh58...
              └─ 第 4 段 = 毫秒时间戳 = 到期时间
```

样本：`1796295166463` → **2026-12-03 18:52:46**，有效期约 30 天。

### 4.2 已实现的防护

- `client.go: parseTokenExpiry()` 解析到期时间；
- `call()` 前置校验 + `CheckToken()` 在 `Put/Delete/List/Source/Token` 入口调用；
- 过期返回可读错误：`139 云盘登录令牌已于 YYYY-MM-DD HH:MM 过期，请用 contrib/yun139-login 或管理端「添加存储策略 → 中国移动云盘 → 验证码登录」重新登录，并更新该策略的令牌(SecretKey)`（code 40020）；
- 剩余 < 7 天写 Warning 日志。

**教训**：该错误原本被 `failed to prepare parent folder` 包装盖住，用户只看到无意义提示。新增驱动入口校验后才透出。

### 4.3 续期接口（**更正：明文，无需逆向加密层**）

原判断「请求体 64B、响应体 162B 全是密文」是错的——那是**别的接口**（`thirdlogin`/`querySpecTokenV2` 走 App 加密层）留下的印象。`refreshToken` 本身与 PC 客户端实现均为**明文 JSON**：

```
POST https://user-njs.yun.139.com/user/auth/refreshToken
Authorization: Basic base64("mobile:<手机号>:<令牌>")
x-yun-uni / x-yun-app-channel / x-yun-api-version ... 与文件接口相同
{"userDomainId":"<账号内部ID>"}
→ {"success":true,"code":"0000","data":{"token":"<新令牌>","expireTime":2592000}}
```

实测结论（2026-11-03 真机，两次连续刷新）：

| 项 | 结论 |
|---|---|
| 请求体 | 只需 `userDomainId`（即 `x-yun-uni` / BucketName） |
| 响应 | `data.token` 为新令牌，`expireTime` 固定 2592000（30 天） |
| 到期时间 | **滑动续期**：新令牌内嵌时间戳 = 刷新时刻 + 30 天（非固定截止） |
| 旧令牌 | 刷新后**仍可继续调用 `hcy/*`**（实测新旧令牌同时可用），因此续期是安全的非破坏操作 |
| 前置条件 | 仍需一个**未过期**的令牌才能换新（已过期只能重新抓包） |

### 4.4 已实现的自动续期

| 组件 | 说明 |
|---|---|
| `client.RefreshToken(ctx)` | 明文调用上述接口，校验新令牌形态后返回 |
| `inventory.UpdateSecretKey()` | 把新令牌写回 `storage_policies.secret_key` 并清 KV 缓存（驱动每次请求都按策略重建，无需额外刷新内存） |
| `yun139.RefreshStoredTokens()` | 遍历全部 `yun139` 策略逐个续期，单个失败只记日志不影响其它策略 |
| cron `cron_yun139_token_refresh` | 默认 `@every 72h`；注册于 `application.go` |
| 节流 `tokenRefreshThreshold = 20d` | 剩余 > 20 天直接跳过（本地判断，不发请求） |
| **入口同步续期 `ensureFreshToken()`** | **`Put/Delete/Source/Token/CompleteUpload/List` 入口统一调用：剩余 < 20 天时当场续期并回写，不等 cron** |

**入口续期的细节**（`driver.go`）：

- `ensureFreshToken()` 先做 `CheckToken()`（已过期直接报错），再用 `shouldRefreshToken()` 本地判断；剩余充足时零开销、不发请求。
- 续期失败**不阻断业务**：记 Warning 后继续用旧令牌（旧令牌未过期仍然可用）。
- 同一策略用进程内 `sync.Mutex`（`TryLock`）互斥，抢不到锁的请求直接跳过、不排队等网络；另用 `lastRefresh` 做 10 分钟兜底节流，避免回写数据库失败时每个请求都轮换一次令牌。
- 拿到锁后**绕过 KV 缓存重读策略**（`inventory.SkipStoragePolicyCache`）：若 cron 或其它请求已经轮换过，直接采用库里的新令牌，不重复续期。
- 回写成功后同样 `markRefreshed()`；cron 路径也共用这份节流状态。
- 新令牌通过 `Client.SetToken()` 即时替换 `Authorization` 与 `expiresAt`，本次请求的后继调用立刻生效。

**为什么还需要节流**：默认设置项只对**新建库**写入（`migrateDefaultSettings` 仅在 schema 版本变更时执行），已有库会落到 `Cron()` 的兜底值 `@hourly`。有了 20 天节流，即便每小时触发也只在临期时真正刷新一次（≈ 每 10 天一轮），不产生无谓的令牌轮换。

**剩余风险**：若服务停机超过 30 天，令牌过期后无法自动恢复，此时用 §4.5 的登录工具重新取令牌（不再是抓包）。

### 4.5 登录（补齐「彻底过期」的缺口）

令牌彻底过期后 `refreshToken` 无法再用（它需要未过期令牌）。链路改为走客户端登录接口，**已真机跑通短信登录**。

#### 4.5.1 短信验证码登录（主路径）

```
POST https://user-njs.yun.139.com/user/sms/getSmsCode
{"phoneNumber":"<手机号>","random":"<hex>","mode":0,"reqType":3,"clientType":"656"}

POST https://user-njs.yun.139.com/user/thirdlogin
{"clientType":"656","cpid":"277","dycpwd":"<短信验证码>","extInfo":{"ifOpenAccount":1},
 "loginMode":"0","msisdn":"<手机号>","pintype":"5","verType":"2","version":"8.9.2.20261026"}
→ {"success":true,"code":"0000","data":"<hex 密文>"}
```

| 项 | 值 |
|---|---|
| `clientType` / `cpid` | `656` / `277`（Windows PC；Mac `710`/`332`） |
| `pintype` | `5` 短信、`21` 扫码、`9` 账密、`19` SIM |
| 响应解密 | **AES-128-ECB / PKCS7**，密钥 `qPqDw263XgFgL3u8`，输入是 **hex**（`utils.js: decryptByAes`） |
| 解密后 | JSON：`token`、`userDomainId`、`account`、`authToken` 等 |

**两个致命细节（都踩过）**：

1. **登录接口必须用「登录前」的旧版请求头**：`x-yun-client-info` / `x-DeviceInfo` / `x-MM-Source` / `x-huawei-channelSrc` / `x-UserAgent: PC`。
   用登录后才启用的 `x-yun-*` 那套（含 `x-yun-device-id` / `x-yun-app-channel`）时，`thirdlogin` 只会回 `9999 登录失败`；换成旧版头立刻变成 `200059541 未找到设备的二维码信息` 这类有意义的业务码。
   原因在客户端 `utils.js: sendRequest`：`window.UserInfo.cutoverStatus == 1` 才切到 `x-yun-*` 分支，而登录时该标志尚未置位。
2. **字段名驼峰/小写不通用**：短信与扫码用 `clientType`；账密登录（`pintype:9`）用全小写 `clienttype`。

#### 4.5.2 滑块验证码：答案由服务端加密下发，可直接解

首次发码常被风控拦下：`200059554 请先获取滑块拼图验证码`。此时：

```
POST /user/verfycode  {"account":"<手机号>","type":2}
→ data.puzzleLeft  = base64( IV(16B) || 密文 )，AES-128-CBC，key = "CREATPUZZLE03F9A"，IV 就取密文前 16 字节
   解密即得答案明文，例如 "251"（无需图像识别！）
```

回传时 `puzzleVerfycode = base64( 固定IV || AES-128-CBC(答案) )`，固定 IV = `E526E1F3F9765444`，同一密钥，随 `getSmsCode` 一起提交即通过。
`data` 里另有 `puzzle` / `picture` / `picWidth` / `picHeight`，仅在需要可视化时用。

#### 4.5.3 扫码登录（已实现，端到端未验证）

```
二维码内容: https://yun.139.com/w/#/qrcLogin?dID=<32位大写HEX>-ENDIN&sID=<32位大写HEX>&cType=11&ver=<版本>
轮询: thirdlogin，pintype=21，dycpwd=<sID>，设备号须与二维码 dID 一致
```

实测：请求形态正确（返回 `200059541 未找到设备的二维码信息`），但用 App 扫码多次未能让服务端建立会话，轮询始终停在 200059541。结论：**App 扫码这条链路可能不是靠该 URL 注册会话**（网页版 `yun.139.com/w/#/qrcLogin` 可能另有上报动作），暂列为未验证，主用短信登录。

#### 4.5.4 实现与用法

| 位置 | 说明 |
|---|---|
| `yun139/login.go` | `SendSMSCode()`（自动过滑块）/ `SMSLogin()` / `SliderCaptcha()` / `DecryptLoginPayload()` / `DetectChannel()` |
| `yun139/qrlogin.go` | `StartQRLogin()` / `PollQRLogin()`（扫码，未验证） |
| `service/admin/yun139.go` | 管理端 API：`POST /admin/policy/yun139/sms`（发码）、`POST /admin/policy/yun139/login`（换令牌 + 探测渠道） |
| `Wizards/Yun139/Yun139Wizard.tsx` | 管理端「添加策略」向导：手机号 → 获取验证码 → 登录 → 自动填充 → 创建 |
| `contrib/yun139-login/main.go` | CLI：发码 → 输入验证码 → 登录 → 探测渠道 → 写回存储策略 |

**管理端 UI（推荐）**：`/admin/policy` → 添加存储策略 → 中国移动云盘 → 填名称与手机号 → 获取验证码 → 输入验证码 → 登录（成功后显示渠道号与令牌到期时间）→ 创建。
登录失败、短信失败都会把服务端原始错误码显示在表单里。

```powershell
cd E:\code\go\cloudreve

# CLI 一步到底（发码后交互输入验证码）
go run ./contrib/yun139-login -phone 13337121250 -db data\cloudreve.db -policy-id 2

# 或分两步（便于脚本/远程）：先发码
go run ./contrib/yun139-login -phone 13337121250 -send-only
# 收到码后
go run ./contrib/yun139-login -phone 13337121250 -code 123456 -db data\cloudreve.db -policy-id 2

# 只取值不改库：去掉 -db；脚本消费：加 -json
```

写回内容是 `access_key`(手机号) / `secret_key`(令牌) / `bucket_name`(账号内部 ID) 与 `settings.yun_channel`，其余 settings 字段原样保留。**改完需重启 Cloudreve** 让策略缓存（KV）失效。

真机验证记录（2026-11-03）：手机号 `13337121250` → 自动解滑块（答案 251）→ 短信 `403620` → 令牌 `1796307085739`（2026-12-03 到期）→ 渠道探测 `10200153` → 写入策略；`hcy/file/list` 正常。
管理端接口验证：以 admin 会话调 `yun139/sms` 与 `yun139/login`，分别返回 `05010047 手机号格式错误` 与 `9441 验证码不正确`，证明路由与服务已通。

### 4.6 断网重传与本地文件占用等待（`retry.go`）

对齐官方客户端的两类韧性行为（`libcloud.so` 中的 `m_retryCount` / `m_retryDelay` / `CLOUD_ERR_LOCALFILE_OCCUPIED` / `CLOUD_ERR_SLICE_UPLOAD_RETRY_FAILED`）：

| 场景 | 判定 | 策略 |
|---|---|---|
| 断网、超时、连接重置 | `net.Error` / `io.EOF` / `os.ErrDeadlineExceeded` | 指数退避重传，300ms 起、封顶 8s、最多 5 次 |
| 网关 5xx、429、408 | `*transientError`（`call` 与 `putPartOnce` 内分类） | 同上，由上层重传 |
| 业务错误（参数、摘要不符、空间不足） | `*apiError` | **不重试**，直接返回 |
| 本地文件被占用 | `syscall.Errno`：Windows 32/33(/5)、类 Unix 11/13/16 | 独立等待额度：1s 起、封顶 15s、最多 30 轮（约 6 分钟），不消耗普通重试次数 |

**只对幂等操作重试**：分片预签名 PUT（同分片重复写入是覆盖语义）、`callRead` 包装的只读接口（列目录 / 取下载地址 / 任务轮询）。
`CreateFile`、`CreateFolder`、`Trash`、`Move`、`CompleteFile` 仍走 `call` 不自动重发——重发可能在云端留下重复占位对象或重名目录。
`PutPart` 重传前会把 `io.Seeker` 复位到分片起点；读取器不可回退时不做重试，避免发出截断数据。

`Driver.Put` 的中转路径用 `openFileWithOccupiedRetry()` 打开临时文件：刚写完的临时文件可能被杀软/索引器短暂独占，等待解除后再读，而不是直接判失败。

### 4.7 其他操作对齐（2026-11-04 复核）

| 操作 | 对齐前 | 对齐后 |
|---|---|---|
| 空文件上传 | 0 字节仍构造 1 个 `partSize=0` 的分片，由云端回 `04000002` | `Put` / `Token` 入口直接拒绝，报「不支持上传空文件」。依据：PC 客户端字符串 `The file size is 0, and uploading failed` |
| 批量删除 | 逐文件 `Lookup`，每个路径都从根逐级解析并翻页，开销 O(文件数 × 深度) | 按父目录分组，每个父目录只解析一次、只列一次；同一目录下 N 个文件从 2N 次列目录降到 2 次 |
| 递归列目录 | 每个子目录用路径重新调用 `List`，再从根逐级解析，开销 O(深度²) | 新增 `listDirByID()`，直接复用父列表返回的 `fileId` 展开，每个目录恰好列一次 |
| 异步任务轮询 | 固定 60 × 500ms = 30s，大批量移动/删除会被误判超时（此时云端其实已执行成功） | 总预算 3 分钟，间隔按已等待时长从 300ms 放宽到 3s |
| 下载文件名 | 恒用云端条目名，忽略 `GetSourceArgs.DisplayName`（与其他驱动行为不一致） | 指定 `DisplayName` 时优先使用，未指定回退条目名 |
| 秒传清理 | —（复核确认无问题） | 秒传响应 `uploadId: null`，`CompleteUpload`/`CancelToken` 因此自动短路，不会误删已存在对象 |
| 完成后会话 | —（复核确认无问题） | `CompleteUpload` 成功后从 KV 删除会话，`CancelToken` 不会再清理已完成文件 |

**仍存在的差距**：分片预签名地址在创建会话时一次性下发，若大文件上传耗时超过地址有效期，前端重试会持续失败。官方客户端遇到该情况会重新申请上传地址（`bNeedGetUploadUrl` / `get upload url again`），当前接口没有"续签分片地址"的能力，需要新增一个刷新凭证的 API 才能对齐。


---

## 5. 逆向进展（PC 客户端）

### 5.1 已确认事实

| 项 | 结论 |
|---|---|
| 安装包 | `E:\sysDownloads\mCloud-8.9.2-001.exe`，145.47 MB，**NSIS 安装器**（PE 存根仅 127KB，余下 145MB 为压缩载荷） |
| 已解压路径 | `E:\sysDownloads\mCloud-8.9.2-001\app`（420.7 MB / 355 文件） |
| 应用类型 | **Electron**（`chrome_*.pak`、`icudtl.dat`、`resources.pak`、`app.asar`、Electron LICENSE） |
| 主程序 | `mCloud.exe` 130 MB（Electron 壳） |
| 业务代码 | `resources/app.asar` **101.2 MB**，3783 文件，`package.json` → `main: ./out/main/index.js`，`/out` 占 81.5 MB |
| 原生库 | `yunSync.dll` 10.87 MB、`cloud.dll` 6.88 MB（Qt5）、`survey.dll`、Qt5GUI/Core/Widgets |
| 反调试/加固 | **未发现**（无 UPX/VMProtect/Themida 标记；主 exe 里的 Qt6/SM4 字符串在压缩载荷中，非壳） |

> 关键判断：**JS 层通常混淆较轻，比逆原生 DLL 划算得多**。优先从 `app.asar` 的 `/out` 入手。

### 5.2 asar 解析方法（已验证可用）

`app.asar` 格式（无需任何工具）：

```
offset 0   : uint32 = 4
offset 4   : uint32 = headerSize (含末尾对齐)
offset 8   : uint32 = headerSize - 8
offset 12  : uint32 = headerJsonLength   ← 本例 981642
offset 16  : header JSON (UTF-8)
dataStart  = align4(16 + headerJsonLength)  ← 本例 981660 (0xefa9c)
```

JSON 树中每个文件节点为 `{ "size": n, "offset": "<相对 dataStart 的十进制字符串>" }`。
已用 `package.json` 验证读取正确。

### 5.3 结论（已完成，无需继续逆向）

按上述方法扫完 `app.asar` 后确认：

| 发现 | 结论 |
|---|---|
| `/out/renderer/**` 为**明文 JS**（2314 个 js/json/html，34.9 MB） | 可直接读 |
| `/out/main/*.jsc` 为 **V8 字节码**（`bytecode-loader.cjs` 用 `vm.Script` + cachedData 加载） | 主进程逻辑不便直读，但本次不需要 |
| 续期调用点 | `out/renderer/js/index.*.js`：`this.$apiServer.auth.refreshToken({userDomainId: window.userDomainId})` → `e.data.token` |
| 加密层 | **不涉及**。`Utils.sendRequest()` 对 `{type:"json"}` 就是 `JSON.stringify` 明文 POST；`decryptByAes` 只用于 `thirdlogin` 等登录响应 |

因此「refreshToken 整包加密」不成立，纯 Go 复刻成本极低——已在驱动内实现并真机验证。
`thirdlogin`/`querySpecTokenV2` 的 App 加密层（CryptoJS AES-ECB/CBC + JSEncrypt RSA）仍存在，但续期不需要它。

登录侧另外三个关键发现（都已落进代码）：

| 发现 | 影响 |
|---|---|
| `sendRequest` 按 `UserInfo.cutoverStatus == 1` 切换两套请求头 | 登录请求必须发「登录前」那套（`x-MM-Source` / `x-huawei-channelSrc` / `x-UserAgent` 等），否则只会得到 `9999 登录失败` |
| 滑块答案由 `data.puzzleLeft` 加密下发（key `CREATPUZZLE03F9A`，IV 取密文前 16 字节） | 验证码可程序化求解，无需图像识别 |
| `thirdlogin` 的 `data` 是 hex 密文（AES-128-ECB，key `qPqDw263XgFgL3u8`） | 解密后即 `token` / `userDomainId` |

---

## 6. 构建与运行

### 6.1 前端（`assets/` 子模块）

```powershell
cd E:\code\go\cloudreve
git submodule update --init assets
cd assets
npm install --legacy-peer-deps      # 本机无 yarn；官方脚本用 yarn，npm ci 会因 peer 冲突失败
npm run build                       # 只跑 vite build；不要用 build-prod（上游有 137 个历史 tsc 错误）
```

### 6.2 打包 + 编译

```powershell
cd E:\code\go\cloudreve
# version.json 必须与 constants.BackendVersion 一致，且不能带 BOM
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText("$PWD\assets\build\version.json", '{"name":"cloudreve-frontend","version":"4.14.0"}', $utf8NoBom)
if (Test-Path application\statics\assets.zip) { Remove-Item application\statics\assets.zip -Force }
tar -C . -a -cf application\statics\assets.zip assets/build     # 前缀必须是 assets/build
go build -trimpath -o cloudreve.exe .
```

### 6.3 运行

```powershell
.\cloudreve.exe -w          # 数据落在 .\data（sqlite）
```

- 端口 `:5212`
- 开发账号：`admin@test.local` / `Admin123456`（首个注册用户自动进 Admin 组）
- 存储策略 id=2 类型 `yun139`；管理组 id=1 的默认策略已指向它

### 6.4 存储策略配置

| 字段 | 值 |
|---|---|
| 类型 | `yun139` |
| Server | `https://personal-kd-njs.yun.139.com`（可留空） |
| AccessKey | 手机号 |
| SecretKey | 登录令牌 |
| BucketName | 账号内部 ID（即 `x-yun-uni`） |
| 路径规则 | `dir_name_rule=/cloudreve/{uid}/{path}`、`file_name_rule={uid}_{randomkey8}_{originname}` |
| **不要开中转** | `settings.relay` 必须 false |

---

## 7. 已踩过的坑（务必先读）

1. **`PrepareUpload` 逐字段拷贝 props**
   在 `fs.UploadProps` 加字段后，必须同步加到 `pkg/filemanager/fs/dbfs/upload.go` 的 `&fs.UploadProps{...}`。
   否则 `Token()` 能拿到（用请求对象），但持久化会话里没有 → `CompleteUpload()` 报 `missing content hash`。

2. **回调路由必须是 GET**
   前端 `sendS3LikeCompleteUpload` 打 `GET /callback/{policyType}/{sessionID}/{key}`，用 GET 可让前端零新增 API。

3. **`PolicyPropsMap` 缺条目会让 `/admin/policy` 整页崩**
   `PolicyPropsMap` 类型是 `Record<PolicyType, PolicyProps>`，新增 `PolicyType` 后不补条目 →
   `TypeError: Cannot read properties of undefined (reading 'name')`。
   补上后 `tsc` 会在编译期强制检查，不会再漏到运行时。

4. **管理端设默认策略要传 `edges.storage_policies.id`**
   `inventory/group.go` 的 `Upsert` 读 `group.Edges.StoragePolicies.ID`，**不读** `storage_policy_id`。
   另：更新策略时必须带齐 `secret_key`，漏了会被清空。

5. **`assets.zip` 内前缀必须是 `assets/build`**
   `application/statics/statics.go` 用 `fs.Sub(statics, "assets/build")`。

6. **`version.json` 不能带 BOM**
   PowerShell 5.1 的 `-Encoding utf8` 会写 BOM → 启动报 `invalid character '\ufeff'`。

7. **PowerShell 重写含中文的 UTF-8 文件会破坏换行/编码**
   本次已因此把 `.e2e.js` 写坏过一次。改文件一律用编辑器工具，不要用 shell 重定向。

8. **错误包装会掩盖真实原因**
   凡是在驱动入口处能判定的错误（如令牌过期），要提前返回，别让它被后续的 `failed to prepare parent folder` 之类包装吞掉。

9. **前端改动后浏览器仍显示旧文案/旧页面**
   构建产物里明明有新 key，页面却渲染出 `policy.yun139SmsLogin` 这种裸 key——是 Service Worker 预缓存了 `locales/*.json`。硬刷新（Ctrl+Shift+R）或关掉该站点所有标签重开即可。
   另外注意 `statics.go`：若 `data/statics` 目录存在，**会优先用该目录而不是内嵌 zip**，升级前端后要删掉它。

10. **中文 JSON 不能用 PowerShell `ConvertFrom-Json` 校验**
    `dashboard.json` 里有 `appid`/`appID` 这类大小写重复的 key，PowerShell 直接报 DuplicateKeys；用字符串匹配验证即可。

---

## 8. 错误码速查

| code | 含义 | 常见原因 |
|---|---|---|
| `0000` | 成功 | — |
| `04000002` | 请求参数不合法 | 分片列表 >100、尾片按名义大小声明、contentHash 缺失 |
| `04000003` | 参数错误 | 缺 `x-yun-app-channel` 或渠道不匹配 |
| `04000005` | 认证失败 | 缺 `x-yun-client-info`/`x-yun-device-id`；令牌过期 |
| `04000014` | 系统服务调用错误 | 分片哈希状态错误（典型：padding 被算进状态） |
| `04010327` | 文件内容摘要值不匹配 | contentHash 与实际内容不一致 |
| `40020` | 驱动侧令牌过期（自定义） | 见 §4.2 |

---

## 9. 测试

```powershell
$env:YUN139_PHONE = "<手机号>"
$env:YUN139_TOKEN = "<令牌>"
$env:YUN139_UNI   = "<账号内部ID>"
go test ./pkg/filemanager/driver/yun139/ -v -count=1
```

覆盖：
- `TestIntegrationDriverTokenDirect` — Token → PUT 分片 → CompleteUpload → 下载逐字节比对（真实驱动路径）
- `TestIntegrationMultipartDirect` — 裸多分片
- `TestIntegrationRoundTrip` — 中转兜底路径
- `TestSha256StateMatchesDigest` — 哈希状态提取正确性
- `TestParseTokenExpiry` / `TestCheckExpiry` — 令牌过期检测
- `TestShouldRefreshToken` — 续期节流判断（纯本地）
- `TestClientSetToken` — 续期后替换令牌会同步刷新认证头与到期时间
- `TestEnsureFreshToken` — 入口续期决策：有效期充足零开销、临期但缺依赖只告警不阻断、已过期仍报错
- `TestEnsureFreshTokenRotates` / `TestEnsureFreshTokenAdoptsRotated` — 入口续期全链路（httptest 假服务 + 假存储）：轮换 + 回写 + 二次进入不重复；库中已有新令牌时直接采用
- `TestRefreshThrottle` — 进程内续期节流与按策略分锁
- `TestBackoffDelay` / `TestIsRetryableTransportErr` / `TestIsFileOccupiedErr` — 退避计算、瞬时故障与业务错误的区分、跨平台占用判定
- `TestWithTransportRetry*` — 重试成功、次数用尽、业务错误不重试、取消即中止
- `TestPutPartRetriesAndRewinds` / `TestPutPartDoesNotRetryBusinessStatus` — 分片 PUT 断网重传且读取器复位；非瞬时状态码不重试
- `TestCallReadRetriesGatewayError` / `TestCallClassifiesGatewayStatus` — 网关 5xx 分类与只读接口重试
- `TestOpenFileWithOccupiedRetry*` — 占用等待入口：文件不存在快速失败、正常文件直接打开
- `TestDeleteGroupsByParent` — 批量删除按父目录分组：3 次列目录完成 3 个文件 + 1 个不存在路径
- `TestListRecursiveReusesResolvedIDs` — 递归列目录每个目录只列一次，且相对路径/目录标记正确
- `TestPutRejectsEmptyFile` / `TestTokenRejectsEmptyFile` — 中转与直传都拒绝 0 字节文件
- `TestSourceUsesDisplayName` / `TestSourceFallsBackToEntryName` — 下载名优先 DisplayName、回退条目名
- `TestWaitTaskSucceedsImmediately` / `TestWaitTaskRespectsContext` — 任务轮询即时返回与可取消
- `TestIntegrationRefreshToken` — **真机令牌续期**，默认跳过；`$env:YUN139_REFRESH="1"` 才跑，会打印新令牌供回写
- `TestDecryptLoginPayload` / `TestSMSLoginFlow` / `TestSMSLoginWithoutUni` / `TestSMSLoginAPIError` — 登录与解密（httptest 假服务，不触网）
- `TestCaptchaRoundTrip` / `TestSendSMSCodeWithCaptcha` — 滑块答案加解密与「命中 200059554 自动重发」
- `TestStartQRLogin` / `TestPollQRLogin` / `TestPollQRLoginTimeout` / `TestPollQRLoginExpired` — 扫码登录（未验证真机）

**注意**：集成测试会真实读写云盘，数据未掺随机因子时会被秒传短路（已通过 nonce 规避）。测试会在云盘根目录创建 `__cloudreve_go*` 目录，跑完请清理。

---

## 10. 素材与临时文件

| 路径 | 说明 |
|---|---|
| `E:\sysDownloads\middle.yun.139.com_2026_11_03_18_27_49.har` | 首份抓包（上传/下载/移动/重命名） |
| `E:\sysDownloads\上传删除新建文件夹清空回收站yun.139.com_2026_11_03_18_53_31.har` | 删除/新建目录/清空回收站 + 64MB 多分片 |
| `E:\sysDownloads\秒传_2026_11_03_19_35_42.har` | 秒传 |
| `E:\sysDownloads\大文件完整上传_2026_11_03_19_40_24.har` | 2.1 GB 多分片完整上传（含真实 PUT） |
| `E:\sysDownloads\mCloud-8.9.2-001\app` | 已解压的 PC 客户端 |

asar 解析要点（本次实测）：
- header JSON 长度在 **offset 12**，数据起点 `align4(16 + headerJsonLength)`；
- 节点 `offset` 是**十进制字符串**且相对数据起点；`unpacked:true` 的节点没有 offset（48 个，须跳过）；
- `/out/renderer/**` 明文 JS 可直接 grep；`/out/main/*.jsc` 是 V8 字节码，字符串仍在常量池但乱序，不适合直读。

大 HAR 为单行 JSON（Reqable 导出），**超过 Node 字符串上限**，必须流式扫描。

---

## 11. 待办

- [x] **续期接口已复刻**：`/user/auth/refreshToken` 为明文 JSON，驱动内已实现（见 §4.3/§4.4）
- [x] 驱动内实现令牌自动刷新 + 回写策略（cron `cron_yun139_token_refresh`）
- [x] **短信登录已实现并真机跑通**（见 §4.5）：彻底过期时用 CLI 重新取令牌，不再需要抓包
- [x] 滑块验证码自动求解（服务端加密下发答案，无需图像识别）
- [ ] 扫码登录端到端验证（代码就绪，App 扫码未能建立会话，见 §4.5.3）
- [ ] 真实 2 GiB 文件完整上传的耗时与稳定性验证（目前只验到 create 与地址下发）
- [x] 补一个 `yun139` 的「新建策略向导」表单：已内置**验证码登录**（手机号 → 短信 → 自动填充令牌/账号 ID/渠道号）
- [ ] 删除语义确认：目前只 `batchTrash`，不调 `recyclebin/clear`（会误清用户其它文件）
- [ ] 分享创建/转存、回收站还原未接入
- [x] 驱动入口剩余有效期 < 20 天时顺手同步刷新一次（`ensureFreshToken()`，见 §4.4；cron 仍作兜底）

---

## 12. 注意

仓库 remote 指向 **上游公共仓库** `github.com/cloudreve/cloudreve.git`，**不要 push**。改动均未提交，如需提交请先确认目标仓库/分支。

---

## 13. 桌面同步客户端（cloudreve/desktop）

网页直传靠前端算摘要，而桌面同步客户端走的是**同一个** `PUT /file/upload` 建会话接口；不提交 `content_hash` 时 `Token()` 会直接返回 `CodeInternalSetting`（「139 云盘直传需要客户端提交全文件 SHA-256」），即**任何 139 策略都无法被桌面端上传**。因此另需给桌面端补上同样的摘要计算。

| 项 | 值 |
|---|---|
| fork | `https://github.com/CyL-Cly/cloudreve-desktop`（分支 `feat/yun139`；`upstream` 指回 `cloudreve/desktop`） |
| 本地路径 | `E:\code\rust\cloudreve-desktop` |
| 技术栈 | Tauri + React，上传实现在 Rust 侧 `crates/cloudreve-sync` |

改动 4 个文件：

| 文件 | 改动 |
|---|---|
| `crates/cloudreve-api/src/models/explorer.rs` | `PolicyType` 加 `Yun139`（**不加会让所有含 `storage_policy` 的响应反序列化失败**）；`UploadSessionRequest` 加 `content_hash` / `chunk_size` / `part_hashes` |
| `crates/cloudreve-sync/src/uploader/providers/yun139.rs` | **新增**：分片大小选取、可导出中间状态的 SHA-256、分片 PUT（复用 s3 实现）、完成回调 |
| `crates/cloudreve-sync/src/uploader/providers/mod.rs` | 注册 `Yun139`：`from_api` / `from_str` / `as_str` / 分片上传 / 完成回调分支 |
| `crates/cloudreve-sync/src/uploader/mod.rs` | 建会话前解析目标策略（`get_file_info(extended=true)` + 按父目录进程内缓存），命中 139 时先算摘要再带字段建会话；校验服务端回显的 `chunk_size` 与摘要一致、拒绝客户端加密 |

要点：
- 分片规则与网页一致：`≥8MiB`、64 字节对齐、单会话 ≤100 片；`chunk_size` 由**客户端**先定，服务端原样回显。
- 摘要需读一遍文件（大文件共读两遍），代价与网页相同。
- 回调复用 `GET /callback/yun139/{sessionID}/{key}`；云盘侧 `/hcy/file/complete` 仍由服务端触发。
- 本机 cargo 会沿用系统代理设置（`127.0.0.1:8848`，Clash 未开时不可用），必须加 `NO_PROXY=*`；USTC 源返回 403，可用 `sparse+https://rsproxy.cn/index/`。

验证：`cargo check -p cloudreve-sync --all-targets` 零警告；`cargo test -p cloudreve-sync --lib` 的 6 个新单测全过（含与 `sha2` crate 逐长度对拍）。
**未验证**：真机端到端（需 MSIX 安装 + 真实 139 策略）。
**上游既有问题**（与本次改动无关）：`drive::ignore::tests::test_comment_and_empty_lines` 期望 `len()==1`，但 `IgnoreMatcher::new` 恒追加 3 条 office 临时文件默认规则，实际为 4。
