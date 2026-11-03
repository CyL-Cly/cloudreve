# 中国移动云盘(139) 直传前端补丁

后端驱动位于 `pkg/filemanager/driver/yun139/`，已完整实现并在真机验证通过。
本目录是配套的 [cloudreve/frontend](https://github.com/cloudreve/frontend) 改动，
用于让浏览器把文件**直接**上传到移动云盘的对象存储，文件内容不经过 Cloudreve 服务器。

## 为什么必须改前端

移动云盘要求在 `POST /hcy/file/create`（创建上传会话）时就提交：

1. `contentHash` —— 全文件 SHA-256，服务端会**强校验**，传错直接报 `04010327 文件内容摘要值不匹配`；
2. 每个分片的 `parallelHashCtx.h` —— 对该分片之前所有字节做 SHA-256 后留下的 8 个链式状态字。

而 Cloudreve 的凭证接口（`CreateUploadSessionService`）只收到 uri/size 等元数据，
**拿不到文件内容**，所以服务端无法代算摘要。只有浏览器持有文件，必须先算再传。

## 协议要点（已实测）

- 分片大小任意，**必须是 64 的整数倍**；实测 5 / 8 / 10 MiB 均通过。
- 尾片可以不满一片，按实际大小声明 `partSize`/`end` 即可（按名义大小声明会报 `04000002`）。
- `h` 是 OpenSSL `SHA256_CTX.h[0..7]`：对**原始前缀字节、不含 padding** 做完整块压缩后的状态。
  等价于在分片边界上快照 `h`，`Nl` 由 `partOffset` 推出（云盘自己算）。
- 上传分片就是裸 `PUT <uploadUrl>`，`Content-Type: application/octet-stream`，
  `Content-Length` 必须精确（它是签名字段之一）。
- `complete` 只需 `{contentHash, contentHashAlgorithm, fileId, uploadId}`。
- 上传域名 CORS 完全放开：任意 Origin 精确回显、允许 PUT、`Expose-Headers: ETag`。

## 改动清单

### 1. `src/api/explorer.ts`

`PolicyType` 枚举加一项：

```ts
export enum PolicyType {
  // ...
  obs = "obs",
  yun139 = "yun139",   // <-- 新增
  load_balance = "load_balance",
}
```

`UploadSessionRequest` 加三个字段：

```ts
export interface UploadSessionRequest {
  // ...原有字段
  /** 全文件 SHA-256（小写 hex），仅 139 云盘等需要预提交摘要的策略使用 */
  content_hash?: string;
  /** 计算 part_hashes 时采用的分片大小，需为 64 的整数倍 */
  chunk_size?: number;
  /** 各分片前缀的 SHA-256 链式状态，第 i 个元素对应第 i+2 个分片 */
  part_hashes?: number[][];
}
```

### 2. `src/component/Uploader/core/uploader/base.ts`

在 `run()` 里构造会话请求时合并一个可覆写钩子，并新增该方法：

```ts
// import 处补上 UploadSessionRequest
import { EncryptionCipher, PolicyType, UploadSessionRequest } from "../../../../api/explorer.ts";

// run() 中 createUploadSession 的入参末尾增加一行
this.task.session = await createUploadSession(
  {
    uri: crUri.toString(),
    size: this.task.file.size,
    policy_id: this.task.policy.id,
    last_modified: this.task.file.lastModified,
    mime_type: this.task.file.type,
    entity_type: this.task.overwrite ? "version" : undefined,
    encryption_supported:
      this.task.policy.encryption && "crypto" in window ? [EncryptionCipher.aes256ctr] : undefined,
    ...(await this.sessionExtras()),          // <-- 新增
  },
  this.cancelToken.token,
);

// 在 `public abstract upload(): Promise<any>;` 附近新增
/**
 * 允许上传器在创建会话前追加字段（例如预计算内容摘要）。
 * 耗时操作应在此完成，此时 UI 处于 preparing 阶段。
 */
protected async sessionExtras(): Promise<Partial<UploadSessionRequest>> {
  return {};
}
```

### 3. 新增 `src/component/Uploader/core/uploader/sha256.ts`

直接把本目录的 `sha256.ts` 拷过去。它是带中间状态快照的 SHA-256 实现，
`crypto.subtle` 既不支持流式也不暴露中间状态，所以自带一份。

性能：纯 JS 大约 50–150 MB/s。若日后要提速，可换成导出 `h[8]` 的 WASM 实现，
接口保持 `update()` / `snapshotState()` / `digest()` 不变即可。

### 4. 新增 `src/component/Uploader/core/uploader/yun139.ts`

拷贝本目录的 `yun139.ts`。它会：

1. 在 `sessionExtras()` 里按 8 MiB 分片读文件，边读边算全文件摘要和各分片状态；
2. `uploadChunk()` 把每个分片 PUT 到 `session.upload_urls[index]`（复用 `s3LikeUploadChunk`）；
3. `afterUpload()` 调 `s3LikeUploadCallback(..., "yun139")` 通知 Cloudreve 结束会话，
   由后端驱动调用云盘的 `complete`。

### 5. `src/component/Uploader/core/index.ts`

```ts
import Yun139 from "./uploader/yun139";

// dispatchUploader 的 switch 中新增
case PolicyType.yun139:
  return new Yun139(task, this);
```

## 后端配套（本仓库已完成）

- `PolicyTypeYun139 = "yun139"`，驱动接入 `GetStorageDriver`。
- `CreateUploadSessionService` 新增 `content_hash` / `chunk_size` / `part_hashes`，
  透传到 `fs.UploadProps`。
- 回调路由：`GET /callback/yun139/:sessionID/:key`
  （复用 `sendS3LikeCompleteUpload`，所以前端不需要新增 API 函数）。
- 驱动 `Token()` 依据客户端提交的摘要与状态向云盘申请全部分片预签名地址；
  `CompleteUpload()` 调云盘 `complete`。

## 存储策略配置

| 字段 | 值 |
|---|---|
| 类型 | `yun139` |
| Server | `https://personal-kd-njs.yun.139.com`（留空即用该默认值） |
| AccessKey | 手机号 |
| SecretKey | 登录令牌 |
| BucketName | 账号内部 ID（即请求头 `x-yun-uni`） |

补充说明：

- **不要开启「中转上传」(Relay)**，否则会退回服务端中转路径。
- 令牌有效期约 30 天（内嵌过期时间戳），过期需重新获取。
- 渠道号默认 `10000023`，若令牌内嵌渠道不同，可通过策略设置 `yun_channel` 覆盖。
- 删除语义：云盘只有「移入回收站」（`recyclebin/batchTrash`），没有按 ID 永久删除的接口。
