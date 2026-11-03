import { PolicyType, UploadSessionRequest } from "../../../../api/explorer.ts";
import { s3LikeUploadCallback, s3LikeUploadChunk } from "../api";
import { Status } from "./base";
import Chunk, { ChunkInfo } from "./chunk";
import Sha256 from "./sha256.ts";

/**
 * 中国移动云盘(139) 上传器。
 *
 * 该网盘在"创建上传会话"时就必须提交全文件 SHA-256 以及每个分片边界上的
 * SHA-256 链式状态，因此这里在创建会话前先把文件读一遍算出摘要，再让浏览器
 * 直接 PUT 到云盘对象存储的预签名地址，文件内容不经过 Cloudreve 服务器。
 *
 * 代价：大文件会被读两遍（一次算摘要，一次上传），且开始上传前有一段
 * 没有进度可看的预读阶段。
 */

/**
 * 分片大小必须是 64 的整数倍，否则哈希状态与分片边界无法对齐。
 * 另外云盘单次创建上传会话最多接受 100 个分片（实测 100 通过、101 报
 * 04000002「分片信息列表数量不符合标准」），所以分片要随文件大小放大。
 */
const MIN_CHUNK_SIZE = 8 * 1024 * 1024;
const MAX_PARTS_PER_SESSION = 100;

function pickChunkSize(size: number): number {
  let chunk = MIN_CHUNK_SIZE;
  if (size > MIN_CHUNK_SIZE * MAX_PARTS_PER_SESSION) {
    const need = Math.ceil(size / MAX_PARTS_PER_SESSION);
    chunk = Math.ceil(need / 64) * 64; // 向上对齐到 SHA-256 块大小
  }
  return chunk;
}

export default class Yun139 extends Chunk {
  /** 在创建上传会话前计算摘要与分片哈希状态 */
  protected async sessionExtras(): Promise<Partial<UploadSessionRequest>> {
    const file = this.task.file;
    const size = file.size;
    const chunkSize = pickChunkSize(size);
    const partCount = Math.max(1, Math.ceil(size / chunkSize));

    const hasher = new Sha256();
    const partHashes: number[][] = [];

    this.subscriber.onMsg("正在计算文件摘要，请稍候…", "info");

    for (let i = 0; i < partCount; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, size);

      // 第 i 片（i>0）的 parallelHashCtx 取"前 i 片"走完后的状态
      if (i > 0) {
        partHashes.push(hasher.snapshotState());
      }

      const buf = new Uint8Array(await file.slice(start, end).arrayBuffer());
      hasher.update(buf);

      // 预读阶段用分片进度反馈，避免界面看起来卡死
      this.subscriber.onProgress({
        total: this.getProgressInfoItem(end, size),
      });
    }

    const contentHash = hasher.digest();

    return {
      content_hash: contentHash,
      chunk_size: chunkSize,
      part_hashes: partHashes,
    };
  }

  protected async uploadChunk(chunkInfo: ChunkInfo) {
    // 命中秒传（云端已有相同内容）时服务端不返回上传地址，直接跳过
    const urls = this.task.session?.upload_urls;
    if (!urls || urls.length === 0) {
      return;
    }

    await s3LikeUploadChunk(
      urls[chunkInfo.index]!,
      chunkInfo,
      (p) => {
        this.updateChunkProgress(p.loaded, chunkInfo.index);
      },
      this.cancelToken.token,
    );
  }

  protected async afterUpload(): Promise<any> {
    this.logger.info("Notifying Cloudreve to finish 139 upload session...");
    this.transit(Status.finishing);

    // 复用 S3 风格回调：GET /callback/{policyType}/{sessionID}/{key}
    return s3LikeUploadCallback(this.task.session!.session_id, this.task.session!.callback_secret, PolicyType.yun139);
  }
}
