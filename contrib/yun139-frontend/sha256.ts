/**
 * 可快照中间状态的 SHA-256 实现。
 *
 * 中国移动云盘创建上传会话时，除全文件摘要外还需为每个分片提供
 * `parallelHashCtx.h` —— 即"对原始前缀字节（不含 padding）完成整块压缩后"
 * 的 8 个 SHA-256 状态字，等价于 OpenSSL SHA256_CTX 的 h[0..7]。
 *
 * 浏览器的 crypto.subtle 不支持流式，也不暴露中间状态，因此这里自带实现。
 * 分片大小必须是 64 的整数倍，这样每个分片边界都落在完整的压缩块上。
 */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

export default class Sha256 {
  private h = new Uint32Array(INIT);
  private buf = new Uint8Array(64);
  private bufLen = 0;
  private total = 0;
  private w = new Uint32Array(64);
  /** 已喂入的字节数 */
  public get length(): number {
    return this.total;
  }

  private compress(block: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const o = offset + i * 4;
      w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3];
    let e = this.h[4], f = this.h[5], g = this.h[6], hh = this.h[7];

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;

      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }

    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + hh) >>> 0;
  }

  update(data: Uint8Array): this {
    this.total += data.length;
    let pos = 0;

    if (this.bufLen > 0) {
      const need = 64 - this.bufLen;
      const take = Math.min(need, data.length);
      this.buf.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos = take;

      if (this.bufLen === 64) {
        this.compress(this.buf, 0);
        this.bufLen = 0;
      }
    }

    while (pos + 64 <= data.length) {
      this.compress(data, pos);
      pos += 64;
    }

    const rest = data.length - pos;
    if (rest > 0) {
      this.buf.set(data.subarray(pos), this.bufLen);
      this.bufLen += rest;
    }

    return this;
  }

  /**
   * 快照当前链式状态。要求 bufLen === 0（即已喂入的字节数是 64 的整数倍），
   * 否则状态与"已处理字节数"不对齐，云盘无法续算。
   */
  snapshotState(): number[] {
    if (this.bufLen !== 0) {
      throw new Error("Sha256 state is not block aligned; choose a chunk size that is a multiple of 64");
    }
    return Array.from(this.h);
  }

  /** 结束并返回小写 hex 摘要（调用后实例不可再 update） */
  digest(): string {
    const bitLenHi = Math.floor(this.total / 0x20000000); // total*8 / 2^32
    const bitLenLo = (this.total * 8) >>> 0;

    const padLen = this.bufLen < 56 ? 56 - this.bufLen : 120 - this.bufLen;
    const tail = new Uint8Array(padLen + 8);
    tail[0] = 0x80;
    tail[padLen] = (bitLenHi >>> 24) & 0xff;
    tail[padLen + 1] = (bitLenHi >>> 16) & 0xff;
    tail[padLen + 2] = (bitLenHi >>> 8) & 0xff;
    tail[padLen + 3] = bitLenHi & 0xff;
    tail[padLen + 4] = (bitLenLo >>> 24) & 0xff;
    tail[padLen + 5] = (bitLenLo >>> 16) & 0xff;
    tail[padLen + 6] = (bitLenLo >>> 8) & 0xff;
    tail[padLen + 7] = bitLenLo & 0xff;

    // 手动处理 padding，避免 update 改动 total
    const savedTotal = this.total;
    this.update(tail);
    this.total = savedTotal;

    let out = "";
    for (let i = 0; i < 8; i++) {
      out += this.h[i].toString(16).padStart(8, "0");
    }
    return out;
  }
}
