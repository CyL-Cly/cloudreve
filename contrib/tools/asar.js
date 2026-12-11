#!/usr/bin/env node
/**
 * app.asar 解析工具（零依赖）。用于逆向中国移动云盘 PC 客户端
 * （Electron，resources/app.asar）。
 *
 * asar 结构：
 *   offset 0  : uint32 = 4
 *   offset 4  : uint32 = headerSize（含对齐）
 *   offset 8  : uint32 = headerSize - 8
 *   offset 12 : uint32 = headerJsonLength
 *   offset 16 : header JSON (UTF-8)
 *   dataStart = align4(16 + headerJsonLength)
 *
 * 文件节点形如 { "size": n, "offset": "<相对 dataStart 的十进制字符串>" }。
 *
 * 用法：
 *   node asar.js list   <app.asar>                    列出全部文件
 *   node asar.js tree   <app.asar>                    按顶层目录汇总体积
 *   node asar.js find   <app.asar> <关键词...>         在文本类文件中搜索关键词
 *   node asar.js cat    <app.asar> <内部路径>          输出单个文件内容
 *   node asar.js dump   <app.asar> <内部路径前缀> <输出目录>  批量导出
 */
const fs = require('fs');
const path = require('path');

function openAsar(asarPath) {
  const fd = fs.openSync(asarPath, 'r');
  const fileSize = fs.fstatSync(fd).size;

  const read = (off, len) => {
    const b = Buffer.alloc(len);
    fs.readSync(fd, b, 0, len, off);
    return b;
  };

  const jsonLen = read(0, 16).readUInt32LE(12);
  const header = JSON.parse(read(16, jsonLen).toString('utf8'));
  let dataStart = 16 + jsonLen;
  if (dataStart % 4 !== 0) dataStart += 4 - (dataStart % 4);

  const files = [];
  (function walk(node, prefix) {
    if (!node.files) return;
    for (const [name, v] of Object.entries(node.files)) {
      const p = prefix + '/' + name;
      if (v.files) walk(v, p);
      else files.push({ path: p, size: v.size || 0, offset: Number(v.offset || 0) });
    }
  })(header, '');

  return {
    fileSize,
    dataStart,
    files,
    readFile(entry) {
      return read(dataStart + entry.offset, entry.size);
    },
    close() {
      fs.closeSync(fd);
    },
  };
}

const TEXT_EXT = /\.(js|cjs|mjs|ts|tsx|jsx|json|html|css|txt|md|yml|yaml|xml|node|dll|exe|pak)$/i;

function main() {
  const [cmd, asarPath, ...rest] = process.argv.slice(2);
  if (!cmd || !asarPath) {
    console.error(fs.readFileSync(__filename, 'utf8').split(' */')[0].replace(/^\/\*\*?/, ''));
    process.exit(1);
  }

  const asar = openAsar(asarPath);
  try {
    switch (cmd) {
      case 'list': {
        for (const f of asar.files) console.log(`${String(f.size).padStart(10)}  ${f.path}`);
        console.error(`共 ${asar.files.length} 个文件，dataStart=0x${asar.dataStart.toString(16)}`);
        break;
      }
      case 'tree': {
        const tops = new Map();
        for (const f of asar.files) {
          const seg = f.path.split('/')[1] || '(root)';
          tops.set(seg, (tops.get(seg) || 0) + f.size);
        }
        [...tops.entries()]
          .sort((a, b) => b[1] - a[1])
          .forEach(([k, v]) => console.log(`${(v / 1024 / 1024).toFixed(2).padStart(9)} MB  /${k}`));
        console.error(`共 ${asar.files.length} 个文件，总计 ${(asar.fileSize / 1024 / 1024).toFixed(2)} MB`);
        break;
      }
      case 'find': {
        const keywords = rest;
        if (!keywords.length) throw new Error('需要至少一个关键词');
        const results = [];
        for (const f of asar.files) {
          if (!TEXT_EXT.test(f.path) || f.size === 0 || f.size > 200 * 1024 * 1024) continue;
          const text = asar.readFile(f).toString('latin1');
          const hits = {};
          for (const k of keywords) {
            let c = 0;
            let i = 0;
            while ((i = text.indexOf(k, i)) !== -1) {
              c++;
              i += k.length;
              if (c > 500) break;
            }
            if (c) hits[k] = c;
          }
          if (Object.keys(hits).length) results.push({ path: f.path, size: f.size, hits });
        }
        results.sort((a, b) => Object.values(b.hits).reduce((x, y) => x + y, 0) - Object.values(a.hits).reduce((x, y) => x + y, 0));
        for (const r of results) {
          console.log(`${(r.size / 1024).toFixed(0).padStart(8)} KB  ${r.path}`);
          console.log(`           ${JSON.stringify(r.hits)}`);
        }
        console.error(`命中文件数：${results.length}`);
        break;
      }
      case 'cat': {
        const target = rest[0];
        const f = asar.files.find((x) => x.path === target || x.path === '/' + target);
        if (!f) throw new Error(`未找到：${target}`);
        process.stdout.write(asar.readFile(f));
        break;
      }
      case 'dump': {
        const prefix = rest[0];
        const outDir = rest[1];
        if (!prefix || !outDir) throw new Error('用法：dump <前缀> <输出目录>');
        const norm = prefix.startsWith('/') ? prefix : '/' + prefix;
        const root = path.resolve(outDir);
        const targets = asar.files.filter((f) => f.path.startsWith(norm));
        for (const f of targets) {
          // SECURITY: the entry path comes from the asar header, which is
          // attacker controlled for an untrusted archive. Resolve it and refuse
          // anything that would land outside the output directory.
          const rel = f.path.replace(/^\/+/, '');
          const dst = path.resolve(root, rel);
          if (dst !== root && !dst.startsWith(root + path.sep)) {
            console.error(`跳过越界路径：${f.path}`);
            continue;
          }

          fs.mkdirSync(path.dirname(dst), { recursive: true });
          fs.writeFileSync(dst, asar.readFile(f));
        }
        console.error(`已导出 ${targets.length} 个文件到 ${outDir}`);
        break;
      }
      default:
        throw new Error(`未知命令：${cmd}`);
    }
  } finally {
    asar.close();
  }
}

main();
