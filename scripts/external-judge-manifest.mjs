import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const CLAIMS = path.join(ROOT, 'docs', '_claims-ledger.json');
const OUT = path.join(ROOT, 'e2e', 'results', 'external-judges-manifest.json');

// 六个外部裁判：id 前缀（台账）+ 产物目录（仓库）。一条声明必须同时给出
// 版本/样本数（evidence）、复现命令（refute_cmd）和边界（caveat）才算可复核。
const JUDGE_SPECS = 'juice-shop:juice-shop:juice-shop-lab|vampi:vampi:vampi-lab|dvwa:dvwa:dvwa-lab|benchmark:benchmark:benchmark-lab|dvga:dvga:dvga-lab|vulnlab:vulnlab:vulnlab-lab';
const JUDGES = JUDGE_SPECS.split('|').map((spec) => {
  const [key, idToken, dir] = spec.split(':');
  return { key, idToken, dir };
});

/** 从台账提取每个裁判的 verified 声明（只读，不改台账）。 */
function selectClaims(claims, judge) {
  const hits = claims.filter((c) =>
    c.status === 'verified' &&
    String(c.id || '').toLowerCase().includes(judge.idToken) &&
    /外部裁判|third.party|juice|vampi|dvwa|benchmark|dvga|vulnlab/i.test(String(c.claim || '')));
  // 同一裁判有多条复核时按时间倒序取最新一条（recheck_batch / lastReviewed 由台账维护）。
  return hits.sort((a, b) => String(b.lastReviewed || b.id).localeCompare(String(a.lastReviewed || a.id)))[0] || null;
}

function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

function resultArtifacts(judge) {
  const dir = path.join(ROOT, 'e2e', judge.dir, 'results');
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((n) => /^external-judge-.*\.md$/.test(n))
    .sort()
    .map((n) => {
      const file = path.join(dir, n);
      const st = statSync(file);
      return {
        path: path.relative(ROOT, file).replace(/\\/g, '/'),
        bytes: st.size,
        sha256: sha256(file),
      };
    });
}

export function buildManifest({ claims, environment, head, generatedAt }) {
  const judges = JUDGES.map((j) => {
    const claim = selectClaims(claims, j);
    return {
      key: j.key,
      status: claim ? 'verified' : 'unverified',
      claimId: claim?.id || null,
      claim: claim?.claim || null,
      // evidence 内含版本、样本数与真值来源；refute_cmd 即复现命令；caveat 是不能外推的边界。
      evidence: claim?.evidence || null,
      reproCommand: claim?.refute_cmd || null,
      caveat: claim?.caveat || null,
      artifacts: resultArtifacts(j),
    };
  });
  return {
    generatedAt,
    head,
    environment,
    protocol: '每条 verdict 必须同时有 evidence（版本+样本数）、reproCommand 与 caveat；缺一即 unverified，不得对外引用。',
    judges,
  };
}

function gitHead() {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: ROOT, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return 'unknown';
  }
}

function main() {
  const ledger = JSON.parse(readFileSync(CLAIMS, 'utf8'));
  const manifest = buildManifest({
    claims: ledger.claims || [],
    environment: { node: process.version, platform: process.platform, arch: process.arch },
    head: gitHead(),
    generatedAt: new Date().toISOString(),
  });
  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, `${JSON.stringify(manifest, null, 2)}\n`);
  const ok = manifest.judges.filter((j) => j.status === 'verified').length;
  console.log(`[external-judge-manifest] ${ok}/${manifest.judges.length} verified → ${path.relative(ROOT, OUT)}`);
  for (const j of manifest.judges) {
    if (j.status !== 'verified') console.warn(`[external-judge-manifest] ${j.key}: 无 verified 声明，不得对外引用`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
