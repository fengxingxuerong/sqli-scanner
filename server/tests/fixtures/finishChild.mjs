// 测试替身：在一个独立 Node 进程里收尾一条已过期租约。
// 与 claimChild.mjs 同一目的：证明跨进程文件锁下的「只生效第一条 finish」。
import { finishExpiredJob } from '../../src/services/jobStore.js';

const jobId = process.env.FINISH_JOB_ID || '';
const ok = finishExpiredJob({
  jobId,
  status: 'interrupted',
  error: 'lease-expired',
});
process.stdout.write(JSON.stringify({ ok }) + '\n');
