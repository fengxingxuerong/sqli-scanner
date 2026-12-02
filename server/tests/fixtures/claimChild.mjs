// 测试替身：在一个独立 Node 进程里执行 claimJob，用于证明跨进程互斥/全局额度。
// 参数全部走环境变量，避免 argv 在不同 Node 版本上的差异。
import { claimJob } from '../../src/services/jobStore.js';

const jobId = process.env.CLAIM_JOB_ID || '';
const maxConcurrent = Number(process.env.CLAIM_MAX || 8);
const ok = claimJob({ jobId, maxConcurrent });
process.stdout.write(JSON.stringify({ ok }) + '\n');
