// 真实子进程限速命中：每个进程独立加载 rateLimit.js，仅共享 RATE_FILE。
import { createRateLimiter } from '../../src/api/rateLimit.js';

const limiter = createRateLimiter({
  windowMs: 60_000,
  max: 2,
  name: 'multiprocess',
  keyOf: () => 'h:multiprocess',
  file: process.env.RATE_FILE,
});

let status = 0;
const res = {
  setHeader() {},
  status(code) {
    status = code;
    return this;
  },
  json() {
    return this;
  },
};

limiter({ method: 'POST', headers: {}, ip: '127.0.0.1' }, res, () => {
  status = 200;
});
process.stdout.write(JSON.stringify({ status }));
