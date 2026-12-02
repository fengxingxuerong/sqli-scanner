// 错误码枚举与统一错误类

export const ErrorCode = {
  OK: 0,
  INVALID_TARGET: 1001, // 无效目标
  UNSUPPORTED_METHOD: 1002, // 不支持的请求方法
  INVALID_PARAM: 1003, // 入参非法
  // [P0-SEC 2026-09-08] 越出授权范围（scope）：渗透作战里「打了没授权的资产」是事故级风险，
  // 单独给错误码便于调用方（CI/流水线）区分「参数写错了」与「这个目标不允许碰」。
  SCOPE_VIOLATION: 1004, // 目标不在授权范围内
  SCAN_ID_INVALID: 1005, // scanId 格式非法（防响应头注入/路径穿越）
  // [P2-1 收口 2026-09-29] 未**声明**授权范围：与 SCOPE_VIOLATION(1004) 是两件事——
  //   1004 = 范围给了、目标越界（去核对自己范围写对没）；
  //   1007 = 根本没给范围（去补 body.scope 或 body.scanId）。
  // 两者的修法完全不同，且 CI/流水线要靠码值自动分类（见 1004 的注释），故不复用同一个码。
  SCOPE_UNDECLARED: 1007,
  SCAN_NOT_FOUND: 2001, // 扫描不存在/已结束
  ENGINE_BUSY: 2002, // 引擎忙
  HTTP_TIMEOUT: 3001, // HTTP 超时
  HTTP_ERROR: 3002, // HTTP 错误
  DETECT_FAILED: 4001, // 检测失败
  EXTRACT_FAILED: 5001, // 提取失败
  UNKNOWN: 9001, // 未知错误
  // OOB 带外通道（不改动既有码值）
  OOB_RECEIVER_START_FAILED: 6001, // 接收端启动失败
  OOB_DISABLED: 6002, // OOB 未启用 / 接收端未启动
  // tamper 插件
  TAMPER_INVALID_NAME: 6003, // 插件缺唯一 name
  // 二阶注入（Second-order）：检测器被调用但 config.secondOrder.enabled 未开（防御性，不改动既有码值）
  SECOND_ORDER_DISABLED: 6004,
  // 利用操作（sql-shell/file-read/file-write/os-shell）未显式声明已授权
  EXPLOIT_UNAUTHORIZED: 6005,
  RATE_LIMITED: 4290, // 限速（AI 报告等高频接口）
  AI_REPORT_DISABLED: 6006, // AI 报告未启用（未显式设置 AI_REPORT_API_BASE，拒绝默认外发）
  // [D32 实战 P0-1] 自定义请求变换（签名/加密参数扩展点）
  REQUEST_SCRIPT_INVALID: 6007, // 脚本路径/导出形态非法 —— 扫描不启动（不降级为「忽略脚本继续扫」）
  REQUEST_SCRIPT_FAILED: 6008, // 脚本执行异常或产出非法请求 —— 该请求不发（fail-closed）
  // [D52] 自定义响应解密（--postprocess，与 requestScript 对偶）
  RESPONSE_SCRIPT_INVALID: 6009, // 脚本路径/导出形态非法 —— 扫描不启动（与 requestScript 同口径）
  RESPONSE_SCRIPT_FAILED: 6010, // 脚本执行异常或产出非法形态 —— 该响应按失败处理（fail-closed）
  // [D186] 直连驱动不可用：依赖包未安装（提示 npm install）/ 连接未建立（先 connect 再 query）
  DIRECT_DRIVER_UNAVAILABLE: 6011,
  // [D257] 检测器统一契约违规：未声明判定/提取算子、结果缺字段、命中无证据、
  // 命中与未结论互斥被打破等。属**编程错误**，不应在正常扫描中出现。
  DETECTOR_CONTRACT_INVALID: 6012,
  // [D352] 扫描总超时（区别于 3001 HTTP_TIMEOUT = **单请求**超时）：整场扫描超过
  // config.totalTimeoutMs 被主动中断。刻意与 3001 分开——调用方（代理/CLI/交付件）
  // 要能区分"某个请求慢"与"整场没跑完，结论不完整"。
  SCAN_TIMEOUT: 6013,
};

// 统一错误：携带 code 便于路由层映射响应
export class AppError extends Error {
  /**
   * @param {number} code 错误码
   * @param {string} message 中文错误信息
   * @param {*} [cause] 原始错误（可选，便于保留超时/网络错误的上下文）
   */
  constructor(code = ErrorCode.UNKNOWN, message = '未知错误', cause) {
    super(message);
    this.name = 'AppError';
    this.code = code;
    if (cause !== undefined) this.cause = cause;
  }
}

export default { ErrorCode, AppError };
