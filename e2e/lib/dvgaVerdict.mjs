// ============================================================================
// e2e/lib/dvgaVerdict.mjs —— [D350] DVGA 外部裁判的判定真源
//
// 为什么单独抽出来：acceptance.mjs 是脚本（顶层会真的跑扫描），无法直接 import 它的
// assert 做单测；而这条裁判有四条防自欺判据（SKIP 三态 / 文本判据 / 端点防缩水 /
// 安全端点请求下限），任何一条失效都会把「没测」读成「通过」。抽成纯函数后可对本体
// 直接做缺陷注入验证（删端点、造 SKIP、抹掉通过文案都必须红）。
//
// 输入是 runner 的 stdout 文本（不是退出码）—— runner 未就绪时按设计 exit 0，
// 用退出码判据会把没测认成通过（本仓栽过的「永远绿」形状）。
// ============================================================================

/**
 * 判定 DVGA runner 输出。
 * @param {string} out runner stdout
 * @returns {{ facts: object, pass: boolean, skipped?: boolean, reason?: string, skipReason?: string }}
 */
export function judgeDvga(out) {
  const text = String(out || '');
  if (/\[SKIP\] DVGA 靶场不可达/.test(text)) {
    return {
      facts: { 外部裁判6: '跳过（靶场未就绪）' },
      pass: false,
      skipped: true,
      skipReason: 'DVGA 需启动（见 e2e/dvga-lab/README.md：codeload tarball → venv → python app.py）',
      reason: 'DVGA 靶场未就绪',
    };
  }
  const m = /真值漏洞端点：检出 (\d+)\/(\d+)（漏检 (\d+)）/.exec(text);
  const fp = /安全端点误报：(\d+)/.exec(text);
  // [D351] runner 实际打印「请求<各自下限；常规 30」（各安全端点下限可不同），
  // 原正则写死「请求<\d+」匹配不到 ⇒ facts 恒显示「取不到」。判定不受影响（靠通过文案+端点），
  // 但披露不准；改为容忍下限描述段。
  const weak = /安全端点证据不足（请求<[^）]*）：(\d+)/.exec(text);
  // 分母防缩水：真值端点和两个安全对照都必须真跑（删端点后分母变小仍会打印「通过」）
  //   · 真值 pastes(filter) —— 唯一 GraphQL 内联拼接真值点
  //   · 安全 pastes 无 filter —— 同 resolver 走 ORM（结构对照，0 请求合格）
  //   · 安全 search(keyword) —— 参数化对照（必须打满请求才算零误报）
  const ranTruth = /pastes\(public: true, filter/.test(text);
  const ranSafeNoFilter = /pastes\(public: true\) \{ id title \}/.test(text);
  const ranSafeSearch = /search\(keyword/.test(text);
  const allEndpoints = ranTruth && ranSafeNoFilter && ranSafeSearch;
  const pass = /DVGA 外部裁判通过/.test(text) && allEndpoints;
  return {
    facts: {
      外部裁判6: pass ? '✅ 通过' : '❌ 未通过',
      真值漏洞: m ? `${m[1]}/${m[2]}（漏检 ${m[3]}）` : '取不到',
      安全端点误报: fp ? fp[1] : '取不到',
      证据不足: weak ? weak[1] : '取不到',
      形态覆盖: allEndpoints ? 'GraphQL内联值位+无filter结构对照+参数化对照' : '缺失',
    },
    pass,
    reason: pass ? null : !allEndpoints
      ? 'GraphQL 端点未全部实际执行（filter 真值 / 无 filter 对照 / search 对照缺一不可）'
      : '外部裁判未通过（漏检/误报/安全端点没真测，见 stdout）',
  };
}
