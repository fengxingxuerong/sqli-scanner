// ============================================================================
// safeUserRegex.js —— 用户正则（--retry-on / --crawl-exclude）的白名单编译
//
// 为什么需要：这两处是「用户有意提供正则」的对标 sqlmap 功能（状态码命中重试、
// 爬虫 URL 排除），不能像普通输入那样整体转义掉语义；但把 argv / REST 入参
// 原样喂给 RegExp 构造器 = 正则注入面（CodeQL js/regex-injection，CWE-400）：
// 恶意表达式可构造灾难性回溯拖死扫描进程（REST 入口下更是远程可达）。
//
// 策略（白名单子集 + 规范化重构，不直构用户串）：
//   1. 递归下降解析，只认安全子集：字面量、. 、字符类、锚点、交替、
//      捕获/非捕获组、量词（* + ? {n,m} 及懒惰后缀）、常用转义（\d\w\s\b 等）。
//   2. 硬拒 ReDoS 形态：被量词修饰的组内含 量词 或 交替（(a+)+ / (a|aa)+ /
//      (.*)* 经典指数回溯）、回溯引用（\1 \k<>）、环视/命名组（(?= (?<）、
//      \p{...} 属性转义、量词修饰锚点、悬空量词、超限量词界/组深/量词个数。
//   3. 编译的是解析后重构的规范串：结构符号全部由本模块常量发出，用户字面量
//      逐字经全覆盖转义（escapeRegExpChar），\x/\u 转义经数值重编码 ——
//      用户串的任何片段都不原样进入 RegExp 构造器。
// 语义差异（有意收紧，入口硬拒并说明，不静默降级）：上述被拒形态在旧版可用，
// 现在启动期报错；请改写为字符类/等价无歧义写法（如 (a|b)+ → [ab]+）。
// ============================================================================

/** 组嵌套深度上限：正常状态码/URL 排除表达式远用不到，超限按恶意/误写拒。 */
import { AppError, ErrorCode } from './errors.js';

const MAX_GROUP_DEPTH = 10;
/** 量词个数上限：防 a*a*a*… 型多项式回溯堆叠（单量词本身线性，堆叠才危险）。 */
const MAX_QUANTIFIERS = 32;
/** {n,m} 上界上限：状态码 3 位、URL 排除无大界需求。 */
const MAX_QUANTIFIER_BOUND = 1000;

/**
 * 字面字符全覆盖转义：正则元字符集一个不漏（漏任何一个都等于给注入留门）。
 * @param {string} ch 单个字符
 * @returns {string} 转义后的字面片段
 */
function escapeRegExpChar(ch) {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * 字面字符 → 规范片段：控制字符走数值 \xHH 重编码，其余逐字转义。
 * @param {string} ch 单个字符
 * @returns {string} 规范片段
 */
function literalFragment(ch) {
  const code = ch.charCodeAt(0);
  if (code < 0x20 || code === 0x7f) return '\\x' + code.toString(16).padStart(2, '0');
  return escapeRegExpChar(ch);
}

/**
 * 字符类内字面字符 → 规范片段（在全覆盖转义之上再转义 '-'，防拼出意外区间）。
 * @param {string} ch 单个字符
 * @returns {string} 规范片段
 */
function classCharFragment(ch) {
  const code = ch.charCodeAt(0);
  if (code < 0x20 || code === 0x7f) return '\\x' + code.toString(16).padStart(2, '0');
  // 全覆盖转义：反斜杠居字符类首位先转义，再含 '-' 与全部元字符（CodeQL js/incomplete-sanitization）
  return ch.replace(/[\\\-.*+?^${}()|[\]]/g, '\\$&');
}

/**
 * 解析失败统一出口：消息带位置，入口层原样透传给用户改表达式。
 * @param {string} reason 拒绝原因
 * @param {number} pos 出错位置（字符下标）
 * @returns {AppError} 待抛错误（项目错误契约，INVALID_PARAM）
 */
function parseError(reason, pos) {
  return new AppError(ErrorCode.INVALID_PARAM, `${reason}（位置 ${pos}）`);
}

/**
 * 转义序列解析（类外与类内共用）：只认白名单转义，其余硬拒。
 * @param {object} st 解析状态 {s, i}
 * @param {boolean} inClass 是否在字符类内（\b 语义不同：类内退格、类外词边界）
 * @returns {{src: string, quantifiable: boolean, isChar: boolean, ch: string}} 节点
 */
function parseEscape(st, inClass) {
  const pos = st.i;
  const c = st.s[st.i + 1];
  if (c === undefined) throw parseError('转义符后缺字符', pos);
  st.i += 2;
  const simple = parseSimpleEscape(c, inClass, pos);
  if (simple) return simple;
  if (c === 'x' || c === 'u') return parseHexEscape(st, c, pos);
  if (/[0-9]/.test(c) || c === 'k') throw parseError('不支持回溯引用', pos);
  if (c === 'p' || c === 'P') throw parseError('不支持 \\p{...} 属性转义', pos);
  if (/[A-Za-z]/.test(c)) throw parseError(`不支持转义 \\${c}`, pos);
  // 标点转义 = 该标点的字面量（如 \. \/ \-），经转义重构后语义不变。
  return { src: literalFragment(c), quantifiable: true, isChar: true, ch: c };
}

/**
 * 简单转义（预定义集/词边界/控制字符）表查找；非此类返回 null 交上层继续判定。
 * @param {string} c 转义字符
 * @param {boolean} inClass 是否在字符类内（\b 语义不同：类内退格、类外词边界）
 * @param {number} pos 转义起始位置（报错用）
 * @returns {object|null} 节点或 null
 */
function parseSimpleEscape(c, inClass, pos) {
  const sets = { d: '\\d', D: '\\D', w: '\\w', W: '\\W', s: '\\s', S: '\\S' };
  if (sets[c]) return { src: sets[c], quantifiable: true, isChar: false, ch: '' };
  if (c === 'b' || c === 'B') {
    if (inClass && c === 'b') return { src: '\\x08', quantifiable: true, isChar: true, ch: '\b' };
    if (inClass) throw parseError('字符类内不支持 \\B', pos);
    return { src: '\\' + c, quantifiable: false, isChar: false, ch: '' };
  }
  const controls = { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v', 0: '\0' };
  if (controls[c] === undefined) return null;
  const ch = controls[c];
  return { src: literalFragment(ch), quantifiable: true, isChar: true, ch };
}

/**
 * \xHH / \uHHHH 解析：经数值重编码，原始十六进制串不进规范串。
 * @param {object} st 解析状态 {s, i}（i 已越过 \x 或 \u）
 * @param {string} kind 'x' 或 'u'
 * @param {number} pos 转义起始位置（报错用）
 * @returns {{src: string, quantifiable: boolean, isChar: boolean, ch: string}} 节点
 */
function parseHexEscape(st, kind, pos) {
  const digits = kind === 'x' ? 2 : 4;
  const hex = st.s.slice(st.i, st.i + digits);
  if (hex.length !== digits || !/^[0-9A-Fa-f]+$/.test(hex)) {
    throw parseError(`\\${kind} 后须跟 ${digits} 位十六进制`, pos);
  }
  st.i += digits;
  const ch = String.fromCharCode(parseInt(hex, 16));
  return { src: literalFragment(ch), quantifiable: true, isChar: true, ch };
}

/**
 * 字符类解析：收集字面字符/预定义集，再按区间语义重构。
 * @param {object} st 解析状态 {s, i}（i 指向 '['）
 * @returns {{src: string, quantifiable: boolean, isChar: boolean, ch: string}} 节点
 */
function parseClass(st) {
  const pos = st.i;
  st.i += 1;
  let negated = false;
  if (st.s[st.i] === '^') { negated = true; st.i += 1; }
  // JS 语义：[] 是空类（永不匹配）、[^] 是任意字符——首位 ']' 直接闭合，
  // 不是 POSIX 的字面量。规范化为等价的 [^\s\S] / [\s\S]。
  if (st.s[st.i] === ']') {
    st.i += 1;
    return { src: negated ? '[\\s\\S]' : '[^\\s\\S]', quantifiable: true, isChar: false, ch: '' };
  }
  const items = readClassItems(st, pos);
  return {
    src: '[' + (negated ? '^' : '') + renderClassItems(items, pos) + ']',
    quantifiable: true, isChar: false, ch: '',
  };
}

/**
 * 读取字符类内容项（字面字符记 ch、预定义集记 src），消费闭合 ']'。
 * 空类已在 parseClass 先行处理，此处首个 ']' 即闭合；无闭合则报错。
 * @param {object} st 解析状态 {s, i}
 * @param {number} pos 类起始位置（报错用）
 * @returns {Array<{ch: string, src: string, escaped?: boolean}>} 内容项
 */
function readClassItems(st, pos) {
  const items = [];
  while (st.i < st.s.length) {
    const c = st.s[st.i];
    if (c === ']') { st.i += 1; return items; }
    if (c === '\\') {
      const node = parseEscape(st, true);
      items.push(node.isChar ? { ch: node.ch, src: '', escaped: true } : { ch: '', src: node.src });
    } else {
      items.push({ ch: c, src: '' });
      st.i += 1;
    }
  }
  throw parseError('字符类未闭合', pos);
}

/**
 * 字符类内容重构：char '-' char 拼区间（校验序），其余逐项转义。
 * @param {Array<{ch: string, src: string, escaped?: boolean}>} items 内容项
 * @param {number} pos 类起始位置（报错用）
 * @returns {string} 规范类内容
 */
function renderClassItems(items, pos) {
  let out = '';
  for (let k = 0; k < items.length; k += 1) {
    const isRange = items[k].ch && items[k + 1]?.ch === '-' && !items[k + 1].escaped && items[k + 2]?.ch;
    if (isRange) {
      if (items[k].ch.charCodeAt(0) > items[k + 2].ch.charCodeAt(0)) {
        throw parseError('字符类区间逆序', pos);
      }
      out += classCharFragment(items[k].ch) + '-' + classCharFragment(items[k + 2].ch);
      k += 2;
    } else {
      out += items[k].ch ? classCharFragment(items[k].ch) : items[k].src;
    }
  }
  return out;
}

/**
 * 组解析：只认 (...) 与 (?:...)，环视/命名组/标志组一律硬拒。
 * @param {object} st 解析状态 {s, i, depth, quantifiers}（i 指向 '('）
 * @returns {object} 节点 {src, quantifiable, containsQuantifier, containsAlternation}
 */
function parseGroup(st) {
  const pos = st.i;
  let open = '(';
  if (st.s.startsWith('(?:', st.i)) { open = '(?:'; st.i += 3; }
  else if (st.s.startsWith('(?', st.i)) throw parseError('不支持环视/命名组/标志组 (?...', pos);
  else st.i += 1;
  if (st.depth >= MAX_GROUP_DEPTH) throw parseError('组嵌套过深', pos);
  st.depth += 1;
  const inner = parseAlternation(st);
  st.depth -= 1;
  if (st.s[st.i] !== ')') throw parseError('组未闭合', pos);
  st.i += 1;
  return {
    src: open + inner.src + ')', quantifiable: true, isChar: false, ch: '',
    containsQuantifier: inner.containsQuantifier,
    containsAlternation: inner.containsAlternation,
  };
}

/**
 * 原子解析：组/类/点/锚点/转义/字面量。
 * @param {object} st 解析状态 {s, i, depth, quantifiers}
 * @returns {object} 节点
 */
function parseAtom(st) {
  const c = st.s[st.i];
  if (c === '(') return parseGroup(st);
  if (c === '[') return parseClass(st);
  if (c === '\\') return parseEscape(st, false);
  st.i += 1;
  if (c === '.') return { src: '.', quantifiable: true, isChar: false, ch: '' };
  if (c === '^' || c === '$') return { src: c, quantifiable: false, isChar: false, ch: '' };
  if (c === '*' || c === '+' || c === '?') throw parseError('量词前缺可修饰原子', st.i - 1);
  return { src: literalFragment(c), quantifiable: true, isChar: true, ch: c };
}

/**
 * 量词解析（若当前位置是量词）：校验可修饰性与 ReDoS 形态，返回规范量词串。
 * @param {object} st 解析状态 {s, i, depth, quantifiers}
 * @param {object} atom 被修饰原子
 * @returns {string} 规范量词串（无量词为空串）
 */
function parseQuantifier(st, atom) {
  const pos = st.i;
  const c = st.s[st.i];
  let quant = '';
  if (c === '*' || c === '+' || c === '?') { quant = c; st.i += 1; }
  else if (c === '{') quant = parseBraceQuantifier(st);
  if (!quant) return '';
  if (!atom.quantifiable) throw parseError('锚点/词边界不可被量词修饰', pos);
  if (atom.containsQuantifier || atom.containsAlternation) {
    throw parseError('被量词修饰的组内不得含量词或交替（灾难性回溯形态，请改写为字符类）', pos);
  }
  st.quantifiers += 1;
  if (st.quantifiers > MAX_QUANTIFIERS) throw parseError('量词个数超限', pos);
  if (st.s[st.i] === '?') { quant += '?'; st.i += 1; }
  return quant;
}

/**
 * {n} / {n,} / {n,m} 解析：非此形态的 '{' 按字面量处理（与 JS 非 unicode 语义一致，
 * 返回空串且不消费，由原子层按字面量收）。
 * @param {object} st 解析状态 {s, i}
 * @returns {string} 规范量词串或空串
 */
function parseBraceQuantifier(st) {
  const m = /^\{(\d+)(,(\d*))?\}/.exec(st.s.slice(st.i, st.i + 16));
  if (!m) return '';
  const min = parseInt(m[1], 10);
  const hasComma = m[2] !== undefined;
  const max = hasComma && m[3] !== '' ? parseInt(m[3], 10) : null;
  if (min > MAX_QUANTIFIER_BOUND || (max !== null && max > MAX_QUANTIFIER_BOUND)) {
    throw parseError('量词界超限', st.i);
  }
  if (max !== null && max < min) throw parseError('量词界逆序', st.i);
  st.i += m[0].length;
  if (!hasComma) return '{' + min + '}';
  return '{' + min + ',' + (max === null ? '' : max) + '}';
}

/**
 * 串接解析：原子+量词序列，直到 '|'、')' 或串尾。
 * @param {object} st 解析状态 {s, i, depth, quantifiers}
 * @returns {object} 节点 {src, containsQuantifier, containsAlternation}
 */
function parseConcat(st) {
  let src = '';
  let containsQuantifier = false;
  while (st.i < st.s.length && st.s[st.i] !== '|' && st.s[st.i] !== ')') {
    const atom = parseAtom(st);
    const quant = parseQuantifier(st, atom);
    if (quant || atom.containsQuantifier) containsQuantifier = true;
    src += atom.src + quant;
  }
  return { src, containsQuantifier, containsAlternation: false };
}

/**
 * 交替解析：分支以 '|' 连接（空分支合法，与 JS 语义一致）。
 * @param {object} st 解析状态 {s, i, depth, quantifiers}
 * @returns {object} 节点 {src, containsQuantifier, containsAlternation}
 */
function parseAlternation(st) {
  const first = parseConcat(st);
  if (st.s[st.i] !== '|') return first;
  const branches = [first];
  while (st.s[st.i] === '|') {
    st.i += 1;
    branches.push(parseConcat(st));
  }
  return {
    src: branches.map((b) => b.src).join('|'),
    containsQuantifier: branches.some((b) => b.containsQuantifier),
    containsAlternation: true,
  };
}

/**
 * 校验用户正则并返回规范串（入口预检用：非法/危险形态抛错，不静默降级）。
 * @param {unknown} pattern 用户正则串
 * @param {{maxLen?: number}} [opts] 长度上限（默认 500）
 * @returns {string} 规范化正则串（可安全喂给 RegExp 构造器）
 */
export function assertSafeUserRegex(pattern, opts = {}) {
  const maxLen = opts.maxLen ?? 500;
  if (typeof pattern !== 'string' || pattern.length === 0) {
    throw new AppError(ErrorCode.INVALID_PARAM, '正则须为非空字符串');
  }
  if (pattern.length > maxLen) throw new AppError(ErrorCode.INVALID_PARAM, `正则过长（≤${maxLen} 字符）`);
  const st = { s: pattern, i: 0, depth: 0, quantifiers: 0 };
  const node = parseAlternation(st);
  if (st.i !== pattern.length) throw parseError('多余的 )', st.i);
  return node.src;
}

/**
 * 编译用户正则：先白名单校验+规范化重构，再构造 RegExp（不直构用户串）。
 * @param {unknown} pattern 用户正则串
 * @param {{maxLen?: number, flags?: string}} [opts] 长度上限与标志（标志只认调用方常量）
 * @returns {RegExp} 已编译正则
 */
export function compileSafeUserRegex(pattern, opts = {}) {
  return new RegExp(assertSafeUserRegex(pattern, opts), opts.flags ?? '');
}
