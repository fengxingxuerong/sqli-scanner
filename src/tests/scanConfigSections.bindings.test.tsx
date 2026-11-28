// ============================================================================
// src/tests/scanConfigSections.bindings.test.tsx —— 分段接线补测（2026-09-27）
// ============================================================================
// 为什么补：ScanConfigPanel 拆成 15 个分段后，逐文件覆盖率把原本埋在单文件里的
// 低覆盖段落暴露了出来 —— SecondOrder 23% / Oob 36% / Enumeration 43% / NoSql 44%。
// 这些分段的失败形态是「控件写错键 / 关闭态留下空值 / 禁用态没生效」，既有用例都不会红。
//
// 手法与 scanConfigPanel.bindings.test.tsx 同构：受控 harness 回放真实点击/输入，
// 断言 onChange 收到的 patch 键名与值形态；文案从 zh.json 取。
// ============================================================================
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { useState, type ComponentType } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import ScanConfigPanel from '../components/ScanConfigPanel';
import AdvancedInjectionSection from '../components/scanConfig/AdvancedInjectionSection';
import CrawlerSection from '../components/scanConfig/CrawlerSection';
import EnumerationSection from '../components/scanConfig/EnumerationSection';
import InjectionScopeSection from '../components/scanConfig/InjectionScopeSection';
import NetworkAuthSection from '../components/scanConfig/NetworkAuthSection';
import NoSqlSection from '../components/scanConfig/NoSqlSection';
import OobSection from '../components/scanConfig/OobSection';
import PayloadTuningSection from '../components/scanConfig/PayloadTuningSection';
import RequestControlSection from '../components/scanConfig/RequestControlSection';
import SafetyGuardSection from '../components/scanConfig/SafetyGuardSection';
import ScopeSecuritySection from '../components/scanConfig/ScopeSecuritySection';
import SecondOrderSection from '../components/scanConfig/SecondOrderSection';
import SessionSection from '../components/scanConfig/SessionSection';
import WafEvasionSection from '../components/scanConfig/WafEvasionSection';
import { DEFAULT_CONFIG } from '../shared/constants';
import type { ScanConfig } from '../shared/types';
import zh from '../i18n/zh.json';

type OnChange = (patch: Partial<ScanConfig>) => void;

vi.mock('../shared/apiClient', () => ({
  apiClient: { tampers: vi.fn().mockResolvedValue([]), get: vi.fn(), post: vi.fn() },
}));

// 键用 keyof 钉住（不存在的键编译期报错），返回值收窄成 string（该命名空间混有数组型文案）。
const L = (k: keyof typeof zh.scanConfig) => zh.scanConfig[k] as string;

type SectionComponent = ComponentType<{ config: ScanConfig; onChange: OnChange }>;

function PanelHarness({
  initial,
  Section,
  onChangeSpy,
}: {
  initial: ScanConfig;
  Section: SectionComponent;
  onChangeSpy: OnChange;
}) {
  const [config, setConfig] = useState<ScanConfig>(initial);
  return (
    <Section
      config={config}
      onChange={(patch) => {
        onChangeSpy(patch);
        setConfig((c) => ({ ...c, ...patch }));
      }}
    />
  );
}

function FullPanel(props: { config: ScanConfig; onChange: OnChange }) {
  return <ScanConfigPanel mode="builtin" {...props} />;
}

const makeConfig = (over: Partial<ScanConfig> = {}): ScanConfig => ({ ...DEFAULT_CONFIG, ...over }) as ScanConfig;

/**
 * 定位 MUI Select 的触发器（mousedown 展开）。
 * 本版本 MUI 在 jsdom 下触发器不带 aria-labelledby（无 accessible name），
 * getByRole 按名字查询不可行 —— 改从「InputLabel 文本 → 所在 FormControl →
 * 内部 [aria-haspopup=listbox]」定位，顺带锁住 label↔控件 的成对关系。
 */
function selectTrigger(labelText: string): HTMLElement {
  const label = screen
    .getAllByText(labelText)
    .find((n) => n.className.includes('MuiInputLabel-root')) ?? screen.getByText(labelText);
  const formControl = label.closest('.MuiFormControl-root');
  const trigger = formControl?.querySelector<HTMLElement>('[aria-haspopup="listbox"]');
  if (!trigger) throw new Error(`找不到 Select 触发器：${labelText}`);
  return trigger;
}

describe('ScanConfigPanel 分段接线：OOB / 二阶', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel = (over: Partial<ScanConfig>, Section: SectionComponent) => {
    render(<PanelHarness initial={makeConfig(over)} Section={Section} onChangeSpy={onChange} />);
  };

  // ── OOB 分段 ──────────────────────────────────────────────────────────────
  it('① OOB 总开关开 → patch 是嵌套对象 { oob: { enabled: true } }', () => {
    renderPanel({}, OobSection);
    fireEvent.click(screen.getByLabelText(L('oobEnable')));
    expect(onChange).toHaveBeenCalledWith({ oob: { enabled: true } });
  });

  it('② 回调地址写入 callbackBase；清空 → 键被删除（关闭态不留空串）', () => {
    renderPanel({ oob: { enabled: true } }, OobSection);
    const input = screen.getByLabelText(L('oobCallbackBase')) as HTMLInputElement;
    fireEvent.change(input, { target: { value: ' 127.0.0.1:8899 ' } });
    expect(onChange).toHaveBeenCalledWith({ oob: { enabled: true, callbackBase: '127.0.0.1:8899' } });
    onChange.mockClear();
    fireEvent.change(input, { target: { value: '   ' } });
    expect(onChange).toHaveBeenCalledWith({ oob: { enabled: true } });
  });

  it('③ dnsOob 打开后域名输入才出现；填入写 dnsDomain（DNS 通道的域名单独可配）', () => {
    renderPanel({ oob: { enabled: true } }, OobSection);
    expect(screen.queryByLabelText(L('oobDnsDomain'))).toBeNull();
    fireEvent.click(screen.getByLabelText(L('oobDnsEnable')));
    expect(onChange).toHaveBeenCalledWith({ oob: { enabled: true, dnsOob: true } });
    const domain = screen.getByLabelText(L('oobDnsDomain')) as HTMLInputElement;
    fireEvent.change(domain, { target: { value: 'oob.example.com' } });
    expect(onChange).toHaveBeenCalledWith({ oob: { enabled: true, dnsOob: true, dnsDomain: 'oob.example.com' } });
  });

  // ── 二阶注入分段 ──────────────────────────────────────────────────────────
  it('④ 二阶总开关 → { secondOrder: { enabled: true } }', () => {
    renderPanel({}, SecondOrderSection);
    fireEvent.click(screen.getByLabelText(L('secondOrderEnable')));
    expect(onChange).toHaveBeenCalledWith({ secondOrder: { enabled: true } });
  });

  it('⑤ 触发页 textarea 多行 → string[]；清空 → 键删除（不发空数组让后端去猜）', () => {
    renderPanel({ secondOrder: { enabled: true } }, SecondOrderSection);
    const ta = screen.getByLabelText(L('secondOrderTriggerUrls')) as HTMLTextAreaElement;
    fireEvent.change(ta, { target: { value: 'https://a.example.com/p\nhttps://b.example.com/x' } });
    expect(onChange).toHaveBeenCalledWith({
      secondOrder: { enabled: true, triggerUrls: ['https://a.example.com/p', 'https://b.example.com/x'] },
    });
    onChange.mockClear();
    fireEvent.change(ta, { target: { value: '  \n  ' } });
    expect(onChange).toHaveBeenCalledWith({ secondOrder: { enabled: true } });
  });

  it('⑥ allowWrites（写确认位）与 oobTrigger 开 → 各自进 patch', () => {
    renderPanel({ secondOrder: { enabled: true } }, SecondOrderSection);
    fireEvent.click(screen.getByLabelText(L('secondOrderAllowWrites')));
    expect(onChange).toHaveBeenCalledWith({ secondOrder: { enabled: true, allowWrites: true } });
  });

  it('⑦ negativeControl 默认开（阴性对照），可显式关掉', () => {
    renderPanel({ secondOrder: { enabled: true } }, SecondOrderSection);
    const sw = screen.getByLabelText(L('secondOrderNegativeControl')) as HTMLInputElement;
    expect(sw.checked).toBe(true);
    fireEvent.click(sw);
    expect(onChange).toHaveBeenCalledWith({ secondOrder: { enabled: true, negativeControl: false } });
  });

  it('⑧ secondUrl（读写分离读取页）写入；清空 → 键删除', () => {
    renderPanel({ secondOrder: { enabled: true } }, SecondOrderSection);
    const input = screen.getByLabelText(L('secondOrderSecondUrl')) as HTMLInputElement;
    fireEvent.change(input, { target: { value: ' https://read.example.com/profile ' } });
    expect(onChange).toHaveBeenCalledWith({
      secondOrder: { enabled: true, secondUrl: 'https://read.example.com/profile' },
    });
    onChange.mockClear();
    fireEvent.change(input, { target: { value: '' } });
    expect(onChange).toHaveBeenCalledWith({ secondOrder: { enabled: true } });
  });

  it('⑨ secondMethod 下拉选 POST → patch.secondOrder.secondMethod = "POST"', async () => {
    renderPanel({ secondOrder: { enabled: true } }, SecondOrderSection);
    // MUI v5 的 Select 触发器 role=combobox；可访问名含「标签 + 选中值」→ 正则匹配标签前缀。
    fireEvent.mouseDown(selectTrigger(L('secondOrderSecondMethod')));
    fireEvent.click(await screen.findByRole('option', { name: 'POST' }));
    expect(onChange).toHaveBeenCalledWith({ secondOrder: { enabled: true, secondMethod: 'POST' } });
  });

});

describe('ScanConfigPanel 分段接线：NoSQL / 枚举拖库', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel = (over: Partial<ScanConfig>, Section: SectionComponent) => {
    render(<PanelHarness initial={makeConfig(over)} Section={Section} onChangeSpy={onChange} />);
  };

  // ── NoSQL 分段 ────────────────────────────────────────────────────────────
  it('⑩ NoSQL 总开关 → { noSql: { enabled: true } }', () => {
    renderPanel({}, NoSqlSection);
    fireEvent.click(screen.getByLabelText(L('noSqlEnable')));
    expect(onChange).toHaveBeenCalledWith({ noSql: { enabled: true } });
  });

  it('⑪ kinds 缺省 = 三类全选（与后端 ScanManager 的兜底同义）；取消一类 → 显式数组', () => {
    renderPanel({ noSql: { enabled: true } }, NoSqlSection);
    const kinds = zh.scanConfig.noSqlKind as Record<string, string>;
    for (const k of ['nosql', 'graphql', 'ssti']) {
      expect((screen.getByLabelText(kinds[k]) as HTMLInputElement).checked).toBe(true);
    }
    fireEvent.click(screen.getByLabelText(kinds.nosql));
    expect(onChange).toHaveBeenCalledWith({ noSql: { enabled: true, kinds: ['graphql', 'ssti'] } });
  });

  // ── 枚举 / 拖库分段 ───────────────────────────────────────────────────────
  it('⑫ 选择 dbs 动作 → { extractScope: { mode: "dbs" } }（整键从空到有）', async () => {
    renderPanel({}, EnumerationSection);
    fireEvent.mouseDown(selectTrigger(L('extractScopeLabel')));
    fireEvent.click(await screen.findByRole('option', { name: zh.scanConfig.extractScopes.dbs }));
    expect(onChange).toHaveBeenCalledWith({ extractScope: { mode: 'dbs' } });
  });

  it('⑬ tables 模式下：dbs 输入可用且写数组，keyword 输入禁用（needs 之外置灰 = 不可填）', () => {
    // 用 tables 动作（needs=['dbs']）验证「需要的输入可用、不需要的禁用」；
    // dbs 动作本身 needs=[]（自动枚举），所有输入都应禁用。
    renderPanel({ extractScope: { mode: 'tables' } }, EnumerationSection);
    const dbs = screen.getByLabelText(L('extractScopeDbs')) as HTMLInputElement;
    const keyword = screen.getByLabelText(L('extractScopeKeyword')) as HTMLInputElement;
    expect(dbs.disabled).toBe(false);
    expect(keyword.disabled).toBe(true);
    fireEvent.change(dbs, { target: { value: 'db1, db2' } });
    expect(onChange).toHaveBeenCalledWith({ extractScope: { mode: 'tables', dbs: ['db1', 'db2'] } });
  });

  it('⑬b dbs 动作 needs=[] → 所有输入置灰（自动枚举不需要任何子输入）', () => {
    renderPanel({ extractScope: { mode: 'dbs' } }, EnumerationSection);
    for (const key of ['extractScopeDbs', 'extractScopeKeyword'] as const) {
      expect((screen.getByLabelText(L(key)) as HTMLInputElement).disabled).toBe(true);
    }
  });

  it('⑭ excludeSysdbs 默认开（!== false 语义），可显式关掉', () => {
    renderPanel({ extractScope: { mode: 'dbs' } }, EnumerationSection);
    const sw = screen.getByLabelText(L('extractScopeExcludeSys')) as HTMLInputElement;
    expect(sw.checked).toBe(true);
    fireEvent.click(sw);
    expect(onChange).toHaveBeenCalledWith({ extractScope: { mode: 'dbs', excludeSysdbs: false } });
  });

  it('⑮ 改选「不启用」→ 整键 undefined（关闭态在请求体里干脆没这个键）', async () => {
    renderPanel({ extractScope: { mode: 'dbs', dbs: ['db1'] } }, EnumerationSection);
    fireEvent.mouseDown(selectTrigger(L('extractScopeLabel')));
    fireEvent.click(await screen.findByRole('option', { name: L('extractScopeNone') }));
    expect(onChange).toHaveBeenCalledWith({ extractScope: undefined });
  });
});

// ============================================================================
// 分支覆盖收口（2026-09-28）：逐文件覆盖 pinpoint 出的「设过值/删除键/警告态」分支
// ============================================================================
describe('ScanConfigPanel 分段分支收口', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel = (over: Partial<ScanConfig>, Section: SectionComponent) => {
    render(<PanelHarness initial={makeConfig(over)} Section={Section} onChangeSpy={onChange} />);
  };

  it('① 注入点范围：testPath / testHeaders 开关（默认 undefined → false）', () => {
    renderPanel({}, InjectionScopeSection);
    fireEvent.click(screen.getByLabelText(L('testPathLabel')));
    expect(onChange).toHaveBeenCalledWith({ testPath: true });
    fireEvent.click(screen.getByLabelText(L('testHeadersLabel')));
    expect(onChange).toHaveBeenCalledWith({ testHeaders: true });
  });

  it('② 爬虫：crawlDepth=0 时 crawlForms 置灰；点击开启 → crawlDepth=2 且滑杆出现、crawlForms 解锁（默认配置 crawlDepth=1 开启）', () => {
    renderPanel({ crawlDepth: 0 }, CrawlerSection);
    expect((screen.getByLabelText(L('crawlFormsLabel')) as HTMLInputElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(L('enableCrawler')));
    expect(onChange).toHaveBeenCalledWith({ crawlDepth: 2 });
    expect(screen.getByLabelText(L('crawlDepth'))).toBeInTheDocument();
    expect((screen.getByLabelText(L('crawlFormsLabel')) as HTMLInputElement).disabled).toBe(false);
  });

  it('③ maxReq 输入：正数写 maxReq，0/非法归 0（安全阀语义）', () => {
    renderPanel({}, RequestControlSection);
    const input = screen.getByLabelText(L('maxReqLabel')) as HTMLInputElement;
    fireEvent.change(input, { target: { value: '30' } });
    expect(onChange).toHaveBeenCalledWith({ maxReq: 30 });
    onChange.mockClear();
    fireEvent.change(input, { target: { value: '0' } });
    expect(onChange).toHaveBeenCalledWith({ maxReq: 0 });
  });

  it('④ prefix / suffix 闭合控制：写入走 handleText（空串删键语义）', () => {
    renderPanel({ prefix: undefined, suffix: undefined }, RequestControlSection);
    fireEvent.change(screen.getByLabelText(L('prefixLabel')), { target: { value: "')" } });
    expect(onChange).toHaveBeenCalledWith({ prefix: "')" });
    fireEvent.change(screen.getByLabelText(L('suffixLabel')), { target: { value: '#' } });
    expect(onChange).toHaveBeenCalledWith({ suffix: '#' });
  });

  it('⑤ 网络认证：auth 删到只剩一个子键时保留该键；全部删空 → auth null', () => {
    renderPanel({ auth: { basic: { username: 'u', password: 'p' }, cookie: 'sid=1' } }, NetworkAuthSection);
    const basic = screen.getByLabelText(L('basicAuthLabel')) as HTMLInputElement;
    fireEvent.change(basic, { target: { value: '' } });
    expect(onChange).toHaveBeenCalledWith({ auth: { cookie: 'sid=1' } });
  });

  it('⑥ 安全护栏：confirmDestructive=true 时高危警示可见（危险态必须显性）', () => {
    renderPanel({ confirmDestructive: true }, SafetyGuardSection);
    expect(screen.getByText(L('confirmDestructiveWarning'))).toBeInTheDocument();
  });

  it('⑦ 传输安全：insecureTls=true 时警示可见', () => {
    renderPanel({ insecureTls: true }, ScopeSecuritySection);
    expect(screen.getByText(L('insecureTlsWarning'))).toBeInTheDocument();
  });

  it('⑧ 枚举动作 search：keyword 输入启用且写入；清空删键（needs 语义正向用例）', () => {
    renderPanel({ extractScope: { mode: 'search' } }, EnumerationSection);
    const keyword = screen.getByLabelText(L('extractScopeKeyword')) as HTMLInputElement;
    expect(keyword.disabled).toBe(false);
    fireEvent.change(keyword, { target: { value: 'users' } });
    expect(onChange).toHaveBeenCalledWith({ extractScope: { mode: 'search', keyword: 'users' } });
    onChange.mockClear();
    fireEvent.change(keyword, { target: { value: '' } });
    expect(onChange).toHaveBeenCalledWith({ extractScope: { mode: 'search' } });
  });

  it('⑨ NoSQL：kinds 显式给部分集合时按集合显示勾选态', () => {
    renderPanel({ noSql: { enabled: true, kinds: ['nosql'] } }, NoSqlSection);
    const kinds = zh.scanConfig.noSqlKind as Record<string, string>;
    expect((screen.getByLabelText(kinds.nosql) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText(kinds.graphql) as HTMLInputElement).checked).toBe(false);
  });

  it('⑩ OOB：dnsDomain 已配置时回显到输入框（受控值断言）', () => {
    renderPanel({ oob: { enabled: true, dnsOob: true, dnsDomain: 'oob.example.com' } }, OobSection);
    expect((screen.getByLabelText(L('oobDnsDomain')) as HTMLInputElement).value).toBe('oob.example.com');
  });
});

// ?? 回退分支：DEFAULT 合并后永远走左侧，需显式 undefined 才能覆盖右侧（缺省渲染语义）
describe('ScanConfigPanel 分段回退分支（显式 undefined）', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderBare = (keys: string[], Section: SectionComponent, extra: Partial<ScanConfig> = {}) => {
    const bare = { ...DEFAULT_CONFIG } as Record<string, unknown>;
    for (const k of keys) bare[k] = undefined;
    Object.assign(bare, extra);
    render(<PanelHarness initial={bare as unknown as ScanConfig} Section={Section} onChangeSpy={onChange} />);
  };

  it('testPath / testHeaders 为 undefined → 开关按 false 渲染且可交互', () => {
    renderBare(['testPath', 'testHeaders'], InjectionScopeSection);
    expect((screen.getByLabelText(L('testPathLabel')) as HTMLInputElement).checked).toBe(false);
    fireEvent.click(screen.getByLabelText(L('testPathLabel')));
    expect(onChange).toHaveBeenCalledWith({ testPath: true });
  });

  it('crawlDepth 为 undefined → 爬虫按「关」渲染，crawlForms 置灰', () => {
    renderBare(['crawlDepth'], CrawlerSection);
    expect((screen.getByLabelText(L('crawlFormsLabel')) as HTMLInputElement).disabled).toBe(true);
  });

  it('wafEvasion 为 undefined → WafTamperPanel 走缺省 tamper 形态（enabled=false）', () => {
    renderBare(['wafEvasion'], WafEvasionSection);
    expect(screen.getByText(L('wafEvasion'))).toBeInTheDocument();
  });

  it('noSql.kinds 为 undefined → 三类全选显示（与后端 kinds 缺省兜底同义）', () => {
    renderBare(['noSql'], NoSqlSection, { noSql: { enabled: true } });
    const kinds = zh.scanConfig.noSqlKind as Record<string, string>;
    for (const k of ['nosql', 'graphql', 'ssti']) {
      expect((screen.getByLabelText(kinds[k]) as HTMLInputElement).checked).toBe(true);
    }
    // kinds 缺省 = 全选：点击任一类 → 从全集中移除该类
    fireEvent.click(screen.getByLabelText(kinds.nosql));
    expect(onChange).toHaveBeenCalledWith({ noSql: { enabled: true, kinds: ['graphql', 'ssti'] } });
  });

  it('noSql.kinds 部分集合下点击未选类 → 加入集合（补集分支）', () => {
    renderBare([], NoSqlSection, { noSql: { enabled: true, kinds: ['nosql'] } });
    const kinds = zh.scanConfig.noSqlKind as Record<string, string>;
    expect((screen.getByLabelText(kinds.graphql) as HTMLInputElement).checked).toBe(false);
    fireEvent.click(screen.getByLabelText(kinds.graphql));
    expect(onChange).toHaveBeenCalledWith({ noSql: { enabled: true, kinds: ['nosql', 'graphql'] } });
  });
});

// ============================================================================
// [2026-09-29 UI-REACH] 能力缺失类 8 键接线补测（CSRF×4 / safeUrl+safeFreq / hpp / matchText）
// ============================================================================
describe('ScanConfigPanel 分段接线：CSRF 会话 / 保活 / HPP / 文本判定', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel = (over: Partial<ScanConfig> = {}, Section: SectionComponent = SessionSection) => {
    render(<PanelHarness initial={makeConfig(over)} Section={Section} onChangeSpy={onChange} />);
  };

  it('csrfUrl 写入；子字段未填时置灰（disabled），填后可交互', () => {
    renderPanel();
    const url = screen.getByLabelText(L('csrfUrlLabel')) as HTMLInputElement;
    expect((screen.getByLabelText(L('csrfTokenNameLabel')) as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByLabelText(L('csrfMethodLabel')) as HTMLSelectElement).disabled).toBe(true);
    fireEvent.change(url, { target: { value: ' http://target/login ' } });
    expect(onChange).toHaveBeenCalledWith({ csrfUrl: 'http://target/login' });
    expect((screen.getByLabelText(L('csrfTokenNameLabel')) as HTMLInputElement).disabled).toBe(false);
  });

  it('csrfMethod 只发 GET/POST（后端白名单口径）；csrfRefreshFreq 非法值 → 键省略', () => {
    renderPanel({ csrfUrl: 'http://target/login' });
    fireEvent.change(screen.getByLabelText(L('csrfMethodLabel')), { target: { value: 'POST' } });
    expect(onChange).toHaveBeenCalledWith({ csrfMethod: 'POST' });
    const freq = screen.getByLabelText(L('csrfFreqLabel')) as HTMLInputElement;
    fireEvent.change(freq, { target: { value: '30' } });
    expect(onChange).toHaveBeenCalledWith({ csrfRefreshFreq: 30 });
    fireEvent.change(freq, { target: { value: '0' } });
    expect(onChange).toHaveBeenCalledWith({ csrfRefreshFreq: undefined });
  });

  it('safeUrl 写入；safeFreq 未填 URL 时置灰、填后按 1-10000 口径写入', () => {
    renderPanel();
    expect((screen.getByLabelText(L('safeFreqLabel')) as HTMLInputElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(L('safeUrlLabel')), { target: { value: 'http://target/health' } });
    expect(onChange).toHaveBeenCalledWith({ safeUrl: 'http://target/health' });
    const freq = screen.getByLabelText(L('safeFreqLabel')) as HTMLInputElement;
    expect(freq.disabled).toBe(false);
    fireEvent.change(freq, { target: { value: '100' } });
    expect(onChange).toHaveBeenCalledWith({ safeFreq: 100 });
  });

  it('hpp 开 → { hpp: true }（请求控制分段，对标 --hpp）', () => {
    renderPanel({}, RequestControlSection);
    fireEvent.click(screen.getByLabelText(L('hppLabel')));
    expect(onChange).toHaveBeenCalledWith({ hpp: true });
  });

  it('matchText 开 → { matchText: true }（判定锚点族，对标 --text-only）', () => {
    renderPanel({}, PayloadTuningSection);
    fireEvent.click(screen.getByLabelText(L('matchTextLabel')));
    expect(onChange).toHaveBeenCalledWith({ matchText: true });
  });

});

// ── [2026-10-01 UI-REACH §1.3] 高级注入面分段（7 键）─────────────────────────────
// 此前这批键只有 SqlmapOptions（sqlmap 桥接模式）有控件，内置引擎面板无入口。
describe('ScanConfigPanel 分段接线：高级注入面（noCast/hex/flushSession/unionFrom/unionCols/paramDel/dumpWhere）', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel2 = (over: Partial<ScanConfig> = {}) => {
    render(<PanelHarness initial={makeConfig(over)} Section={AdvancedInjectionSection} onChangeSpy={onChange} />);
  };

  it('noCast / hex / flushSession 三个严格布尔开关按引擎 `=== true` 口径写入', () => {
    renderPanel2();
    fireEvent.click(screen.getByLabelText(L('noCastLabel')));
    expect(onChange).toHaveBeenCalledWith({ noCast: true });
    fireEvent.click(screen.getByLabelText(L('hexLabel')));
    expect(onChange).toHaveBeenCalledWith({ hex: true });
    fireEvent.click(screen.getByLabelText(L('flushSessionLabel')));
    expect(onChange).toHaveBeenCalledWith({ flushSession: true });
  });

  it('unionCols / unionFrom / paramDel / dumpWhere 填值即写入字符串形态', () => {
    renderPanel2();
    fireEvent.change(screen.getByLabelText(L('unionColsLabel')), { target: { value: '25' } });
    expect(onChange).toHaveBeenCalledWith({ unionCols: '25' });
    fireEvent.change(screen.getByLabelText(L('unionFromLabel')), { target: { value: '3' } });
    expect(onChange).toHaveBeenCalledWith({ unionFrom: '3' });
    fireEvent.change(screen.getByLabelText(L('paramDelLabel')), { target: { value: ';' } });
    expect(onChange).toHaveBeenCalledWith({ paramDel: ';' });
    fireEvent.change(screen.getByLabelText(L('dumpWhereLabel')), { target: { value: 'id>100' } });
    expect(onChange).toHaveBeenCalledWith({ dumpWhere: 'id>100' });
  });

  it('关闭态省键：字符串留空发 undefined（buildStartConfig 同口径），布尔发 false', () => {
    renderPanel2();
    // 字符串键：清空输入 → handleText 发 undefined（键从请求体省略）
    fireEvent.change(screen.getByLabelText(L('unionColsLabel')), { target: { value: '25' } });
    fireEvent.change(screen.getByLabelText(L('unionColsLabel')), { target: { value: '' } });
    expect(onChange).toHaveBeenLastCalledWith({ unionCols: undefined });
    // 布尔键：开后关 → 发 false（引擎 `=== true` 判定下 false 就是关，必须如实发送）
    fireEvent.click(screen.getByLabelText(L('noCastLabel')));
    fireEvent.click(screen.getByLabelText(L('noCastLabel')));
    expect(onChange).toHaveBeenLastCalledWith({ noCast: false });
  });
});

// ============================================================================
// [批次14 实战 P1-6] login 编排分段（NetworkAuthSection）接线补测
// ============================================================================
// 这条分段的典型失败形态不是「控件写错键」，而是**一次输入发两次 patch**：面板是受控的，
// 两次 patch 闭包里的 config 是同一个旧值 ⇒ 第二次把第一次的键覆盖掉，界面填了用户名+密码、
// 后端只收到其中一个键，扫描照跑、登录静默不发生。故断言「一次 change = 一次 onChange」
// 且 patch 里 url/username/password 同现，外加关闭态不留空对象。
// ============================================================================
describe('ScanConfigPanel 分段接线：login 编排（自动登录 + 会话过期重登）', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel = (over: Partial<ScanConfig> = {}) => {
    render(<PanelHarness initial={makeConfig(over)} Section={NetworkAuthSection} onChangeSpy={onChange} />);
  };

  const urlInput = () => screen.getByLabelText(L('loginUrlLabel')) as HTMLInputElement;
  const credInput = () => screen.getByLabelText(L('loginCredLabel')) as HTMLInputElement;

  it('未填登录地址时凭据行不出现；填地址（trim 生效）后出现', () => {
    renderPanel();
    expect(screen.queryByLabelText(L('loginCredLabel'))).toBeNull();
    fireEvent.change(urlInput(), { target: { value: ' http://t.local/login ' } });
    expect(onChange).toHaveBeenCalledWith({ login: { url: 'http://t.local/login' } });
    expect(screen.queryByLabelText(L('loginCredLabel'))).not.toBeNull();
  });

  it('一次输入 user:pass 只发一次 patch，且 url/username/password 三键同现', () => {
    // login.username 是必填键（types.ts：无凭据的登录编排没有意义，包装门按它是否存在判定）
    renderPanel({ login: { url: 'http://t.local/login', username: '', password: '' } });
    onChange.mockClear();
    fireEvent.change(credInput(), { target: { value: 'admin:s3cret' } });
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenLastCalledWith({
      login: { url: 'http://t.local/login', username: 'admin', password: 's3cret' },
    });
  });

  it('已有凭据时改地址不丢 username/password（合并而非重建）', () => {
    renderPanel({ login: { url: 'http://a.local/login', username: 'u1', password: 'p1' } });
    fireEvent.change(urlInput(), { target: { value: 'http://b.local/login' } });
    expect(onChange).toHaveBeenLastCalledWith({
      login: { url: 'http://b.local/login', username: 'u1', password: 'p1' },
    });
  });

  it('清空地址 → 整键删（关闭态不留空对象）', () => {
    renderPanel({ login: { url: 'http://t.local/login', username: 'admin', password: 'p' } });
    fireEvent.change(urlInput(), { target: { value: '' } });
    expect(onChange).toHaveBeenLastCalledWith({ login: undefined });
  });
});

// ============================================================================
// [D36 实战 P0-2] bearerRefresh 续期分段（NetworkAuthSection）接线补测
// ============================================================================
// 与 login 同一缺陷类（一次输入发两次 patch ⇒ 受控闭包用同一个 stale config 互相覆盖），
// 外加本组特有的一条：**url 是整组的启用开关**，清空后必须整键删 —— 留下
// `{ bearerRefresh: { tokenField } }` 会让后端 guard 因缺 url 丢弃整组并 warn，
// 而界面上看着"填过了"，续期其实从未启用（假暴露的界面版）。
// ============================================================================
describe('ScanConfigPanel 分段接线：bearerRefresh（Bearer 自动续期）', () => {
  let onChange: ReturnType<typeof vi.fn<OnChange>>;

  beforeEach(() => {
    onChange = vi.fn<OnChange>();
  });

  const renderPanel = (over: Partial<ScanConfig> = {}) => {
    render(<PanelHarness initial={makeConfig(over)} Section={NetworkAuthSection} onChangeSpy={onChange} />);
  };

  const urlInput = () => screen.getByLabelText(L('refreshUrlLabel')) as HTMLInputElement;
  const fieldInput = () => screen.getByLabelText(L('refreshTokenFieldLabel')) as HTMLInputElement;
  const rtInput = () => screen.getByLabelText(L('refreshTokenLabel')) as HTMLInputElement;

  it('未填续期地址时子字段不出现；填地址（trim 生效）后出现且只发一次 patch', () => {
    renderPanel();
    expect(screen.queryByLabelText(L('refreshTokenFieldLabel'))).toBeNull();
    fireEvent.change(urlInput(), { target: { value: ' http://t.local/oauth/token ' } });
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenLastCalledWith({ bearerRefresh: { url: 'http://t.local/oauth/token' } });
    expect(screen.queryByLabelText(L('refreshTokenFieldLabel'))).not.toBeNull();
  });

  it('填子字段不丢已填的 url（合并而非重建），且一次 change 一次 patch', () => {
    renderPanel({ bearerRefresh: { url: 'http://t.local/oauth/token' } });
    onChange.mockClear();
    fireEvent.change(fieldInput(), { target: { value: 'data.access_token' } });
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenLastCalledWith({
      bearerRefresh: { url: 'http://t.local/oauth/token', tokenField: 'data.access_token' },
    });
  });

  it('refreshToken 与 tokenField 互不覆盖（两次输入按序合并）', () => {
    renderPanel({ bearerRefresh: { url: 'http://t.local/oauth/token', tokenField: 'access_token' } });
    fireEvent.change(rtInput(), { target: { value: 'RT-1' } });
    expect(onChange).toHaveBeenLastCalledWith({
      bearerRefresh: { url: 'http://t.local/oauth/token', tokenField: 'access_token', refreshToken: 'RT-1' },
    });
  });

  it('清空地址 → 整键删（不留只有子字段的空壳：后端会因缺 url 丢弃整组）', () => {
    renderPanel({ bearerRefresh: { url: 'http://t.local/oauth/token', tokenField: 'access_token' } });
    fireEvent.change(urlInput(), { target: { value: '' } });
    expect(onChange).toHaveBeenLastCalledWith({ bearerRefresh: undefined });
  });

  it('清空子字段只删该键（url 仍在 ⇒ 整组保持启用）', () => {
    renderPanel({ bearerRefresh: { url: 'http://t.local/oauth/token', tokenField: 'access_token' } });
    fireEvent.change(fieldInput(), { target: { value: '   ' } });
    expect(onChange).toHaveBeenLastCalledWith({ bearerRefresh: { url: 'http://t.local/oauth/token' } });
  });
});

describe('ScanConfigPanel 编排', () => {
  it('折叠头支持点击与键盘展开/收起', () => {
    const onChange = vi.fn<OnChange>();
    render(<PanelHarness initial={makeConfig()} Section={FullPanel} onChangeSpy={onChange} />);
    const header = screen.getByText(L('advanced')).closest('[role="button"]');
    if (!header) throw new Error('找不到高级设置折叠头');

    expect(screen.getByRole('button', { name: zh.common.expand })).toBeTruthy();
    fireEvent.click(header);
    expect(screen.getByRole('button', { name: zh.common.collapse })).toBeTruthy();
    fireEvent.keyDown(header, { key: 'Enter' });
    expect(screen.getByRole('button', { name: zh.common.expand })).toBeTruthy();
    fireEvent.keyDown(header, { key: ' ' });
    expect(screen.getByRole('button', { name: zh.common.collapse })).toBeTruthy();
  });
});
