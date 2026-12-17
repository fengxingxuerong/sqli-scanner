// [D387] 扫描表单 JSON 解析纯函数：把目标/请求体/Cookie/Header 文本解析成参数对象。
function parseJson(text: string): Record<string, string> {
  if (!text.trim()) return {};
  return JSON.parse(text);
}

export interface ScanFormInput {
  url: string;
  bodyText: string;
  cookieText: string;
  headerText: string;
}

export type ScanFormParseResult =
  | { errorKey: 'scan.errors.emptyUrl' | 'scan.errors.invalidJson' }
  | { bodyParams: Record<string, string>; cookieParams: Record<string, string>; headerParams: Record<string, string> };

export function parseScanFormInputs(input: ScanFormInput): ScanFormParseResult {
  if (!input.url.trim()) return { errorKey: 'scan.errors.emptyUrl' };
  try {
    return {
      bodyParams: parseJson(input.bodyText),
      cookieParams: parseJson(input.cookieText),
      headerParams: parseJson(input.headerText),
    };
  } catch {
    return { errorKey: 'scan.errors.invalidJson' };
  }
}
