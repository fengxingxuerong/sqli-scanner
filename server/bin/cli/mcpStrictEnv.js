if (process.argv[2] === 'mcp' && process.env.SSRF_STRICT == null) {
  process.env.SSRF_STRICT = '1';
}
