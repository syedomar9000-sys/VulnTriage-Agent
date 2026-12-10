// Parse source text only: never import or execute the repository being scanned.
const fs = require('node:fs');
const frontendRequire = require('node:module').createRequire(require('node:path').join(__dirname, 'frontend/package.json'));
const { parseSync } = frontendRequire('rolldown/utils');
const files = JSON.parse(fs.readFileSync(0, 'utf8'));
const findings = [];
let scanned = 0;
for (const {file, source} of files) {
  const { program, errors } = parseSync(file, source);
  if (errors.length) continue;
  scanned++;
  const stack = [program];
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'eval') {
      const preceding = source.slice(0, node.start);
      const pos = {line: preceding.split('\n').length - 1, character: preceding.length - preceding.lastIndexOf('\n') - 1};
      findings.push({
        file, line: pos.line + 1, column: pos.character + 1,
        severity: 'high', rule: 'Dynamic code evaluation', cwe: 'CWE-95',
        title: 'Dynamic code evaluation', sink: 'eval',
        explanation: 'The parser found a direct eval call. No data-flow claim was made.',
        remediation: 'Use a data parser or explicit operations instead of evaluating source text.',
        code: source.split(/\r?\n/).slice(pos.line, pos.line + 1),
        vulnerable_line: 1, taint_trace: [], patch_strategies: [],
      });
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) stack.push(...value);
      else if (value && typeof value === 'object') stack.push(value);
    }
  }
}
process.stdout.write(JSON.stringify({findings, scanned}));
