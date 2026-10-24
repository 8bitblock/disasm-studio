// Inert Babel AST inventory used as an independent oracle for native parsing.
// Requires an explicitly supplied existing @babel/parser; executes no source.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const args = process.argv.slice(2);
if (args.length < 4) {
  console.error('Usage: node js_full_bundle_inventory.cjs <parser-module> <output-json> <source-directory> <entry> [entry ...]');
  process.exit(2);
}
const [parserPath, output, directory, ...entries] = args;
const parser = require(path.resolve(parserPath));
const functionTypes = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
  'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod']);
const skipFields = new Set(['loc', 'extra', 'comments', 'leadingComments', 'innerComments',
  'trailingComments', 'tokens', 'errors']);
const bump = (counts, key) => { counts[key] = (counts[key] || 0) + 1; };
const ordered = value => Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)));
const files = [];
for (const entry of entries) {
  if (path.isAbsolute(entry) || entry.split(/[\\/]/).some(part => !part || part === '..' || part === '.'))
    throw new Error('Unsafe relative source path: ' + entry);
  const bytes = fs.readFileSync(path.join(directory, entry));
  const source = bytes.toString('utf8');
  if (!Buffer.from(source).equals(bytes)) throw new Error('Invalid UTF-8: ' + entry);
  const offsets = new Uint32Array(source.length + 1);
  const physicalLines = new Uint32Array(source.length + 1);
  let byte = 0, line = 1;
  for (let i = 0; i < source.length;) {
    offsets[i] = byte; physicalLines[i] = line;
    const codepoint = source.codePointAt(i);
    const units = codepoint > 0xffff ? 2 : 1;
    if (units === 2) { offsets[i + 1] = byte; physicalLines[i + 1] = line; }
    byte += codepoint < 0x80 ? 1 : codepoint < 0x800 ? 2 : codepoint < 0x10000 ? 3 : 4;
    if (source[i] === '\n' || (source[i] === '\r' && source[i + 1] !== '\n') ||
        codepoint === 0x2028 || codepoint === 0x2029) line++;
    i += units;
  }
  offsets[source.length] = byte; physicalLines[source.length] = line;
  const started = process.hrtime.bigint();
  const ast = parser.parse(source, {sourceType: 'unambiguous', errorRecovery: false});
  const parseMilliseconds = Number(process.hrtime.bigint() - started) / 1e6;
  const types = {}, operators = {}, variants = {}, parameterPatterns = {}, examples = {}, functions = [];
  let nodeCount = 0, maxDepth = 0;
  const stack = [{node: ast.program, parent: null, key: '', depth: 0}];
  while (stack.length) {
    const {node, parent, key, depth} = stack.pop();
    if (!node || typeof node !== 'object' || typeof node.type !== 'string') continue;
    nodeCount++; maxDepth = Math.max(maxDepth, depth); bump(types, node.type);
    if (node.operator) bump(operators, node.type + ':' + node.operator);
    for (const flag of ['async', 'generator', 'computed', 'optional', 'shorthand', 'static', 'prefix', 'delegate'])
      if (node[flag] === true) bump(variants, node.type + ':' + flag);
    if (typeof node.kind === 'string') bump(variants, node.type + ':kind=' + node.kind);
    if (typeof node.start === 'number' && typeof node.end === 'number') {
      const snippet = source.slice(node.start, Math.min(node.start + 140, node.end)).replace(/\s+/g, ' ');
      const example = {startByte: offsets[node.start], endByte: offsets[node.end],
        line: physicalLines[node.start], snippet};
      if (!examples[node.type] || node.end - node.start < examples[node.type].endByte - examples[node.type].startByte)
        examples[node.type] = example;
    }
    if (functionTypes.has(node.type)) {
      for (const parameter of node.params || []) bump(parameterPatterns, parameter.type);
      const name = node.id?.name || node.key?.name || node.key?.value ||
        (parent?.type === 'VariableDeclarator' && key === 'init' ? parent.id?.name : '') || '';
      functions.push({type: node.type, name: String(name), startByte: offsets[node.start],
        endByte: offsets[node.end], sourceLine: physicalLines[node.start], endLine: physicalLines[node.end],
        async: !!node.async, generator: !!node.generator, parameters: (node.params || []).map(p => p.type),
        bodyStatementCount: node.body?.type === 'BlockStatement' ? node.body.body.length : 1,
        conciseBody: node.body?.type !== 'BlockStatement'});
    }
    for (const [field, value] of Object.entries(node)) {
      if (skipFields.has(field)) continue;
      if (Array.isArray(value)) {
        for (let i = value.length - 1; i >= 0; i--) {
          const child = value[i];
          if (child && typeof child === 'object' && typeof child.type === 'string')
            stack.push({node: child, parent: node, key: field, depth: depth + 1});
        }
      } else if (value && typeof value === 'object' && typeof value.type === 'string') {
        stack.push({node: value, parent: node, key: field, depth: depth + 1});
      }
    }
  }
  functions.sort((a, b) => a.startByte - b.startByte || a.endByte - b.endByte);
  const functionCounts = {};
  for (const fn of functions) bump(functionCounts, fn.type);
  files.push({path: entry.replace(/\\/g, '/'), bytes: bytes.length,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'), physicalLines: line,
    parseMilliseconds, nodeCount, maxDepth, nodeTypes: ordered(types), operators: ordered(operators),
    variants: ordered(variants), parameterPatterns: ordered(parameterPatterns),
    functionCounts: ordered(functionCounts), functions, examples: ordered(examples)});
  console.log(`${entry}: ${nodeCount} AST nodes, ${functions.length} functions, ${Object.keys(types).length} node types, depth ${maxDepth}, ${parseMilliseconds.toFixed(1)}ms parse`);
}
fs.mkdirSync(path.dirname(path.resolve(output)), {recursive: true});
fs.writeFileSync(output, JSON.stringify({oracle: '@babel/parser', scope: 'Inert syntax inventory; no target execution.', files}, null, 2) + '\n');
