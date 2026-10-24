// Independent, inert Babel AST/token proof for native JavaScript formatting.
// Usage: node inspect_javascript_beautifier.cjs <existing-parser-module> <original.js> <formatted.js> [report.json]
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const [parserPath, originalPath, formattedPath, reportPath] = process.argv.slice(2);
if (!parserPath || !originalPath || !formattedPath) throw new Error('Expected parser module, original, formatted, optional report');
const parser = require(path.resolve(parserPath));
const original = fs.readFileSync(originalPath), formatted = fs.readFileSync(formattedPath);
const input = original.toString('utf8'), output = formatted.toString('utf8');
assert(original.equals(Buffer.from(input)) && formatted.equals(Buffer.from(output)), 'Invalid UTF-8');
const parse = source => parser.parse(source, {sourceType: 'unambiguous', tokens: true, plugins: ['jsx']});
const before = parse(input), after = parse(output);
const ignored = new Set(['start', 'end', 'loc', 'extra', 'leadingComments', 'innerComments', 'trailingComments']);
const canonical = node => JSON.stringify(node, (key, value) => ignored.has(key) ? undefined : value);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const beforeAst = hash(canonical(before.program)), afterAst = hash(canonical(after.program));
assert.equal(beforeAst, afterAst, 'Babel AST changed during formatting');
assert.equal(before.tokens.length, after.tokens.length, 'Concrete token count changed');
const tokenHash = crypto.createHash('sha256');
for (let i = 0; i < before.tokens.length; i++) {
  const a = before.tokens[i], b = after.tokens[i];
  const typeA = typeof a.type === 'string' ? a.type : a.type.label;
  const typeB = typeof b.type === 'string' ? b.type : b.type.label;
  assert.equal(typeA, typeB, `Token ${i} kind changed`);
  const left = input.slice(a.start, a.end), right = output.slice(b.start, b.end);
  assert.equal(left, right, `Token ${i} bytes changed`);
  tokenHash.update(JSON.stringify([typeA, left]) + '\n');
}
const mapping = fs.existsSync(formattedPath + '.map.json') ? JSON.parse(fs.readFileSync(formattedPath + '.map.json', 'utf8')) : null;
let lastInput = 0, lastOutput = 0;
for (const [out, source, length] of mapping?.spans || []) {
  assert(Number.isSafeInteger(out) && Number.isSafeInteger(source) && Number.isSafeInteger(length));
  assert(length > 0 && source >= lastInput && out >= lastOutput);
  assert(source + length <= original.length && out + length <= formatted.length);
  assert(original.subarray(source, source + length).equals(formatted.subarray(out, out + length)), 'Span changed bytes');
  assert(/^[ \n]*$/.test(formatted.subarray(lastOutput, out).toString('utf8')), 'Inserted non-formatting bytes');
  lastInput = source + length; lastOutput = out + length;
}
if (mapping) assert(/^[ \n]*$/.test(formatted.subarray(lastOutput).toString('utf8')), 'Invalid output suffix');
const breaks = buffer => {
  const result = [0];
  for (let i = 0; i < buffer.length;) {
    if (buffer[i] === 13) { i += buffer[i + 1] === 10 ? 2 : 1; result.push(i); }
    else if (buffer[i] === 10) result.push(++i);
    else if (buffer[i] === 0xe2 && buffer[i + 1] === 0x80 && (buffer[i + 2] === 0xa8 || buffer[i + 2] === 0xa9)) {
      i += 3; result.push(i);
    } else i++;
  }
  return result;
};
const sourceStarts = breaks(original), outputStarts = breaks(formatted);
if (outputStarts.at(-1) === formatted.length) outputStarts.pop();
if (mapping) {
  assert.equal(mapping.lineSource.length, outputStarts.length);
  assert.equal(mapping.lineSourceByte.length, outputStarts.length);
}
const upperBound = (values, needle) => {
  let low = 0, high = values.length;
  while (low < high) { const middle = low + ((high - low) >> 1); if (values[middle] <= needle) low = middle + 1; else high = middle; }
  return low;
};
for (let i = 0, span = 0; mapping && i < outputStarts.length; i++) {
  const source = mapping.lineSourceByte[i];
  assert(Number.isInteger(source) && source >= 0 && source <= original.length);
  assert(source === original.length || (original[source] & 0xc0) !== 0x80, 'Map splits UTF-8 character');
  assert.equal(mapping.lineSource[i], upperBound(sourceStarts, source), 'Source line disagrees with byte');
  while (span + 1 < mapping.spans.length && mapping.spans[span][0] + mapping.spans[span][2] <= outputStarts[i]) span++;
  const selected = mapping.spans[span];
  const expected = selected[1] + Math.max(0, Math.min(outputStarts[i] - selected[0], selected[2]));
  assert.equal(source, expected, 'Output row maps outside its exact segment');
}
const report = {original: path.resolve(originalPath), formatted: path.resolve(formattedPath),
  originalSha256: hash(original), formattedSha256: hash(formatted), astSha256: beforeAst,
  tokenSha256: tokenHash.digest('hex'), tokenCount: before.tokens.length, spanCount: mapping?.spans.length ?? null, mapsVerified: !!mapping,
  originalBytes: original.length, formattedBytes: formatted.length, originalLines: sourceStarts.length,
  formattedLines: outputStarts.length, scope: 'Independent Babel AST and exact token/comment/literal equality; ' +
    (mapping ? 'exact monotonic byte spans and source line maps verified. ' : 'span maps were not provided. ') + 'No JavaScript executed.'};
if (reportPath) { fs.mkdirSync(path.dirname(path.resolve(reportPath)), {recursive: true}); fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n'); }
console.log(`PASS: ${report.tokenCount} unchanged tokens; identical Babel AST; ${report.formattedLines} formatted lines; ` +
  (mapping ? `${report.spanCount} exact spans` : 'maps not provided'));
