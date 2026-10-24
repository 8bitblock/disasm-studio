// Authored semantic probes. Parsing/coverage tests do not execute these.
function optionalContinuation(value, index, argument) {
  return value?.items[index()]?.run?.(argument());
}
function groupedOptional(value) {
  return (value?.items).length;
}
function optionalDelete(value, key) {
  return delete value?.[key()];
}
function computedPropertyOrder(key, value) {
  return {[key()]: value()};
}
function destructuringOrder(makeSource, makeKey, target, next) {
  ({[makeKey()]: target[next()]} = makeSource());
  return target;
}
function nestedPatternOrder(makeSource, firstKey, secondKey, fallback) {
  const {[firstKey()]: {value = fallback()}, [secondKey()]: next} = makeSource();
  return [value, next];
}
function prototypeForms(prototype) {
  return [{__proto__: prototype}, {["__proto__"]: prototype}];
}
function lexicalShadow() {
  let value = 1;
  { let value = 2; value++; }
  return value;
}
function catchShadow() {
  let error = "outer";
  try { throw "inner"; } catch (error) { error += " caught"; }
  return error;
}
function varRedeclaration() {
  var value = 1;
  var value;
  return value;
}
function shadowUndefined(undefined) {
  return undefined;
}
function defaultParameterOrder(first = later, later = 2) {
  return [first, later];
}
async function asyncWithoutAwait() {
  return 1;
}
function perIterationClosures() {
  const functions = [];
  for (let index = 0; index < 3; index++) functions.push(() => index);
  return functions;
}
function continueFinally(events) {
  for (let index = 0; index < 2; events.push("step"), index++) {
    try { continue; } finally { events.push("finally"); }
  }
  return events;
}
function labeledContinueFinally(events) {
  OUTER: for (let index = 0; index < 2; events.push("step"), index++) {
    try { for (;;) continue OUTER; } finally { events.push("finally"); }
  }
  return events;
}
