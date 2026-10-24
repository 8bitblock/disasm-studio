// Authored syntax-only binding probes; importing or calling these is unnecessary.
import {item as importedItem} from "fixture-module";

export function constantAssignment() {
  const fixed = 1;
  fixed = 2;
  return fixed;
}
export function constantUpdate() {
  const fixed = 1;
  fixed++;
  return fixed;
}
export function constantCompound() {
  const fixed = 1;
  fixed += 2;
  return fixed;
}
export function constantDestructure(values) {
  const fixed = 1;
  [fixed] = values;
  return fixed;
}
export function constantNestedDestructure(values, fallback) {
  const fixed = 1;
  ({items: [fixed = fallback()]} = values);
  return fixed;
}
export function importAssignment() {
  importedItem = 2;
  return importedItem;
}
export function importDestructure(values) {
  ({item: importedItem} = values);
  return importedItem;
}
export const namedFunction = function innerName(value) {
  innerName = value;
  return innerName;
};
export const namedClass = class InnerClass {
  replace(value) { InnerClass = value; return InnerClass; }
};
export function localClassReassignment() {
  class MutableClass {}
  MutableClass = 1;
  return MutableClass;
}
export function blockAndGlobal() {
  { let external = 1; external++; }
  return external;
}
export function aliases() {
  let $item = 1;
  let _dollar_item = 2;
  return [$item, _dollar_item];
}
export function parameterVar(value) {
  var value;
  return value;
}
export function declarationPattern(values) {
  const [fixed] = values;
  return fixed;
}
export function assignmentPattern(values) {
  let item = 0;
  [item] = values;
  return item;
}
export const $exported = 1;
export function _dollar_exported() { return $exported; }
