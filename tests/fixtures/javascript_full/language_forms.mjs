// Authored coverage of syntax found in real Electron bundles. Never executed.
import {format as externalFormat} from "external-module";

export function classify(value, {fallback = "unknown", ...options} = {}, ...rest) {
  const [first, , third = 3, ...tail] = rest;
  let result;
  switch (typeof value) {
    case "string":
      result = /[a-z]+/giu.test(value) ? value : fallback;
      break;
    case "number":
    case "boolean":
      result = String(value);
      break;
    default:
      result = value?.name ?? options["default"] ?? fallback;
  }
  return {result, first, third, tail};
}

export async function collect(stream, transform = value => value) {
  const output = [];
  try {
    for await (const [key, value] of stream) {
      output.push(await transform({key, value}));
    }
  } catch (error) {
    throw new Error(`collection failed: ${error?.message}`);
  } finally {
    await stream.close?.();
  }
  return output;
}

export function loops(values) {
  let sum = 0;
  OUTER: for (let row = 0; row < values.length; row++) {
    for (let column = 0; column < values[row].length; column++) {
      if (values[row][column] < 0) continue OUTER;
      if (values[row][column] === 99) break OUTER;
      sum += values[row][column];
    }
  }
  do { sum--; } while (sum > 10);
  for (const name in values) {
    if (!(name in values)) continue;
    sum++, sum += +name;
  }
  return sum;
}

export class Counter extends BaseCounter {
  static category = "example";
  #value = 0;
  constructor(initial = 0) {
    super(initial);
    this.#value = initial;
  }
  get value() { return this.#value; }
  set value(next) { this.#value = next; }
  #increase(amount) { return this.#value += amount; }
  static from(value) { return new this(value); }
  [Symbol.iterator]() { return this.values(); }
  *values() { yield this.#value; yield* [this.#increase(1)]; }
  async save(writer) { return await writer(this.#value); }
}

export const object = {
  value: 1,
  ["computed" + "Key"]: 2,
  get current() { return this.value; },
  set current(value) { this.value = value; },
  async resolve() { return await externalFormat(this.value); },
  *sequence() { yield this.value; },
  nested: class NamedLocal {
    method({value}, [first]) { return value + first; }
  }
};

export function operations(target, key, fallback) {
  target[key] ??= fallback();
  target[key] &&= 3;
  target[key] ||= 4;
  let number = (target[key] = 2, target[key]++);
  number <<= 1;
  number >>>= 1;
  delete target.other;
  void target?.missing?.();
  const text = externalFormat`amount ${number} and ${target[key]}`;
  return {...target, text, number: ~number, valid: target instanceof Object};
}

export default function optional(receiver, key) {
  return receiver?.[key]?.(1, ...[2, 3]) ?? null;
}
