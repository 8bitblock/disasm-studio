/// <reference types="vite/client" />

declare module 'node:test' {
  function test(name: string, fn: () => void | Promise<void>): void;
  export default test;
}

declare module 'node:assert/strict' {
  const assert: {
    equal<T>(actual: T, expected: T, message?: string): void;
    ok(value: unknown, message?: string): asserts value;
  };
  export default assert;
}
