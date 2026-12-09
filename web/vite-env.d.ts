/// <reference types="vite/client" />

declare module 'node:test' {
  type TestFn = () => void | Promise<void>;
  function test(name: string, fn: TestFn): Promise<void>;
  export default test;
}

declare module 'node:assert/strict' {
  const assert: {
    ok(value: unknown, message?: string | Error): asserts value;
    equal<T>(actual: T, expected: T, message?: string | Error): void;
    notEqual<T>(actual: T, expected: T, message?: string | Error): void;
    deepEqual<T>(actual: T, expected: T, message?: string | Error): void;
    match(string: string, regexp: RegExp, message?: string | Error): void;
  };
  export default assert;
}
