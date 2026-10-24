export function decorate(name) {
    return `Hello, ${name}!`;
}

export function selectLabel(enabled) {
    return enabled ? "ready" : "waiting";
}

export const double = (value) => value * 2;

// These constructs intentionally exercise visible approximation/unsupported
// reporting rather than claiming JavaScript and Python have identical behavior.
export async function promiseExample(load) {
    const value = await load();
    return value?.label ?? "missing";
}
