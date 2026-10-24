"use strict";

function makeGreeting(name) {
    const stringsss = "this is some text";
    if (name.length === 0) {
        return stringsss;
    }
    return stringsss + ": " + name;
}

function countNames(names) {
    let count = 0;
    for (const name of names) {
        if (name.length > 0) {
            count += 1;
        }
    }
    return count;
}

function sumFirst(count) {
    let total = 0;
    for (let index = 0; index < count; index++) {
        total += index;
    }
    return total;
}

function countdown(count) {
    const values = [];
    while (count > 0) {
        values.push(count);
        count -= 1;
    }
    return values;
}

function punctuation() {
    return "https://example.invalid/a/*literal*/; x && y, z->q; quote: \"yes\"";
}

module.exports = { makeGreeting, countNames, sumFirst, countdown, punctuation };
