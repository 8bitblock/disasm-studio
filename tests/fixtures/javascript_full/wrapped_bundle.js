// Authored bundled shapes. Parse only: tests never execute this entry point.
(() => {
  "use strict";
  const unicode = "café — 日本語 😀";
  const modules = {
    10(module, exports, require) {
      const prefix = "this is some text";
      function greet(name) {
        return prefix + ": " + name;
      }
      const repeat = function repeatCharacter(character, count) {
        let result = "";
        while (count-- > 0) result += character;
        return result;
      };
      const select = value => value?.label ?? "missing";
      exports.greet = greet;
      exports.repeat = repeat;
      exports.select = select;
    },
    20: function(module, exports, require) {
      const {greet: makeGreeting, ...helpers} = require(10);
      exports.run = async function run(items = [], ...rest) {
        let total = 0;
        for (let index = 0; index < items.length; index++) {
          if (!items[index]) continue;
          total += items[index];
        }
        const labels = items.map((item, index) => `${index}: ${makeGreeting(item)}`);
        return {total, labels, first: helpers.select(rest[0])};
      };
    }
  };
  const cache = {};
  function require(id) {
    if (cache[id]) return cache[id].exports;
    const module = cache[id] = {exports: {}};
    modules[id](module, module.exports, require);
    return module.exports;
  }
  require(20);
})();
