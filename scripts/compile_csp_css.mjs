// Development-only adapter for NiceGUI's locked, bundled Tailwind browser compiler.
// The minimal document supplies fixed build inputs; it neither fetches nor loads runtime page content.
import fs from 'node:fs';
import vm from 'node:vm';
import {performance} from 'node:perf_hooks';

let input = '';
for await (const chunk of process.stdin) input += chunk;
const {tailwind, classes} = JSON.parse(input);
const source = fs.readFileSync(tailwind, 'utf8');
let complete;
const result = new Promise((resolve) => { complete = resolve; });
const style = {
  set textContent(css) { complete(css); },
};
const document = {
  createElement(tag) {
    if (tag !== 'style') throw new Error(`Unexpected build element: ${tag}`);
    return style;
  },
  querySelectorAll(selector) {
    if (selector === 'style[type="text/tailwindcss"]') return [{
      textContent: '@custom-variant dark (&:where(body.body--dark, body.body--dark *));',
    }];
    if (selector === '[class]') return [{classList: classes}];
    throw new Error(`Unexpected build selector: ${selector}`);
  },
  head: {append() {}},
  documentElement: {},
};
const context = {
  document,
  MutationObserver: class { observe() {} },
  performance,
  console,
};
vm.runInNewContext(source, context, {timeout: 10000});
const deadline = setTimeout(() => {
  console.error('The locked Tailwind compiler did not produce CSS. Review its build adapter.');
  process.exit(1);
}, 10000);
process.stdout.write(await result);
clearTimeout(deadline);
