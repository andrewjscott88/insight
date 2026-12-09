// Exercise the shipped bridge with string-to-code compilation disabled by V8, without a DOM or browser.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const [assets, nicegui] = process.argv.slice(2);
let compiler;
const messages = [];
const errors = [];
const copied = [];
const methods = [];
const context = vm.createContext({
  document: {
    styleSheets: [{cssRules: []}],
    documentElement: {dataset: {}},
    querySelector() { return null; },
  },
  navigator: {clipboard: {writeText(value) { copied.push(value); }}},
  sessionStorage: {__nicegui_tab_id: 'test-tab'},
  console: {error(error) { errors.push(String(error)); }},
  Vue: {registerRuntimeCompiler(value) { compiler = value; }},
  clientId: 'test-client',
  socket: {emit(event, message) { messages.push({event, ...message}); }},
}, {codeGeneration: {strings: false, wasm: false}});
context.window = context;
vm.runInContext(fs.readFileSync(path.join(nicegui, 'static/nicegui.js'), 'utf8'), context);
for (const file of ['csp-templates.js', 'csp-commands.js', 'csp-runtime.js']) {
  vm.runInContext(fs.readFileSync(path.join(assets, file), 'utf8'), context);
}
context.insightCsp.install(context.Vue);
// NiceGUI's refreshable wrapper is loaded by the workspace even though it is not an elements/* class.
// Import the exact installed component; do not substitute a hand-copied template string.
const refreshableSource = fs.readFileSync(path.join(nicegui, 'functions/refreshable.js'), 'utf8');
const refreshable = await import(
  'data:text/javascript;base64,' + Buffer.from(refreshableSource).toString('base64')
);
assert.equal(typeof compiler(refreshable.default.template), 'function');
for (const template of context.insightCspTemplates(context.Vue).keys()) {
  assert.equal(typeof compiler(template), 'function');
  assert.equal(compiler(template)._rc, true);
}
assert.throws(() => compiler('<div>{{ globalThis.compromised = true }}</div>'), /Unreviewed/);
context.replaceUndefinedAttributes({});
for (const element of [
  {props: {':label': 'globalThis.compromised = true'}},
  {events: [{js_handler: '() => { globalThis.compromised = true; }'}]},
  {slots: {default: {template: '<div>{{ globalThis.compromised = true }}</div>'}}},
]) assert.throws(() => context.replaceUndefinedAttributes(element), /Unreviewed/);

const flush = () => new Promise((resolve) => setImmediate(resolve));
const command = [...context.insightCspCommands.keys()].find((value) => value.includes("dataset.text = 'large'"));
assert.ok(command, 'the generated map includes the real appearance command');
context.runJavascript(command, 'appearance');
await flush();
assert.equal(context.document.documentElement.dataset.text, 'large');

context.runMethod = (id, name, args) => { methods.push([id, name, args.length]); };
context.runJavascript('return runMethod(123, "focus", [])', 'focus');
await flush();
assert.deepEqual(methods, [[123, 'focus', 0]]);
const untrusted = '"); globalThis.compromised = true; //';
const clipboard = (value) => `
        if (navigator.clipboard) {
            navigator.clipboard.writeText(${value})
        }
        else {
            console.error('Clipboard API is only available in secure contexts (HTTPS or localhost).')
        }
    `;
context.runJavascript(clipboard(JSON.stringify(untrusted)), 'copy');
await flush();
assert.deepEqual(copied, [untrusted]);
for (const code of [
  'globalThis.compromised = true',
  command + '; globalThis.compromised = true',
  'return runMethod(123, "constructor", [])',
  'return runMethod(123, "focus", [globalThis.compromised = true])',
  clipboard('globalThis.compromised = true'),
]) context.runJavascript(code, 'refused');
await flush();
assert.equal(errors.length, 5);
assert.equal(messages.filter((message) => message.request_id === 'refused' && message.result === null).length, 5);
assert.equal(context.compromised, undefined);
assert.deepEqual(copied, [untrusted]);
assert.equal(methods.length, 1);
process.stdout.write('Finite CSP runtime: known commands work; untrusted templates and code are refused.\n');
