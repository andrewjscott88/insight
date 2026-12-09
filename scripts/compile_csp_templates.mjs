// Development-time compilation of installed, hash-locked NiceGUI templates using its bundled Vue.
// No compiler or string-to-code fallback runs in the shipped page.
import fs from 'node:fs';
import vm from 'node:vm';

let input = '';
for await (const chunk of process.stdin) input += chunk;
const {vue, templates} = JSON.parse(input);
const source = fs.readFileSync(vue, 'utf8');
const Vue = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
const entries = [];
for (const [name, literal] of Object.entries(templates).sort()) {
  if (literal.includes('${')) throw new Error(`Dynamic template is not reviewed: ${name}`);
  const template = vm.runInNewContext(literal, Object.create(null), {timeout: 1000});
  const render = Vue.compile(template, {hoistStatic: false}).toString();
  if (render.includes('_hoisted_')) throw new Error(`Unbound template constant: ${name}`);
  entries.push(`  [${JSON.stringify(template)}, ${render}],`);
}
process.stdout.write(
  '// Generated from NiceGUI templates using its bundled Vue compiler. Both are MIT licensed.\n' +
  '// See NOTICE. Regenerate with scripts/build_csp_assets.py; do not edit.\n' +
  'window.insightCspTemplates = (_Vue) => new Map([\n' + entries.join('\n') + '\n]);\n'
);
