import { readFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { Script, runInNewContext } from 'node:vm';
import assert from 'node:assert/strict';

const html=readFileSync(new URL('../offline/index.html', import.meta.url),'utf8');
const scripts=[...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g)];
assert.ok(scripts.length>=4,'All REA scripts present');
for(let i=0;i<scripts.length;i++)new Script(scripts[i][1],{filename:`REA-script-${i}.js`});
const marker='class SHA256Stream {';
const start=html.indexOf(marker);
const stop=html.indexOf('if(typeof globalThis',start);
assert.ok(start>0 && stop>start,'Streamed SHA-256 is included in the public site');
const shaClass=html.slice(start,stop);
const SHA256Stream=runInNewContext(shaClass+'SHA256Stream;');
for(const size of [0,1,3,55,56,63,64,65,1000,1000001]) {
 const input=randomBytes(size),h=new SHA256Stream();
 for(let i=0;i<input.length;i+=41)h.update(new Uint8Array(input.subarray(i,i+41)));
 assert.equal(h.hex(),createHash('sha256').update(input).digest('hex'),`size ${size}`);
}
assert.match(html,/Repository is not private or this token lacks write permission/);
assert.match(html,/The public REA code repository is prohibited/);
assert.match(html,/rea-private-large\.yml/);
assert.match(html,/uploads/);
console.log('REA private large upload: script syntax, SHA-256 stream, and private-only guard checks passed');