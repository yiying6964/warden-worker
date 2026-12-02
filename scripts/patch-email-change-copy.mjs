import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

// Keep the pinned upstream UI and only correct the delivery instruction. This
// deployment uses a separately delivered administrator code, not email delivery.
const root = process.argv[2] || 'public/web-vault';
let patched = 0;
function walk(dir) {
  for (const item of readdirSync(dir, {withFileTypes:true})) {
    const path = join(dir, item.name);
    if (item.isDirectory()) walk(path);
    else if (item.name === 'messages.json') {
      const data = JSON.parse(readFileSync(path, 'utf8'));
      if (!data.changeEmailDesc) continue;
      const chinese = /[\\/]zh[^\\/]*[\\/]/i.test(path);
      data.changeEmailDesc.message = chinese
        ? '\u6b64\u90e8\u7f72\u4e0d\u53d1\u9001\u9a8c\u8bc1\u90ae\u4ef6\u3002\u8bf7\u8f93\u5165\u7ba1\u7406\u5458\u4e3a\u672c\u6b21\u90ae\u7bb1\u53d8\u66f4\u63d0\u4f9b\u7684\u4e00\u6b21\u6027\u6388\u6743\u7801\u3002'
        : 'This deployment does not send verification email. Enter the one-time administrator approval code for this email change.';
      writeFileSync(path, JSON.stringify(data));
      patched++;
    }
  }
}
walk(root);
if (!patched) throw new Error('Pinned Web Vault locale layout changed; no email-change copy patched');
console.log(`Updated email change instructions in ${patched} locales`);
