const {test}=require('node:test');const assert=require('node:assert');
process.env.LINK_SECRET='test-secret';
const {createCaptcha,verifyCaptcha}=require('../utils/captcha');
test('capital alphanumeric code, svg no plain answer token',()=>{const c=createCaptcha('sid1');assert.match(c.code,/^[A-Z0-9]{6}$/);assert.ok(c.svg.includes('<svg'));});
test('correct answer passes case-insensitive',()=>{const c=createCaptcha('sid1');assert.ok(verifyCaptcha('sid1',c.code.toLowerCase(),c.token));});
test('wrong answer / wrong sid fails',()=>{const c=createCaptcha('sid1');assert.ok(!verifyCaptcha('sid1','ZZZZZZ',c.token));assert.ok(!verifyCaptcha('sid2',c.code,c.token));});
