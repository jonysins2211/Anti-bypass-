const crypto = require('crypto');
const { linkSecret } = require('./linksign');
const CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function secret(){return linkSecret();}
function makeCode(len=6){let s='';for(let i=0;i<len;i++)s+=CHARS[crypto.randomInt(CHARS.length)];return s;}
function sign(payload){return crypto.createHmac('sha256',secret()).update(payload).digest('hex');}
function createCaptcha(sid){
  const code=makeCode(); const exp=Date.now()+5*60*1000;
  const payload=`${sid}.${exp}.${code}`;
  const token=Buffer.from(`${exp}.${sign(payload)}`).toString('base64url');
  const letters=code.split('').map((c,i)=>`<text x="${18+i*34}" y="${38+(i%2?6:-4)}" font-family="monospace" font-size="34" font-weight="bold" fill="#fff" transform="rotate(${(i%3-1)*8} ${18+i*34} 34)">${c}</text>`).join('');
  const lines=Array.from({length:5},(_,i)=>`<line x1="0" y1="${8+i*11}" x2="220" y2="${50-i*9}" stroke="rgba(255,163,107,0.5)" stroke-width="1.5"/>`).join('');
  const svg=`<svg xmlns="http://www.w3.org/2000/svg" width="220" height="60"><rect width="220" height="60" rx="10" fill="#1b1b38"/>${lines}${letters}</svg>`;
  return {svg,token,code};
}
function verifyCaptcha(sid,answer,token){
  if(!sid||!answer||!token)return false;
  try{
    const [expStr,mac]=Buffer.from(token,'base64url').toString().split('.');
    const exp=Number(expStr); if(!exp||Date.now()>exp||!mac)return false;
    const code=String(answer).trim().toUpperCase();
    const expected=sign(`${sid}.${exp}.${code}`);
    if(mac.length!==expected.length)return false;
    return crypto.timingSafeEqual(Buffer.from(mac),Buffer.from(expected));
  }catch(e){return false;}
}
module.exports={createCaptcha,verifyCaptcha,CHARS};
