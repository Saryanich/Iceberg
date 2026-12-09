// SEDA Ultra v1 — five-layer AES-256-GCM for text and binary data.
const PREFIX='SEDAULTRA1:',LAYERS=5;
function b64(v){const a=v instanceof Uint8Array?v:new Uint8Array(v);let s='';for(let i=0;i<a.length;i+=32768)s+=String.fromCharCode(...a.subarray(i,i+32768));return btoa(s);}
function un64(s){const b=atob(s),a=new Uint8Array(b.length);for(let i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a;}
async function derive(k){if(typeof k!=='string'||!k.startsWith('SEDAKEY:'))throw Error('Некорректный ключ SEDA');const h=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(k)),m=await crypto.subtle.importKey('raw',h,'HKDF',false,['deriveKey']),salt=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('Iceberg SEDA Ultra v1')),out=[];for(let i=0;i<LAYERS;i++)out.push(await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:new TextEncoder().encode('Iceberg SEDA Ultra v1 / AES-256-GCM / layer '+i)},m,{name:'AES-GCM',length:256},false,['encrypt','decrypt']));return out;}
export async function sedaUltraEncryptBytes(input,key){const ks=await derive(key);let bytes=input instanceof Uint8Array?input:new Uint8Array(input);const ivs=[];for(const k of ks){const iv=crypto.getRandomValues(new Uint8Array(12));bytes=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,tagLength:128},k,bytes));ivs.push(b64(iv));}return{v:1,ivs,ciphertext:bytes};}
export async function sedaUltraDecryptBytes(input,ivs,key){if(!Array.isArray(ivs)||ivs.length!==LAYERS)throw Error('Некорректные параметры SEDA');const ks=await derive(key);let bytes=input instanceof Uint8Array?input:new Uint8Array(input);for(let i=ks.length-1;i>=0;i--){const iv=un64(ivs[i]);if(iv.length!==12)throw Error('Некорректный IV');bytes=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,tagLength:128},ks[i],bytes));}return bytes;}
export async function sedaUltraEncryptWithKey(text,key){const e=await sedaUltraEncryptBytes(new TextEncoder().encode(String(text)),key);return PREFIX+JSON.stringify({v:1,ivs:e.ivs,c:b64(e.ciphertext)});}
export async function sedaUltraDecrypt(payload,key){try{if(typeof payload!=='string'||!payload.startsWith(PREFIX))return null;const e=JSON.parse(payload.slice(PREFIX.length));if(e?.v!==1||typeof e.c!=='string')return null;return new TextDecoder().decode(await sedaUltraDecryptBytes(un64(e.c),e.ivs,key));}catch(e){console.error('[SEDA Ultra]',e);return null;}}
export function isSedaUltraPayload(v){return typeof v==='string'&&v.startsWith(PREFIX);}
export function isSedaChatKey(v){return typeof v==='string'&&v.startsWith('SEDAKEY:');}
export async function createSedaMessageKeyCheck(key,a,b){if(!isSedaChatKey(key))throw Error('Некорректный ключ SEDA');const p=[String(a||''),String(b||'')].sort().join('|'),h=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('Iceberg SEDA safety number v1|'+p+'|'+key)));return Array.from(h.subarray(0,30),x=>String(x%10)).join('').match(/.{1,5}/g).join(' ');}


// SEDA Ultra Attachments Lite v1 — one authenticated AES-256-GCM pass.
// Text-message SEDA Ultra v1 above remains five-layer and backward compatible.
const ATTACHMENT_ONCE_INFO = 'Iceberg SEDA Ultra Attachments Lite v1 / AES-256-GCM';
async function deriveAttachmentOnceKey(key) {
    if (typeof key !== 'string' || !key.startsWith('SEDAKEY:')) {
        throw new Error('Некорректный ключ SEDA для вложения');
    }
    const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(key)
    );
    const master = await crypto.subtle.importKey(
        'raw', digest, 'HKDF', false, ['deriveKey']
    );
    const salt = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode('Iceberg SEDA Ultra Attachments Lite salt v1')
    );
    return await crypto.subtle.deriveKey(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt,
            info: new TextEncoder().encode(ATTACHMENT_ONCE_INFO)
        },
        master,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

export async function sedaUltraEncryptBytesOnce(input, key) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const aesKey = await deriveAttachmentOnceKey(key);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        aesKey,
        bytes
    );
    return { version: 1, iv: b64(iv), ciphertext: new Uint8Array(ciphertext) };
}

export async function sedaUltraDecryptBytesOnce(input, ivText, key) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const iv = un64(ivText);
    if (iv.length !== 12) throw new Error('Некорректный SEDA IV вложения');
    const aesKey = await deriveAttachmentOnceKey(key);
    const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        aesKey,
        bytes
    );
    return new Uint8Array(plaintext);
}
