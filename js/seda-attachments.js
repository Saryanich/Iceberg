// SEDA Attachments v1 — random per-file key, encrypted metadata, 1 MiB streaming chunks.
import{ sedaUltraEncryptBytes,sedaUltraDecryptBytes,sedaUltraEncryptWithKey,sedaUltraDecrypt }from'./seda-ultra.js';
const CHUNK=1024*1024;
function b64(a){let s='';for(let i=0;i<a.length;i+=32768)s+=String.fromCharCode(...a.subarray(i,i+32768));return btoa(s);}
export async function encryptSedaAttachment(blob,chatKey,name='file'){
 if(!(blob instanceof Blob))throw TypeError('Ожидается Blob');
 const key='SEDAKEY:'+b64(crypto.getRandomValues(new Uint8Array(32)));
 const parts=[],ivs=[],sizes=[];
 for(let offset=0;offset<blob.size;offset+=CHUNK){
  const end=Math.min(offset+CHUNK,blob.size);
  const chunk=new Uint8Array(await blob.slice(offset,end).arrayBuffer());
  const encrypted=await sedaUltraEncryptBytes(chunk,key);
  parts.push(encrypted.ciphertext);ivs.push(encrypted.ivs);sizes.push(encrypted.ciphertext.length);
 }
 if(!blob.size){
  const encrypted=await sedaUltraEncryptBytes(new Uint8Array(),key);
  parts.push(encrypted.ciphertext);ivs.push(encrypted.ivs);sizes.push(encrypted.ciphertext.length);
 }
 return{
  ciphertext:new Blob(parts,{type:'application/octet-stream'}),
  wrappedKey:await sedaUltraEncryptWithKey(key,chatKey),
  encryptedMetadata:await sedaUltraEncryptWithKey(JSON.stringify({name:String(name||'file').slice(0,240),type:blob.type||'application/octet-stream',size:blob.size,ivs,sizes}),chatKey),
  version:1
 };
}
export async function decryptSedaAttachment(input,meta,chatKey){if(meta?.version!==1)throw Error('Неверная версия вложения');const key=await sedaUltraDecrypt(meta.wrappedKey,chatKey);if(!key?.startsWith('SEDAKEY:'))throw Error('Не удалось открыть ключ файла');const raw=await sedaUltraDecrypt(meta.encryptedMetadata,chatKey);if(!raw)throw Error('Не удалось открыть метаданные');const m=JSON.parse(raw);if(!Array.isArray(m.ivs)||!Array.isArray(m.sizes)||m.ivs.length!==m.sizes.length)throw Error('Повреждены блоки');const bytes=input instanceof Uint8Array?input:new Uint8Array(input),out=[];let pos=0;for(let i=0;i<m.sizes.length;i++){const n=Number(m.sizes[i]);if(!Number.isSafeInteger(n)||n<80||pos+n>bytes.length)throw Error('Повреждён блок');out.push(await sedaUltraDecryptBytes(bytes.subarray(pos,pos+n),m.ivs[i],key));pos+=n;}if(pos!==bytes.length)throw Error('Лишние данные');const blob=new Blob(out,{type:m.type||'application/octet-stream'});if(blob.size!==m.size)throw Error('Размер не совпадает');return{blob,fileName:m.name||'file',size:blob.size,mimeType:m.type||'application/octet-stream'};}
