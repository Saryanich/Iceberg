// SEDA Attachments Lite v1.
// C2A File->Code container + optional lossless gzip + one SEDA Ultra AES-256-GCM pass.
// New payloads are transported as Base64 chunks in Firestore documents; no Storage upload.
import {
    sedaUltraEncryptBytesOnce,
    sedaUltraDecryptBytesOnce,
    sedaUltraDecryptBytes,
    sedaUltraDecrypt
} from './seda-ultra.js';

const TRANSPORT = 'firestore-c2a-lite-v1';
const C2A_MAGIC = [0x43, 0x32, 0x46, 0x37]; // Same C2F7 signature as Saryanich/c2a File -> Code.
const C2A_VERSION = 7;
export const SEDA_ATTACHMENT_CHUNK_BYTES = 192 * 1024; // Base64 remains well below Firestore's 1 MiB/document limit.
const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;

const CRC_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let value = n;
        for (let bit = 0; bit < 8; bit++) {
            value = (value & 1) ? (0xEDB88320 ^ (value >>> 1)) : (value >>> 1);
        }
        table[n] = value >>> 0;
    }
    return table;
})();

function crc32(bytes) {
    let value = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) {
        value = CRC_TABLE[(value ^ bytes[i]) & 0xFF] ^ (value >>> 8);
    }
    return (value ^ 0xFFFFFFFF) >>> 0;
}

function crc32Hex(bytes) {
    return crc32(bytes).toString(16).padStart(8, '0');
}

function bytesToBase64(bytes) {
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 32768) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
    }
    return btoa(binary);
}

function base64ToBytes(value) {
    if (typeof value !== 'string') throw new Error('Повреждён текстовый фрагмент вложения');
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

async function gzipIfSmaller(input) {
    if (input.byteLength < 1024 || typeof CompressionStream !== 'function') {
        return { bytes: input, compression: 'none' };
    }
    try {
        const stream = new Blob([input]).stream().pipeThrough(new CompressionStream('gzip'));
        const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
        return compressed.length < input.length
            ? { bytes: compressed, compression: 'gzip' }
            : { bytes: input, compression: 'none' };
    } catch (error) {
        console.warn('[SEDA Attachments Lite] Lossless gzip unavailable; keeping original bytes:', error);
        return { bytes: input, compression: 'none' };
    }
}

async function gunzip(input) {
    if (typeof DecompressionStream !== 'function') {
        throw new Error('Этот браузер не поддерживает восстановление GZIP-вложений');
    }
    const stream = new Blob([input]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Uint8Array(await new Response(stream).arrayBuffer());
}

// C2A File -> Code container. Header and CRC layout match the c2a repository.
function encodeC2A(fileBytes, metadata) {
    const metaBytes = new TextEncoder().encode(JSON.stringify(metadata));
    if (metaBytes.length > 65535) throw new Error('Слишком длинные метаданные C2A');
    if (fileBytes.length > 0xFFFFFFFF) throw new Error('Файл слишком большой для контейнера C2A');

    const output = new Uint8Array(16 + metaBytes.length + fileBytes.length);
    output.set(C2A_MAGIC, 0);
    const view = new DataView(output.buffer);
    view.setUint16(4, C2A_VERSION, true);
    view.setUint16(6, metaBytes.length, true);
    view.setUint32(8, fileBytes.length, true);
    output.set(metaBytes, 16);
    output.set(fileBytes, 16 + metaBytes.length);
    view.setUint32(12, crc32(output.subarray(16)), true);
    return output;
}

function decodeC2A(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (bytes.length < 16 || !C2A_MAGIC.every((value, index) => bytes[index] === value)) {
        throw new Error('Неверная сигнатура C2A');
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const version = view.getUint16(4, true);
    const metaLength = view.getUint16(6, true);
    const dataLength = view.getUint32(8, true);
    if (version !== C2A_VERSION) throw new Error('Неподдерживаемая версия C2A');
    if (16 + metaLength + dataLength !== bytes.length) {
        throw new Error('Некорректная длина контейнера C2A');
    }
    if (crc32(bytes.subarray(16)) !== view.getUint32(12, true)) {
        throw new Error('CRC32 контейнера C2A не совпадает');
    }

    let metadata;
    try {
        metadata = JSON.parse(new TextDecoder().decode(bytes.subarray(16, 16 + metaLength)));
    } catch {
        throw new Error('Не удалось прочитать метаданные C2A');
    }
    const payload = bytes.slice(16 + metaLength);
    if (!metadata || metadata.size !== payload.length) {
        throw new Error('Размер данных C2A не совпадает с метаданными');
    }
    return { metadata, payload };
}

export async function encryptSedaAttachment(blob, chatKey, name = 'file') {
    if (!(blob instanceof Blob)) throw new TypeError('Ожидается Blob');
    if (blob.size > MAX_ATTACHMENT_BYTES) throw new Error('Файл превышает лимит 25 МиБ');
    if (!chatKey?.startsWith('SEDAKEY:')) throw new Error('Не готов ключ SEDA для вложения');

    // Match the original Saryanich/c2a File -> Code path byte-for-byte:
    // original file bytes are placed directly in the C2F7 v7 container.
    // No pre-compression or media transcoding is applied to new uploads.
    const original = new Uint8Array(await blob.arrayBuffer());
    const metadata = {
        name: String(name || 'file').slice(0, 240),
        type: blob.type || 'application/octet-stream',
        size: original.length
    };
    const c2aBytes = encodeC2A(original, metadata);

    // The per-message SEDA key is unique and is already distributed to recipient devices
    // by SEDA Offline envelopes. Encrypt the complete C2A container exactly once.
    const sealed = await sedaUltraEncryptBytesOnce(c2aBytes, chatKey);
    const ciphertext = sealed.ciphertext;
    const chunks = [];
    for (let offset = 0, index = 0; offset < ciphertext.length; offset += SEDA_ATTACHMENT_CHUNK_BYTES, index++) {
        const bytes = ciphertext.subarray(offset, Math.min(offset + SEDA_ATTACHMENT_CHUNK_BYTES, ciphertext.length));
        chunks.push({
            index,
            data: bytesToBase64(bytes),
            crc32: crc32Hex(bytes)
        });
    }
    if (!chunks.length) throw new Error('Получился пустой зашифрованный контейнер');

    return {
        transport: TRANSPORT,
        version: 1,
        algorithm: 'SEDA_ULTRA_AES_256_GCM_ONCE',
        iv: sealed.iv,
        byteLength: ciphertext.length,
        chunkSize: SEDA_ATTACHMENT_CHUNK_BYTES,
        chunkCount: chunks.length,
        chunks
    };
}

export async function assembleSedaAttachmentChunks(records, attachment) {
    if (attachment?.transport !== TRANSPORT || attachment.version !== 1) {
        throw new Error('Неподдерживаемый формат текстового вложения');
    }
    if (!Number.isSafeInteger(attachment.chunkCount) || attachment.chunkCount < 1 || attachment.chunkCount > 256) {
        throw new Error('Некорректное количество фрагментов вложения');
    }
    if (!Number.isSafeInteger(attachment.byteLength) || attachment.byteLength < 16 || attachment.byteLength > MAX_ATTACHMENT_BYTES + 8192) {
        throw new Error('Некорректный размер зашифрованного вложения');
    }
    if (attachment.chunkSize !== SEDA_ATTACHMENT_CHUNK_BYTES ||
        attachment.chunkCount !== Math.ceil(attachment.byteLength / SEDA_ATTACHMENT_CHUNK_BYTES)) {
        throw new Error('Некорректные параметры разбиения вложения');
    }
    if (!Array.isArray(records) || records.length !== attachment.chunkCount) {
        throw new Error('Получены не все части вложения');
    }

    const ordered = [...records].sort((a, b) => Number(a.index) - Number(b.index));
    const output = new Uint8Array(attachment.byteLength);
    let offset = 0;
    for (let index = 0; index < ordered.length; index++) {
        const record = ordered[index];
        if (!record || record.index !== index || typeof record.data !== 'string') {
            throw new Error('Пропущен или повреждён фрагмент №' + (index + 1));
        }
        const chunk = base64ToBytes(record.data);
        const expectedLength = Math.min(SEDA_ATTACHMENT_CHUNK_BYTES, output.length - offset);
        if (chunk.length !== expectedLength) throw new Error('Неверный размер фрагмента №' + (index + 1));
        if (crc32Hex(chunk) !== record.crc32) {
            throw new Error('Контрольная сумма фрагмента №' + (index + 1) + ' не совпадает');
        }
        if (offset + chunk.length > output.length) {
            throw new Error('Размер фрагментов превышает размер вложения');
        }
        output.set(chunk, offset);
        offset += chunk.length;
    }
    if (offset !== output.length) throw new Error('Собранный размер вложения не совпадает');
    return output;
}

async function decryptLegacySedaAttachment(input, meta, chatKey) {
    // Backward compatibility with the old Storage-based five-layer attachment format.
    if (meta?.version !== 1) throw new Error('Неверная версия старого вложения');
    const key = await sedaUltraDecrypt(meta.wrappedKey, chatKey);
    if (!key?.startsWith('SEDAKEY:')) throw new Error('Не удалось открыть ключ старого файла');
    const raw = await sedaUltraDecrypt(meta.encryptedMetadata, chatKey);
    if (!raw) throw new Error('Не удалось открыть метаданные старого файла');
    const details = JSON.parse(raw);
    if (!Array.isArray(details.ivs) || !Array.isArray(details.sizes) ||
        details.ivs.length !== details.sizes.length) {
        throw new Error('Повреждены блоки старого вложения');
    }
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const parts = [];
    let position = 0;
    for (let index = 0; index < details.sizes.length; index++) {
        const length = Number(details.sizes[index]);
        if (!Number.isSafeInteger(length) || length < 80 || position + length > bytes.length) {
            throw new Error('Повреждён блок старого вложения');
        }
        parts.push(await sedaUltraDecryptBytes(bytes.subarray(position, position + length), details.ivs[index], key));
        position += length;
    }
    if (position !== bytes.length) throw new Error('Лишние данные старого вложения');
    const restored = new Blob(parts, { type: details.type || 'application/octet-stream' });
    if (restored.size !== details.size) throw new Error('Размер старого файла не совпадает');
    return {
        blob: restored,
        fileName: details.name || 'file',
        size: restored.size,
        mimeType: details.type || 'application/octet-stream'
    };
}

export async function decryptSedaAttachment(input, meta, chatKey) {
    if (meta?.transport !== TRANSPORT) {
        return await decryptLegacySedaAttachment(input, meta, chatKey);
    }

    if (meta.version !== 1 || meta.algorithm !== 'SEDA_ULTRA_AES_256_GCM_ONCE') {
        throw new Error('Неподдерживаемая версия SEDA Attachments Lite');
    }
    const ciphertext = input instanceof Uint8Array ? input : new Uint8Array(input);
    const c2aBytes = await sedaUltraDecryptBytesOnce(ciphertext, meta.iv, chatKey);
    const decoded = decodeC2A(c2aBytes);
    const details = decoded.metadata;
    if (typeof details.name !== 'string' || typeof details.type !== 'string') {
        throw new Error('Некорректные метаданные C2A');
    }
    // New original C2A payloads use {name,type,size}. Older Iceberg payloads
    // may additionally contain originalSize/compression=gzip; keep them readable.
    const legacyCompressed = details.compression === 'gzip';
    const expectedSize = Number.isSafeInteger(details.originalSize)
        ? details.originalSize
        : details.size;
    if (!Number.isSafeInteger(expectedSize) || expectedSize < 0 || expectedSize > MAX_ATTACHMENT_BYTES) {
        throw new Error('Некорректный исходный размер C2A');
    }
    let restoredBytes;
    if (legacyCompressed) {
        restoredBytes = await gunzip(decoded.payload);
    } else if (!details.compression || details.compression === 'none') {
        restoredBytes = decoded.payload;
    } else {
        throw new Error('Неизвестный способ сжатия вложения');
    }
    if (restoredBytes.length !== expectedSize) {
        throw new Error('Размер восстановленного файла не совпадает');
    }
    const mimeType = details.type || 'application/octet-stream';
    const restored = new Blob([restoredBytes], { type: mimeType });
    return {
        blob: restored,
        fileName: details.name || 'file',
        size: restored.size,
        mimeType,
        compression: details.compression || 'none'
    };
}
