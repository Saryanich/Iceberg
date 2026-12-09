// SEDA Offline Delivery v1.
// The server stores public device keys and encrypted message envelopes only.
// Private ECDH keys stay in this browser's IndexedDB and are never uploaded.
import { db } from './config.js';
import * as DB from './db.js';
import {
    generateECDHKeyPair, exportPublicKey, exportPrivateKey, importPublicKey,
    importPrivateKey, deriveSharedKey, aesEncrypt, aesDecrypt,
    generateSedaKey, serializeKey, generateId
} from './crypto.js';
import { sedaUltraEncryptWithKey, sedaUltraDecrypt } from './seda-ultra.js';
import {
    collection, doc, getDoc, getDocs, setDoc, updateDoc, serverTimestamp, limit, query
} from 'https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js';

const DEVICE_STORAGE_PREFIX = 'iceberg_device_id_v1_';
const TEXT_PREFIX = 'SEDAOFFLINE1:';
const KEY_PREFIX = 'SEDAKEYENV1:';
const MAX_DEVICES_PER_USER = 20;
const deviceDirectoryRefreshes = new Map();
const deviceDirectoryRefreshAt = new Map();

function getDeviceId(uid) {
    const storageKey = DEVICE_STORAGE_PREFIX + uid;
    try {
        let id = localStorage.getItem(storageKey);
        if (!id) {
            id = generateId('device');
            localStorage.setItem(storageKey, id);
        }
        return id;
    } catch (error) {
        throw new Error('Не удалось сохранить идентификатор устройства. Разрешите локальное хранилище Iceberg.');
    }
}

export async function getLocalDeviceIdentity(uid, register = true) {
    if (!uid) throw new Error('Нет пользователя для SEDA');
    const deviceId = getDeviceId(uid);
    let identity = await DB.getDeviceIdentity(deviceId);

    if (identity && identity.uid !== uid) {
        await DB.deleteDeviceIdentity(deviceId);
        identity = null;
    }

    if (!identity?.privateKey || !identity.publicKey) {
        const pair = await generateECDHKeyPair();
        const publicKey = await exportPublicKey(pair);
        const privateKey = await exportPrivateKey(pair);
        await DB.saveDeviceIdentity(deviceId, uid, publicKey, privateKey);
        identity = { deviceId, uid, publicKey, privateKey };
    }

    if (register) {
        // Firestore queues this public-key registration locally when offline.
        // Do not await its server acknowledgement: sending encrypted messages must
        // not wait for the recipient/device to be online.
        const registration = setDoc(
            doc(db, 'public_profiles', uid, 'devices', deviceId),
            {
                uid,
                deviceId,
                publicKey: identity.publicKey,
                algorithm: 'ECDH-P256-HKDF-SHA256',
                version: 1,
                updatedAt: serverTimestamp()
            },
            { merge: true }
        );

        if (navigator.onLine) {
            // Confirm the prekey reached Firestore before advertising the device as ready.
            await registration;
        } else {
            // Firestore persistence queues the public key and syncs it after reconnect.
            registration.catch(error => {
                console.warn('[SEDA offline] Public device-key registration is queued/retryable:', error?.code || error);
            });
        }
    }

    return {
        ...identity,
        privateKeyObject: await importPrivateKey(identity.privateKey)
    };
}

async function refreshRegisteredDevices(uid) {
    const active = deviceDirectoryRefreshes.get(uid);
    if (active) return active;

    const task = (async () => {
        const snapshot = await getDocs(query(
            collection(db, 'public_profiles', uid, 'devices'),
            limit(MAX_DEVICES_PER_USER)
        ));
        const records = [];
        snapshot.forEach(item => {
            const value = item.data();
            if (value?.uid === uid && value.deviceId === item.id
                && value.algorithm === 'ECDH-P256-HKDF-SHA256'
                && value.version === 1 && typeof value.publicKey === 'string') {
                records.push({ uid, deviceId: item.id, publicKey: value.publicKey });
            }
        });
        const trimmed = records.slice(0, MAX_DEVICES_PER_USER);
        await DB.setCachedDeviceDirectory(uid, trimmed).catch(() => {});
        deviceDirectoryRefreshAt.set(uid, Date.now());
        return trimmed;
    })();

    deviceDirectoryRefreshes.set(uid, task);
    try {
        return await task;
    } finally {
        if (deviceDirectoryRefreshes.get(uid) === task) {
            deviceDirectoryRefreshes.delete(uid);
        }
    }
}

async function listRegisteredDevices(uid, forceRefresh = false) {
    const cached = await DB.getCachedDeviceDirectory(uid).catch(() => null);

    // Message sending uses the local directory first. Refresh it in the background
    // so one Firestore round-trip per recipient does not delay every message.
    if (!forceRefresh && Array.isArray(cached) && cached.length) {
        if (navigator.onLine && Date.now() - (deviceDirectoryRefreshAt.get(uid) || 0) > 5 * 60 * 1000) {
            refreshRegisteredDevices(uid).catch(error => {
                console.warn('[SEDA offline] Background device-directory refresh failed:', error?.code || error);
            });
        }
        return cached.slice(0, MAX_DEVICES_PER_USER);
    }

    if (!navigator.onLine) {
        return Array.isArray(cached) ? cached.slice(0, MAX_DEVICES_PER_USER) : [];
    }

    try {
        return await refreshRegisteredDevices(uid);
    } catch (error) {
        console.warn('[SEDA offline] Device directory fetch failed; using cache:', error?.code || error);
        return Array.isArray(cached) ? cached.slice(0, MAX_DEVICES_PER_USER) : [];
    }
}

export async function prefetchOfflineDeviceKeys(userIds = []) {
    const ids = [...new Set((Array.isArray(userIds) ? userIds : [])
        .filter(uid => typeof uid === 'string' && uid.length > 0))].slice(0, 200);
    return await Promise.all(ids.map(uid => listRegisteredDevices(uid, true).catch(error => {
        console.warn('[SEDA offline] Could not cache public devices for', uid, error?.code || error);
        return [];
    })));
}

export async function createOfflineMessageKey(chatId, messageId, senderUid, recipientUids) {
    const recipients = [...new Set(
        (Array.isArray(recipientUids) ? recipientUids : [recipientUids])
            .filter(uid => typeof uid === 'string' && uid && uid !== senderUid)
    )];
    if (!chatId || !messageId || !senderUid || !recipients.length) {
        throw new Error('Не удалось определить участников зашифрованной беседы');
    }

    const local = await getLocalDeviceIdentity(senderUid, false);
    const [senderDevices, recipientDirectories] = await Promise.all([
        listRegisteredDevices(senderUid),
        Promise.all(recipients.map(async uid => ({
            uid,
            devices: await listRegisteredDevices(uid)
        })))
    ]);

    const missing = recipientDirectories.filter(entry => !entry.devices.length).map(entry => entry.uid);
    if (missing.length) {
        throw new Error('Не зарегистрированы ключи устройств у участников: ' + missing.join(', ')
            + '. Каждому участнику нужно один раз открыть обновлённый Iceberg онлайн.');
    }

    // The sender's and every recipient's registered devices receive an encrypted
    // envelope. This is the same path for direct, group and channel messages.
    const targets = new Map();
    for (const item of senderDevices) targets.set(item.uid + ':' + item.deviceId, item);
    for (const directory of recipientDirectories) {
        for (const item of directory.devices) targets.set(item.uid + ':' + item.deviceId, item);
    }
    targets.set(senderUid + ':' + local.deviceId, {
        uid: senderUid, deviceId: local.deviceId, publicKey: local.publicKey
    });

    const messageKey = serializeKey(generateSedaKey());
    const envelopes = [];

    await Promise.all([...targets.values()].map(async target => {
        const ephemeral = await generateECDHKeyPair();
        const ephemeralPublicKey = await exportPublicKey(ephemeral);
        const peerPublicKey = await importPublicKey(target.publicKey);
        const salt = [
            'Iceberg SEDA offline envelope v1',
            chatId,
            messageId,
            target.uid,
            target.deviceId
        ].join('|');
        const wrappingKey = await deriveSharedKey(ephemeral.privateKey, peerPublicKey, salt);
        const wrappedKey = await aesEncrypt(messageKey, wrappingKey);
        envelopes.push({
            uid: target.uid,
            deviceId: target.deviceId,
            ephemeralPublicKey,
            wrappedKey
        });
    }));

    return { messageKey, envelopes };
}

export async function encryptOfflineText(chatId, messageId, senderUid, recipientUids, plaintext) {
    const context = await createOfflineMessageKey(chatId, messageId, senderUid, recipientUids);
    const ciphertext = await sedaUltraEncryptWithKey(String(plaintext), context.messageKey);
    const payload = TEXT_PREFIX + JSON.stringify({
        v: 1,
        ciphertext,
        envelopes: context.envelopes
    });
    return { payload, messageKey: context.messageKey };
}

export async function encodeOfflineKeyEnvelope(envelopes) {
    return KEY_PREFIX + JSON.stringify({ v: 1, envelopes });
}

function parseOfflineEnvelope(payload) {
    if (typeof payload !== 'string') return null;
    if (payload.startsWith(TEXT_PREFIX)) {
        const data = JSON.parse(payload.slice(TEXT_PREFIX.length));
        return data?.v === 1 && typeof data.ciphertext === 'string' && Array.isArray(data.envelopes)
            ? { ciphertext: data.ciphertext, envelopes: data.envelopes }
            : null;
    }
    if (payload.startsWith(KEY_PREFIX)) {
        const data = JSON.parse(payload.slice(KEY_PREFIX.length));
        return data?.v === 1 && Array.isArray(data.envelopes)
            ? { ciphertext: null, envelopes: data.envelopes }
            : null;
    }
    return null;
}

export async function decryptOfflineMessage(chatId, messageId, payload, uid) {
    const parsed = parseOfflineEnvelope(payload);
    if (!parsed || !uid) return null;

    // A recovered account can have more than one trusted device identity.
    // Try every envelope addressed to this account, not only the current browser ID.
    const targets = parsed.envelopes.filter(item =>
        item?.uid === uid &&
        typeof item.deviceId === 'string' &&
        typeof item.ephemeralPublicKey === 'string' &&
        typeof item.wrappedKey === 'string'
    );

    for (const target of targets) {
        try {
            const identity = await DB.getDeviceIdentity(target.deviceId);
            if (!identity?.privateKey || identity.uid !== uid) continue;

            const privateKey = await importPrivateKey(identity.privateKey);
            const ephemeralPublicKey = await importPublicKey(target.ephemeralPublicKey);
            const salt = [
                'Iceberg SEDA offline envelope v1',
                chatId,
                messageId,
                uid,
                target.deviceId
            ].join('|');
            const wrappingKey = await deriveSharedKey(privateKey, ephemeralPublicKey, salt);
            const messageKey = await aesDecrypt(target.wrappedKey, wrappingKey);
            if (!messageKey?.startsWith('SEDAKEY:')) continue;

            const text = parsed.ciphertext ? await sedaUltraDecrypt(parsed.ciphertext, messageKey) : null;
            if (parsed.ciphertext && text === null) continue;
            return { messageKey, text };
        } catch (error) {
            console.warn('[SEDA offline] Device envelope could not be opened:', target.deviceId, error?.name || error);
        }
    }
    return null;
}

export function isOfflineTextPayload(value) {
    return typeof value === 'string' && value.startsWith(TEXT_PREFIX);
}

export function isOfflineKeyEnvelope(value) {
    return typeof value === 'string' && value.startsWith(KEY_PREFIX);
}

// ---------------------------------------------------------------------------
// Encrypted multi-device recovery vault.
// The server stores ciphertext only. The recovery code never leaves this browser;
// PBKDF2 + AES-256-GCM protect the private device identities and legacy chat keys.
// ---------------------------------------------------------------------------
const RECOVERY_STORAGE_PREFIX = 'iceberg_seda_recovery_code_v1_';
const RECOVERY_VAULT_VERSION = 1;
const RECOVERY_PBKDF2_ITERATIONS = 310000;

function bytesToBase64(bytes) {
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
    }
    return btoa(binary);
}

function base64ToBytes(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

function normalizeRecoveryCode(value) {
    return String(value || '').replace(/[^a-f0-9]/gi, '').toLowerCase();
}

export function generateSedaRecoveryCode() {
    const random = crypto.getRandomValues(new Uint8Array(32));
    const hex = Array.from(random, value => value.toString(16).padStart(2, '0')).join('');
    return hex.match(/.{1,4}/g).join('-').toUpperCase();
}

export function getLocalSedaRecoveryCode(uid) {
    if (!uid) return null;
    try {
        const value = localStorage.getItem(RECOVERY_STORAGE_PREFIX + uid);
        if (!value) return null;
        const normalized = normalizeRecoveryCode(value);
        return normalized.match(/.{1,4}/g)?.join('-').toUpperCase() || null;
    } catch {
        return null;
    }
}

export async function getSedaRecoveryVault(uid) {
    if (!uid) return null;
    const snapshot = await getDoc(doc(db, 'users', uid));
    if (!snapshot.exists()) return null;
    const vault = snapshot.data()?.sedaRecoveryVault;
    return vault?.version === RECOVERY_VAULT_VERSION
        && typeof vault.salt === 'string'
        && typeof vault.iv === 'string'
        && typeof vault.ciphertext === 'string'
        ? vault
        : null;
}

async function deriveRecoveryVaultKey(code, salt) {
    const normalized = normalizeRecoveryCode(code);
    if (normalized.length !== 64) throw new Error('Код восстановления должен содержать 64 шестнадцатеричных символа');
    const material = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(normalized),
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return await crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt,
            iterations: RECOVERY_PBKDF2_ITERATIONS,
            hash: 'SHA-256'
        },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

export async function restoreSedaRecoveryVault(uid, code) {
    if (!uid || !code) throw new Error('Введите код восстановления SEDA');
    const vault = await getSedaRecoveryVault(uid);
    if (!vault) throw new Error('Зашифрованное хранилище SEDA не найдено');

    try {
        const key = await deriveRecoveryVaultKey(code, base64ToBytes(vault.salt));
        const clear = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: base64ToBytes(vault.iv) },
            key,
            base64ToBytes(vault.ciphertext)
        );
        const data = JSON.parse(new TextDecoder().decode(clear));
        if (data?.version !== RECOVERY_VAULT_VERSION || data.uid !== uid) {
            throw new Error('Хранилище принадлежит другому аккаунту или имеет неизвестную версию');
        }

        let restoredIdentities = 0;
        for (const identity of Array.isArray(data.identities) ? data.identities : []) {
            if (!identity || identity.uid !== uid || typeof identity.deviceId !== 'string'
                || typeof identity.publicKey !== 'string' || !identity.privateKey) continue;
            const local = await DB.getDeviceIdentity(identity.deviceId).catch(() => null);
            if (!local) {
                await DB.saveDeviceIdentity(identity.deviceId, uid, identity.publicKey, identity.privateKey);
                restoredIdentities++;
            }
        }

        let restoredChatKeys = 0;
        for (const item of Array.isArray(data.chatKeys) ? data.chatKeys : []) {
            if (!item || typeof item.chatId !== 'string' || !item.chatId.includes(uid)
                || typeof item.key !== 'string' || !item.key.startsWith('SEDAKEY:')) continue;
            const localKey = await DB.getChatKey(item.chatId).catch(() => null);
            if (!localKey) {
                await DB.saveChatKey(item.chatId, item.key, item.encrypted === true, item.shared === true);
                if (item.shared === true) await DB.markChatKeyShared(item.chatId);
                restoredChatKeys++;
            }
        }

        localStorage.setItem(RECOVERY_STORAGE_PREFIX + uid, normalizeRecoveryCode(code));
        return { restoredIdentities, restoredChatKeys };
    } catch (error) {
        if (error?.name === 'OperationError' || error instanceof SyntaxError) {
            throw new Error('Неверный код восстановления или повреждённое хранилище SEDA');
        }
        throw error;
    }
}

export async function updateSedaRecoveryVault(uid, code) {
    if (!uid || !code) throw new Error('Нет аккаунта или кода восстановления SEDA');

    const identities = (await DB.getAllDeviceIdentities())
        .filter(item => item?.uid === uid && typeof item.deviceId === 'string'
            && typeof item.publicKey === 'string' && item.privateKey)
        .slice(0, MAX_DEVICES_PER_USER * 2);

    const chatKeys = (await DB.getAllChatKeys())
        .filter(item => typeof item?.chatId === 'string'
            && item.chatId.includes(uid)
            && typeof item.key === 'string'
            && item.key.startsWith('SEDAKEY:'))
        .slice(0, 300)
        .map(item => ({
            chatId: item.chatId,
            key: item.key,
            encrypted: item.encrypted === true,
            shared: item.shared === true
        }));

    const clear = new TextEncoder().encode(JSON.stringify({
        version: RECOVERY_VAULT_VERSION,
        uid,
        identities,
        chatKeys,
        updatedAt: Date.now()
    }));
    if (clear.length > 500000) {
        throw new Error('Хранилище SEDA слишком большое для безопасного сохранения в профиле');
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveRecoveryVaultKey(code, salt);
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, clear);
    const vault = {
        version: RECOVERY_VAULT_VERSION,
        algorithm: 'PBKDF2-SHA256/AES-256-GCM',
        iterations: RECOVERY_PBKDF2_ITERATIONS,
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
        updatedAt: Date.now()
    };

    await updateDoc(doc(db, 'users', uid), {
        sedaRecoveryVault: vault,
        sedaRecoveryVaultUpdatedAt: serverTimestamp()
    });
    localStorage.setItem(RECOVERY_STORAGE_PREFIX + uid, normalizeRecoveryCode(code));
    return { identityCount: identities.length, chatKeyCount: chatKeys.length };
}

// Register this browser's public key at startup. The private key remains local.
export async function registerOfflineDevice(uid) {
    return await getLocalDeviceIdentity(uid, true);
}
