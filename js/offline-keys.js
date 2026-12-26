
import { db } from './config.js';
import * as DB from './db.js';
import {
    generateECDHKeyPair, exportPublicKey, exportPrivateKey, importPublicKey,
    importPrivateKey, deriveSharedKey, aesEncrypt, aesDecrypt,
    generateSedaKey, serializeKey, generateId
} from './crypto.js';
import { sedaUltraEncryptWithKey, sedaUltraDecrypt } from './seda-ultra.js';
import {
    collection, doc, getDocs, setDoc, serverTimestamp, limit, query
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

function rotateDeviceId(uid) {
    const storageKey = DEVICE_STORAGE_PREFIX + uid;
    try {
        const id = generateId('device');
        localStorage.setItem(storageKey, id);
        return id;
    } catch (error) {
        throw new Error('Не удалось обновить идентификатор устройства. Разрешите локальное хранилище Iceberg.');
    }
}

export async function getLocalDeviceIdentity(uid, register = true) {
    if (!uid) throw new Error('Нет пользователя для SEDA');
    let deviceId = getDeviceId(uid);
    let identity = await DB.getDeviceIdentity(deviceId);

    if (identity && identity.uid !== uid) {
        await DB.deleteDeviceIdentity(deviceId);
        identity = null;
    }

    if (!identity?.privateKey || !identity.publicKey) {
        // IndexedDB may have been cleared while localStorage still contains the
        // old device ID. Never publish a newly generated public key under that ID:
        // historical message envelopes are encrypted for the previous public key.
        // Keep the old server registration intact and register this browser as new.
        if (!identity) deviceId = rotateDeviceId(uid);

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

    // Reuse an in-flight refresh. Returning an older directory while a new
    // device is being registered can omit its envelope from newly sent messages.
    const activeRefresh = deviceDirectoryRefreshes.get(uid);
    if (!forceRefresh && activeRefresh) {
        try {
            return await activeRefresh;
        } catch (error) {
            console.warn('[SEDA offline] In-flight device-directory refresh failed:', error?.code || error);
            return Array.isArray(cached) ? cached.slice(0, MAX_DEVICES_PER_USER) : [];
        }
    }

    if (!navigator.onLine) {
        return Array.isArray(cached) ? cached.slice(0, MAX_DEVICES_PER_USER) : [];
    }

    // After a browser/PWA restart the in-memory refresh timestamp is empty.
    // Wait for one fresh server directory before encrypting to avoid missing
    // devices that were registered in another browser context.
    const refreshIsDue = Date.now() - (deviceDirectoryRefreshAt.get(uid) || 0) > 5 * 60 * 1000;
    if (forceRefresh || refreshIsDue || !Array.isArray(cached)) {
        try {
            return await refreshRegisteredDevices(uid);
        } catch (error) {
            console.warn('[SEDA offline] Device directory fetch failed; using cache:', error?.code || error);
            return Array.isArray(cached) ? cached.slice(0, MAX_DEVICES_PER_USER) : [];
        }
    }

    return cached.slice(0, MAX_DEVICES_PER_USER);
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

    // Always ensure this authenticated sender device has a server-visible public key
    // before creating per-device envelopes. A local key alone is not enough.
    const local = await getLocalDeviceIdentity(senderUid, true);
    const refreshDirectories = navigator.onLine;
    const [senderDevices, recipientDirectories] = await Promise.all([
        listRegisteredDevices(senderUid, refreshDirectories),
        Promise.all(recipients.map(async uid => ({
            uid,
            devices: await listRegisteredDevices(uid, refreshDirectories)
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

    // A conversation partner may have securely re-wrapped this message's unique
    // key for the current device. Check that local recovery cache before the
    // original device envelopes, which may target only the user's lost device.
    const recoveredKey = await DB.getRecoveredMessageKey(chatId, messageId, uid).catch(() => null);
    if (recoveredKey?.startsWith('SEDAKEY:')) {
        const text = parsed.ciphertext
            ? await sedaUltraDecrypt(parsed.ciphertext, recoveredKey).catch(() => null)
            : null;
        if (!parsed.ciphertext || text !== null) return { messageKey: recoveredKey, text };
    }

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

// Register this browser's public key at startup. The private key remains local.
export async function registerOfflineDevice(uid) {
    return await getLocalDeviceIdentity(uid, true);
}
