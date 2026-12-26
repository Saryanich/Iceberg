// SEDA Recovery v1
// Stores only an AES-GCM encrypted backup in Firestore. The recovery secret is
// kept locally and exported only inside the user's QR code.
import { db, auth } from './config.js';
import * as DB from './db.js';
import { getLocalDeviceIdentity } from './offline-keys.js';
import { doc, getDoc, updateDoc } from 'https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js';

const STORAGE_PREFIX = 'itglobal_seda_recovery_v1_';
const QR_PREFIX = 'ITGLOBAL_SEDA_RECOVERY_V1|';
const MAX_BACKUP_TEXT_BYTES = 600000;

function toBase64Url(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function fromBase64Url(value) {
    const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

function randomSecret() {
    return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

function randomBackupId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
}

function storageKey(uid) {
    return STORAGE_PREFIX + uid;
}

function readRecoveryState(uid) {
    try {
        const raw = localStorage.getItem(storageKey(uid));
        if (!raw) return null;
        const state = JSON.parse(raw);
        if (typeof state?.secret === 'string' && typeof state?.backupId === 'string') return state;
    } catch (error) {
        console.warn('[SEDA recovery] Local recovery metadata is unavailable:', error?.message || error);
    }
    return null;
}

async function getOrCreateRecoveryState(uid) {
    const existing = readRecoveryState(uid);
    if (existing) return existing;

    const userRef = doc(db, 'users', uid);
    const userSnap = await getDoc(userRef);
    if (!userSnap.exists()) throw new Error('Профиль Global ID не найден.');

    // Never overwrite an existing encrypted backup if its QR secret is missing.
    // The old QR may be the only remaining way to decrypt that backup.
    if (userSnap.data()?.sedaRecoveryBackup) {
        throw new Error('Для аккаунта уже существует резервная копия, но QR-ключ не найден на этом устройстве. Используйте ранее сохранённый QR или восстановите ключ с другого устройства. Старая копия не изменена.');
    }

    const state = { version: 1, secret: randomSecret(), backupId: randomBackupId() };
    try {
        localStorage.setItem(storageKey(uid), JSON.stringify(state));
    } catch {
        throw new Error('Не удалось сохранить ключ восстановления. Разрешите локальное хранилище браузера.');
    }
    return state;
}

async function importAesKey(secret, usages) {
    return await crypto.subtle.importKey('raw', fromBase64Url(secret), { name: 'AES-GCM' }, false, usages);
}

async function collectBundle(uid) {
    const [identities, chatKeys] = await Promise.all([
        DB.getAllDeviceIdentities(uid),
        DB.getAllChatKeys(uid)
    ]);
    return {
        version: 1,
        uid,
        createdAt: Date.now(),
        identities: (identities || []).map(item => ({
            deviceId: item.deviceId,
            uid: item.uid,
            publicKey: item.publicKey,
            privateKey: item.privateKey,
            createdAt: item.createdAt || Date.now()
        })).filter(item => item.uid === uid && item.deviceId && item.publicKey && item.privateKey),
        chatKeys: (chatKeys || []).map(item => ({
            chatId: item.chatId,
            key: item.key,
            encrypted: item.encrypted === true,
            shared: item.shared === true,
            savedAt: item.savedAt || Date.now()
        })).filter(item => item.chatId && typeof item.key === 'string' && item.key.startsWith('SEDAKEY:'))
    };
}

async function writeEncryptedBackup(uid, state) {
    const bundle = await collectBundle(uid);
    if (!bundle.identities.length) throw new Error('Локальные ключи устройства SEDA не найдены.');
    const plaintext = JSON.stringify(bundle);
    const plaintextBytes = new TextEncoder().encode(plaintext);
    if (plaintextBytes.byteLength > MAX_BACKUP_TEXT_BYTES) {
        throw new Error('Резервная копия слишком большая для одного документа Firebase. Сократите число сохранённых SEDA-ключей или потребуется отдельное хранилище.');
    }

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await importAesKey(state.secret, ['encrypt']);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        key,
        plaintextBytes
    ));

    const userRef = doc(db, 'users', uid);
    const userSnap = await getDoc(userRef);
    if (!userSnap.exists()) throw new Error('Профиль Global ID не найден.');
    await updateDoc(userRef, {
        sedaRecoveryBackup: {
            version: 1,
            backupId: state.backupId,
            iv: toBase64Url(iv),
            ciphertext: toBase64Url(ciphertext),
            identityCount: bundle.identities.length,
            chatKeyCount: bundle.chatKeys.length,
            updatedAt: Date.now()
        }
    });
    return { identityCount: bundle.identities.length, chatKeyCount: bundle.chatKeys.length };
}

export async function updateSedaRecoveryBackupIfConfigured(uid) {
    if (!uid) return false;
    const state = readRecoveryState(uid);
    if (!state) return false;
    await writeEncryptedBackup(uid, state);
    return true;
}

export async function createSedaRecoveryQr(uid) {
    if (!uid || auth.currentUser?.uid !== uid) throw new Error('Войдите в нужный Global ID перед созданием QR.');
    await getLocalDeviceIdentity(uid, true);
    const state = await getOrCreateRecoveryState(uid);
    const counts = await writeEncryptedBackup(uid, state);
    return {
        payload: QR_PREFIX + [uid, state.backupId, state.secret].join('|'),
        ...counts
    };
}

export async function restoreSedaRecoveryQr(uid, payload) {
    if (!uid || auth.currentUser?.uid !== uid) throw new Error('Сначала войдите в тот же Global ID, для которого создан QR.');
    const value = String(payload || '').trim();
    if (!value.startsWith(QR_PREFIX)) throw new Error('Это не QR восстановления SEDA IT Global.');
    const parts = value.slice(QR_PREFIX.length).split('|');
    const [qrUid, backupId, secret] = parts;
    if (!qrUid || !backupId || !secret || qrUid !== uid) {
        throw new Error('QR относится к другому аккаунту или повреждён.');
    }

    const userSnap = await getDoc(doc(db, 'users', uid));
    if (!userSnap.exists()) throw new Error('Профиль Global ID не найден.');
    const backup = userSnap.data()?.sedaRecoveryBackup;
    if (!backup || backup.version !== 1 || backup.backupId !== backupId) {
        throw new Error('Резервная копия не найдена или QR устарел.');
    }

    const key = await importAesKey(secret, ['decrypt']);
    const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: fromBase64Url(backup.iv), tagLength: 128 },
        key,
        fromBase64Url(backup.ciphertext)
    );
    const bundle = JSON.parse(new TextDecoder().decode(plaintext));
    if (bundle?.version !== 1 || bundle.uid !== uid ||
        !Array.isArray(bundle.identities) || !Array.isArray(bundle.chatKeys)) {
        throw new Error('Содержимое резервной копии повреждено.');
    }

    let restoredIdentities = 0;
    for (const identity of bundle.identities) {
        if (identity?.uid !== uid || !identity.deviceId || !identity.publicKey ||
            !identity.privateKey || typeof identity.privateKey !== 'object') continue;
        await DB.saveDeviceIdentity(identity.deviceId, uid, identity.publicKey, identity.privateKey);
        restoredIdentities++;
    }
    let restoredChatKeys = 0;
    for (const entry of bundle.chatKeys) {
        if (!entry?.chatId || typeof entry.key !== 'string' || !entry.key.startsWith('SEDAKEY:')) continue;
        await DB.saveChatKey(entry.chatId, entry.key, entry.encrypted === true, entry.shared === true, uid);
        restoredChatKeys++;
    }

    try {
        localStorage.setItem(storageKey(uid), JSON.stringify({ version: 1, secret, backupId }));
    } catch {
        throw new Error('Ключи восстановлены, но не удалось сохранить ключ обновления резервной копии. Проверьте настройки хранилища.');
    }

    // Register a fresh local device identity while retaining restored historical
    // identities so old per-device SEDA envelopes remain decryptable.
    await getLocalDeviceIdentity(uid, true);
    await updateSedaRecoveryBackupIfConfigured(uid);
    return { restoredIdentities, restoredChatKeys };
}

export function isSedaRecoveryQr(payload) {
    return typeof payload === 'string' && payload.trim().startsWith(QR_PREFIX);
}
