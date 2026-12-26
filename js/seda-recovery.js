// SEDA Recovery v1
// Stores only an AES-GCM encrypted backup in Firestore. The recovery secret is
// kept locally and exported only inside the user's QR code.
import { db, auth } from './config.js';
import * as DB from './db.js';
import { getLocalDeviceIdentity } from './offline-keys.js';
import { doc, getDoc, setDoc, deleteDoc } from 'https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js';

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

function storageKey(uid, deviceId) {
    return STORAGE_PREFIX + uid + '_' + deviceId;
}

function pendingStorageKey(uid, deviceId) {
    return STORAGE_PREFIX + uid + '_pending_' + deviceId;
}

function readRecoveryState(uid, deviceId) {
    try {
        const raw = localStorage.getItem(storageKey(uid, deviceId));
        if (!raw) return null;
        const state = JSON.parse(raw);
        if (state?.deviceId === deviceId && typeof state?.secret === 'string' &&
            typeof state?.backupId === 'string') return state;
    } catch (error) {
        console.warn('[SEDA recovery] Local recovery metadata is unavailable:', error?.message || error);
    }
    return null;
}

function getConfiguredRecoveryStates(uid) {
    const prefix = STORAGE_PREFIX + uid + '_';
    const states = [];
    for (let index = 0; index < localStorage.length; index++) {
        const key = localStorage.key(index);
        if (!key || !key.startsWith(prefix)) continue;
        const deviceId = key.slice(prefix.length);
        const state = readRecoveryState(uid, deviceId);
        if (state) states.push(state);
    }
    return states;
}

export async function hasLocalSedaRecoveryKey(uid) {
    if (!uid) return false;
    const states = getConfiguredRecoveryStates(uid);
    for (const state of states) {
        try {
            const backupSnap = await getDoc(doc(
                db, 'users', uid, 'seda_recovery_backups', state.backupDocId || state.deviceId
            ));
            const backup = backupSnap.exists() ? backupSnap.data() : null;
            if (backup?.version === 1 && backup.deviceId === state.deviceId &&
                backup.backupId === state.backupId) {
                // A rotation interrupted after the Firestore commit is complete.
                try { localStorage.removeItem(pendingStorageKey(uid, state.deviceId)); } catch {}
                return true;
            }

            // If the browser stopped between staging the new local secret and
            // replacing the remote document, roll the local state back safely.
            const pendingRaw = localStorage.getItem(pendingStorageKey(uid, state.deviceId));
            if (pendingRaw) {
                const previous = JSON.parse(pendingRaw);
                if (previous?.deviceId === state.deviceId && previous?.backupId === backup?.backupId) {
                    localStorage.setItem(storageKey(uid, state.deviceId), JSON.stringify(previous));
                    localStorage.removeItem(pendingStorageKey(uid, state.deviceId));
                    return true;
                }
            }
        } catch (error) {
            console.warn('[SEDA recovery] Could not verify configured backup:', error?.code || error);
        }
    }
    return false;
}

async function getOrCreateRecoveryState(uid, deviceId) {
    const existing = readRecoveryState(uid, deviceId);
    if (existing) return existing;

    const userRef = doc(db, 'users', uid, 'seda_recovery_backups', deviceId);
    const backupSnap = await getDoc(userRef);
    if (backupSnap.exists()) {
        throw new Error('Для этого устройства уже есть зашифрованная резервная копия, но локальный QR-ключ не найден. Используйте ранее сохранённый QR. Старая копия не изменена.');
    }

    const state = { version: 1, deviceId, secret: randomSecret(), backupId: randomBackupId() };
    try {
        localStorage.setItem(storageKey(uid, deviceId), JSON.stringify(state));
    } catch {
        throw new Error('Не удалось сохранить ключ восстановления. Разрешите локальное хранилище браузера.');
    }
    return state;
}

async function importAesKey(secret, usages) {
    return await crypto.subtle.importKey('raw', fromBase64Url(secret), { name: 'AES-GCM' }, false, usages);
}

async function collectBundle(uid) {
    const [identities, chatKeys, recoveredMessageKeys] = await Promise.all([
        DB.getAllDeviceIdentities(uid),
        DB.getAllChatKeys(uid),
        DB.getAllRecoveredMessageKeys(uid)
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
        })).filter(item => item.chatId && typeof item.key === 'string' && item.key.startsWith('SEDAKEY:')),
        recoveredMessageKeys: (recoveredMessageKeys || []).map(item => ({
            chatId: item.chatId,
            messageId: item.messageId,
            key: item.key
        })).filter(item => item.chatId && item.messageId &&
            typeof item.key === 'string' && item.key.startsWith('SEDAKEY:'))
    };
}

async function writeEncryptedBackup(uid, state) {
    const bundle = await collectBundle(uid);
    if (!bundle.identities.length) throw new Error('Локальные ключи устройства SEDA не найдены.');
    if (!bundle.identities.some(identity => identity.deviceId === state.deviceId)) {
        throw new Error('Копия не обновлена: исходный приватный ключ этого устройства отсутствует на устройстве. Существующая резервная копия и QR сохранены без изменений.');
    }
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

    if (!state?.deviceId) throw new Error('Не определено устройство для резервной копии SEDA.');
    const backupRef = doc(db, 'users', uid, 'seda_recovery_backups', state.backupDocId || state.deviceId);
    await setDoc(backupRef, {
        version: 1,
        deviceId: state.deviceId,
        backupId: state.backupId,
        iv: toBase64Url(iv),
        ciphertext: toBase64Url(ciphertext),
        identityCount: bundle.identities.length,
        chatKeyCount: bundle.chatKeys.length,
        updatedAt: Date.now()
    }, { merge: true });
    return { identityCount: bundle.identities.length, chatKeyCount: bundle.chatKeys.length };
}

export async function updateSedaRecoveryBackupIfConfigured(uid) {
    if (!uid) return false;
    const states = getConfiguredRecoveryStates(uid);
    if (!states.length) return false;
    const results = await Promise.all(states.map(async state => {
        try {
            await writeEncryptedBackup(uid, state);
            return true;
        } catch (error) {
            // One missing historical identity must never prevent other device
            // backups from refreshing, and must never overwrite that old backup.
            console.warn('[SEDA recovery] Backup left unchanged:', state.deviceId, error?.message || error);
            return false;
        }
    }));
    return results.some(Boolean);
}

export async function createSedaRecoveryQr(uid) {
    if (!uid || auth.currentUser?.uid !== uid) throw new Error('Войдите в нужный Global ID перед созданием QR.');
    const identity = await getLocalDeviceIdentity(uid, true);
    const configured = getConfiguredRecoveryStates(uid);
    let state = configured.find(item => item.deviceId === identity.deviceId) || null;
    if (!state) {
        for (const candidate of configured) {
            const savedIdentity = await DB.getDeviceIdentity(candidate.deviceId).catch(() => null);
            if (savedIdentity?.privateKey && savedIdentity?.publicKey) {
                state = candidate;
                break;
            }
        }
    }
    state ||= await getOrCreateRecoveryState(uid, identity.deviceId);
    const counts = await writeEncryptedBackup(uid, state);
    return {
        payload: QR_PREFIX + [uid, state.deviceId, state.backupId, state.secret].join('|'),
        ...counts
    };
}

export async function rotateSedaRecoveryQr(uid) {
    if (!uid || auth.currentUser?.uid !== uid) throw new Error('Войдите в нужный Global ID перед обновлением QR KEY.');
    const identity = await getLocalDeviceIdentity(uid, true);
    const previousStates = getConfiguredRecoveryStates(uid);

    // First-time setup has no older secret to revoke.
    if (!previousStates.length) {
        return { ...(await createSedaRecoveryQr(uid)), rotated: false, oldBackupRevoked: null };
    }

    // Never revoke any backup if its historical identity is no longer available.
    const previousIdentities = await Promise.all(
        previousStates.map(state => DB.getDeviceIdentity(state.deviceId).catch(() => null))
    );
    if (previousIdentities.some(saved => !saved?.privateKey || !saved?.publicKey)) {
        throw new Error('Безопасно обновить QR KEY нельзя: на этом устройстве отсутствуют некоторые прежние приватные ключи. Сначала восстановите их по старому QR KEY или через собеседника. Существующие резервные копии не изменены.');
    }

    const backupId = randomBackupId();
    const nextState = {
        version: 1,
        deviceId: identity.deviceId,
        secret: randomSecret(),
        backupId
    };
    const activeStorageKey = storageKey(uid, identity.deviceId);
    const pendingKey = pendingStorageKey(uid, identity.deviceId);
    const previousCurrentState = readRecoveryState(uid, identity.deviceId);

    // Preserve the previous local state until the server confirms the new backup.
    try {
        if (previousCurrentState) {
            localStorage.setItem(pendingKey, JSON.stringify(previousCurrentState));
        }
        localStorage.setItem(activeStorageKey, JSON.stringify(nextState));
    } catch {
        try {
            if (previousCurrentState) localStorage.setItem(activeStorageKey, JSON.stringify(previousCurrentState));
            else localStorage.removeItem(activeStorageKey);
            localStorage.removeItem(pendingKey);
        } catch {}
        throw new Error('Не удалось подготовить новый QR KEY в хранилище устройства. Старые копии не изменены.');
    }

    let counts;
    try {
        // Keep the existing Firestore document path for compatibility with the
        // current owner-only rules. setDoc replaces its backupId and ciphertext.
        counts = await writeEncryptedBackup(uid, nextState);
    } catch (error) {
        try {
            if (previousCurrentState) localStorage.setItem(activeStorageKey, JSON.stringify(previousCurrentState));
            else localStorage.removeItem(activeStorageKey);
            localStorage.removeItem(pendingKey);
        } catch {}
        throw error;
    }

    try { localStorage.removeItem(pendingKey); } catch {}

    let oldBackupRevoked = true;
    for (const previous of previousStates) {
        const oldDocumentId = previous.backupDocId || previous.deviceId;
        // The current device's legacy document was atomically replaced by the new
        // backup above. Older device-specific documents need explicit revocation.
        if (oldDocumentId && oldDocumentId !== identity.deviceId) {
            try {
                await deleteDoc(doc(db, 'users', uid, 'seda_recovery_backups', oldDocumentId));
                if (previous.deviceId !== identity.deviceId) {
                    try { localStorage.removeItem(storageKey(uid, previous.deviceId)); } catch {}
                }
            } catch (error) {
                oldBackupRevoked = false;
                console.warn('[SEDA recovery] Old backup could not be revoked:', previous.deviceId, error?.code || error);
            }
        }
    }

    return {
        payload: QR_PREFIX + [uid, identity.deviceId, nextState.backupId, nextState.secret].join('|'),
        ...counts,
        rotated: true,
        oldBackupRevoked
    };
}

export async function restoreSedaRecoveryQr(uid, payload) {
    if (!uid || auth.currentUser?.uid !== uid) throw new Error('Сначала войдите в тот же Global ID, для которого создан QR.');
    const value = String(payload || '').trim();
    if (!value.startsWith(QR_PREFIX)) throw new Error('Это не QR восстановления SEDA IT Global.');
    const parts = value.slice(QR_PREFIX.length).split('|');
    const [qrUid, deviceId, backupId, secret] = parts;
    if (!qrUid || !deviceId || !backupId || !secret || qrUid !== uid) {
        throw new Error('QR относится к другому аккаунту или повреждён.');
    }

    // New QR KEY generations use an immutable document ID containing backupId.
    // Fall back to the original deviceId document for previously issued QR codes.
    let backupSnap = await getDoc(doc(
        db, 'users', uid, 'seda_recovery_backups', deviceId + '_' + backupId
    ));
    if (!backupSnap.exists()) {
        backupSnap = await getDoc(doc(db, 'users', uid, 'seda_recovery_backups', deviceId));
    }
    const backup = backupSnap.exists() ? backupSnap.data() : null;
    if (!backup || backup.version !== 1 || backup.deviceId !== deviceId || backup.backupId !== backupId) {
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

    let restoredMessageKeys = 0;
    const messageKeysByChat = new Map();
    for (const entry of Array.isArray(bundle.recoveredMessageKeys) ? bundle.recoveredMessageKeys : []) {
        if (!entry?.chatId || !entry.messageId ||
            typeof entry.key !== 'string' || !entry.key.startsWith('SEDAKEY:')) continue;
        const list = messageKeysByChat.get(entry.chatId) || [];
        list.push({ messageId: entry.messageId, key: entry.key });
        messageKeysByChat.set(entry.chatId, list);
    }
    for (const [chatId, entries] of messageKeysByChat) {
        restoredMessageKeys += await DB.saveRecoveredMessageKeys(chatId, uid, entries);
    }

    try {
        localStorage.setItem(storageKey(uid, deviceId), JSON.stringify({
            version: 1, deviceId, secret, backupId, backupDocId: backupSnap.id
        }));
    } catch {
        throw new Error('Ключи восстановлены, но не удалось сохранить ключ обновления резервной копии. Проверьте настройки хранилища.');
    }

    // Register a fresh local device identity while retaining restored historical
    // identities so old per-device SEDA envelopes remain decryptable.
    await getLocalDeviceIdentity(uid, true);
    await updateSedaRecoveryBackupIfConfigured(uid);
    return { restoredIdentities, restoredChatKeys, restoredMessageKeys };
}

export function isSedaRecoveryQr(payload) {
    return typeof payload === 'string' && payload.trim().startsWith(QR_PREFIX);
}
