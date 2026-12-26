
const DB_NAME = 'iceberg_cache';
const DB_VERSION = 5;
 
const STORES = {
    profile:    'profile',      // { uid, data, updatedAt }
    contacts:   'contacts',     // { uid, list, updatedAt }
    chats:      'chats',        // { uid, list, updatedAt }
    groups:     'groups',       // { uid, list, updatedAt }
    channels:   'channels',     // { uid, list, updatedAt }
    messages:   'messages',     // { chatId, list, updatedAt }
    attachments: 'attachments', // encrypted attachment bytes, bounded local cache
    ecdhKeys:   'ecdhKeys',     // { chatId, publicKey, privateKey, createdAt }
    identityKeys: 'identityKeys', // { deviceId, uid, publicKey, privateKey, createdAt }
    deviceDirectory: 'deviceDirectory', // { uid, devices, updatedAt }
    chatKeys:   'chatKeys',     // { chatId, key, shared }
    settings:   'settings'      // { uid, theme, autoDeleteHours, ... }
};

let _dbPromise = null;

function openDB() {
    if (_dbPromise) return _dbPromise;
    _dbPromise = new Promise((resolve, reject) => {
        let settled = false;
        // iOS/WebKit can leave indexedDB.open() pending forever (blocked upgrade,
        // storage being restored). A pending promise is invisible to every
        // .catch() in the app, so convert it into an explicit failure.
        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            _dbPromise = null;
            reject(new Error('Локальный кэш не ответил за 5 секунд'));
        }, 5000);
        let req;
        try {
            req = indexedDB.open(DB_NAME, DB_VERSION);
        } catch (error) {
            clearTimeout(timer);
            settled = true;
            _dbPromise = null;
            reject(error);
            return;
        }
        req.onblocked = () => console.warn('[DB] Открытие кэша заблокировано другим подключением');
        req.onerror = () => {
            clearTimeout(timer);
            if (settled) return;
            settled = true;
            _dbPromise = null;
            reject(req.error || new Error('Не удалось открыть локальный кэш'));
        };
        req.onsuccess = () => {
            clearTimeout(timer);
            const db = req.result;
            if (settled) { db.close(); return; }
            settled = true;
            db.onversionchange = () => {
                db.close();
                _dbPromise = null;
            };
            resolve(db);
        };
        req.onupgradeneeded = (e) => {
            const db = e.target.result;
            if (db.objectStoreNames.contains('sedaKeys')) db.deleteObjectStore('sedaKeys');
            for (const name of Object.values(STORES)) {
                if (!db.objectStoreNames.contains(name)) {
                    db.createObjectStore(name, { keyPath: name === 'messages' ? 'chatId' : (name === 'profile' || name === 'settings' ? 'uid' : name === 'ecdhKeys' || name === 'chatKeys' ? 'chatId' : (name === 'identityKeys' ? 'deviceId' : (name === 'attachments' ? 'id' : 'uid'))) });
                }
            }
        };
    });
    return _dbPromise;
}

async function tx(store, mode, fn) {
    const db = await openDB();
    return new Promise((resolve, reject) => {
        let result;
        let request;
        let settled = false;
        const fail = (error) => {
            if (settled) return;
            settled = true;
            reject(error || new Error('Ошибка локального кэша'));
        };

        let transaction;
        try {
            transaction = db.transaction(store, mode);
            request = fn(transaction.objectStore(store));
        } catch (error) {
            fail(error);
            return;
        }

        if (request) {
            request.onsuccess = () => { result = request.result; };
            request.onerror = () => fail(request.error);
        }
        transaction.oncomplete = () => {
            if (settled) return;
            settled = true;
            resolve(result);
        };
        transaction.onerror = () => fail(transaction.error);
        transaction.onabort = () => fail(transaction.error || new Error('Операция кэша отменена'));
    });
}

// ---- Базовые операции ----
export async function cacheGet(store, key) {
    return await tx(store, 'readonly', s => s.get(key));
}

export async function cachePut(store, value) {
    return await tx(store, 'readwrite', s => s.put(value));
}

export async function cacheDelete(store, key) {
    return await tx(store, 'readwrite', s => s.delete(key));
}


export async function cacheClear(store) {
    return await tx(store, 'readwrite', s => s.clear());
}

// ---- Проверка TTL ----
export function isFresh(entry, ttlMs) {
    if (!entry || !entry.updatedAt) return false;
    return Date.now() - entry.updatedAt < ttlMs;
}

// ===================================================================
// ПРОФИЛЬ
// ===================================================================
export async function getCachedProfile(uid) {
    return await cacheGet(STORES.profile, uid);
}

export async function setCachedProfile(uid, data) {
    return await cachePut(STORES.profile, { uid, data, updatedAt: Date.now() });
}

// ===================================================================
// СПИСКИ (чаты / группы / каналы / контакты)
// ===================================================================
export async function getCachedList(store, uid) {
    const entry = await cacheGet(store, uid);
    return entry ? entry.list : null;
}

export async function setCachedList(store, uid, list) {
    return await cachePut(store, { uid, list, updatedAt: Date.now() });
}

export const Lists = {
    getChats:     (uid) => getCachedList(STORES.chats, uid),
    setChats:     (uid, list) => setCachedList(STORES.chats, uid, list),
    getGroups:    (uid) => getCachedList(STORES.groups, uid),
    setGroups:    (uid, list) => setCachedList(STORES.groups, uid, list),
    getChannels:  (uid) => getCachedList(STORES.channels, uid),
    setChannels:  (uid, list) => setCachedList(STORES.channels, uid, list),
    getContacts:  (uid) => getCachedList(STORES.contacts, uid),
    setContacts:  (uid, list) => setCachedList(STORES.contacts, uid, list)
};

// ===================================================================
// СООБЩЕНИЯ (последние 200 на чат)
// ===================================================================
const MAX_CACHED_MESSAGES = 200;

export async function getCachedMessages(chatId) {
    const entry = await cacheGet(STORES.messages, chatId);
    return entry ? entry.list : null;
}

export async function setCachedMessages(chatId, list) {
    const trimmed = list.slice(-MAX_CACHED_MESSAGES);
    const previous = await cacheGet(STORES.messages, chatId);
    return await cachePut(STORES.messages, {
        chatId,
        list: trimmed,
        recoveredKeys: previous?.recoveredKeys || {},
        updatedAt: Date.now()
    });
}

// Recovered per-message keys stay local to this browser and are scoped to the
// signed-in user. They are never written back into Firestore message documents.
export async function getRecoveredMessageKey(chatId, messageId, uid) {
    const entry = await cacheGet(STORES.messages, chatId);
    const record = entry?.recoveredKeys?.[messageId];
    return record?.uid === uid && typeof record.key === 'string' &&
        record.key.startsWith('SEDAKEY:') ? record.key : null;
}

export async function saveRecoveredMessageKeys(chatId, uid, entries) {
    if (!chatId || !uid || !Array.isArray(entries) || !entries.length) return 0;
    const previous = await cacheGet(STORES.messages, chatId);
    const recoveredKeys = { ...(previous?.recoveredKeys || {}) };
    let saved = 0;
    for (const entry of entries) {
        if (!entry?.messageId || typeof entry.key !== 'string' ||
            !entry.key.startsWith('SEDAKEY:')) continue;
        recoveredKeys[entry.messageId] = { uid, key: entry.key, savedAt: Date.now() };
        saved++;
    }
    await cachePut(STORES.messages, {
        chatId,
        list: Array.isArray(previous?.list) ? previous.list : [],
        recoveredKeys,
        updatedAt: Date.now()
    });
    return saved;
}

export async function getAllRecoveredMessageKeys(uid) {
    if (!uid) return [];
    const entries = await tx(STORES.messages, 'readonly', store => store.getAll());
    const recovered = [];
    for (const entry of entries || []) {
        const keys = entry?.recoveredKeys;
        if (!entry?.chatId || !keys || typeof keys !== 'object') continue;
        for (const [messageId, record] of Object.entries(keys)) {
            if (record?.uid === uid && typeof record.key === 'string' &&
                record.key.startsWith('SEDAKEY:')) {
                recovered.push({ chatId: entry.chatId, messageId, key: record.key });
            }
        }
    }
    return recovered;
}

export async function appendCachedMessage(chatId, msg) {
    const entry = await cacheGet(STORES.messages, chatId);
    const list = entry ? entry.list : [];
    if (!list.find(m => m.id === msg.id)) list.push(msg);
    return await setCachedMessages(chatId, list);
}

export async function updateCachedMessage(chatId, msgId, patch) {
    const entry = await cacheGet(STORES.messages, chatId);
    if (!entry) return;
    const list = entry.list.map(m => m.id === msgId ? { ...m, ...patch } : m);
    return await setCachedMessages(chatId, list);
}

export async function removeCachedMessage(chatId, msgId) {
    const entry = await cacheGet(STORES.messages, chatId);
    if (!entry) return;
    const list = entry.list.filter(m => m.id !== msgId);
    return await setCachedMessages(chatId, list);
}

export async function clearCachedMessages(chatId) {
    return await cacheDelete(STORES.messages, chatId);
}

// Encrypted SEDA attachment cache. Keep a small bounded LRU so repeat chat
// opens can show media immediately without persisting decrypted plaintext.
const MAX_CACHED_ATTACHMENT_BYTES = 32 * 1024 * 1024;
const MAX_CACHED_ATTACHMENTS = 4;

export async function getCachedAttachment(chatId, messageId) {
    const id = String(chatId) + ':' + String(messageId);
    const entry = await cacheGet(STORES.attachments, id);
    if (!entry?.bytes) return null;
    entry.lastAccessed = Date.now();
    cachePut(STORES.attachments, entry).catch(() => {});
    return entry.bytes instanceof Uint8Array ? entry.bytes : new Uint8Array(entry.bytes);
}

export async function setCachedAttachment(chatId, messageId, value) {
    const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
    if (!bytes.byteLength || bytes.byteLength > MAX_CACHED_ATTACHMENT_BYTES) return false;
    const id = String(chatId) + ':' + String(messageId);
    await cachePut(STORES.attachments, {
        id, chatId, messageId, bytes,
        byteLength: bytes.byteLength,
        updatedAt: Date.now(),
        lastAccessed: Date.now()
    });
    const entries = await tx(STORES.attachments, 'readonly', store => store.getAll());
    entries.sort((a, b) => (b.lastAccessed || b.updatedAt || 0) - (a.lastAccessed || a.updatedAt || 0));
    let total = 0;
    let kept = 0;
    const remove = [];
    for (const entry of entries) {
        const size = Number(entry.byteLength || entry.bytes?.byteLength || 0);
        if (kept < MAX_CACHED_ATTACHMENTS && total + size <= MAX_CACHED_ATTACHMENT_BYTES) {
            total += size;
            kept++;
        } else remove.push(entry.id);
    }
    await Promise.all(remove.map(key => cacheDelete(STORES.attachments, key)));
    return true;
}

export async function clearCachedAttachment(chatId, messageId) {
    return await cacheDelete(STORES.attachments, String(chatId) + ':' + String(messageId));
}

export async function clearCachedAttachmentsForChat(chatId) {
    const entries = await tx(STORES.attachments, 'readonly', store => store.getAll());
    const matching = entries.filter(entry => entry.chatId === chatId);
    await Promise.all(matching.map(entry => cacheDelete(STORES.attachments, entry.id)));
    return matching.length;
}


// ===================================================================
// E2E КЛЮЧИ (ECDH P-256)
// ===================================================================
export async function saveECDHKeys(chatId, publicKey, privateKeyJwk) {
    return await cachePut(STORES.ecdhKeys, {
        chatId,
        publicKey,
        privateKey: privateKeyJwk,
        createdAt: Date.now()
    });
}

export async function getECDHKeys(chatId) {
    return await cacheGet(STORES.ecdhKeys, chatId);
}

export async function deleteECDHKeys(chatId) {
    return await cacheDelete(STORES.ecdhKeys, chatId);
}


export async function saveDeviceIdentity(deviceId, uid, publicKey, privateKeyJwk) {
    return await cachePut(STORES.identityKeys, {
        deviceId, uid, publicKey, privateKey: privateKeyJwk, createdAt: Date.now()
    });
}

export async function getDeviceIdentity(deviceId) {
    return await cacheGet(STORES.identityKeys, deviceId);
}

export async function getAllDeviceIdentities(uid) {
    const entries = await tx(STORES.identityKeys, 'readonly', store => store.getAll());
    return (entries || []).filter(entry => entry && (!uid || entry.uid === uid));
}

export async function getAllChatKeys(uid = null) {
    const entries = await tx(STORES.chatKeys, 'readonly', store => store.getAll());
    if (!uid) return entries || [];
    return (entries || []).filter(entry =>
        entry?.ownerUid === uid ||
        (!entry?.ownerUid && String(entry?.chatId || '').split('_').includes(uid))
    );
}

export async function deleteDeviceIdentity(deviceId) {
    return await cacheDelete(STORES.identityKeys, deviceId);
}


export async function getCachedDeviceDirectory(uid) {
    const entry = await cacheGet(STORES.deviceDirectory, uid);
    return entry ? entry.devices : null;
}

export async function setCachedDeviceDirectory(uid, devices) {
    return await cachePut(STORES.deviceDirectory, {
        uid, devices: Array.isArray(devices) ? devices : [], updatedAt: Date.now()
    });
}

// ===================================================================
// SEDA КЛЮЧИ
// ===================================================================
export async function saveChatKey(chatId, key, encrypted = false, shared = false, ownerUid = null) {
    const previous = await cacheGet(STORES.chatKeys, chatId);
    return await cachePut(STORES.chatKeys, {
        chatId, key, encrypted, shared: !!shared,
        ownerUid: ownerUid || previous?.ownerUid || null,
        savedAt: Date.now()
    });
}

export async function getChatKey(chatId) {
    const entry = await cacheGet(STORES.chatKeys, chatId);
    return entry ? entry.key : null;
}

// A key is not considered ready for chat encryption until the peer confirms that
// the same key was derived/decrypted and persisted on the other device.
export async function isChatKeyShared(chatId) {
    const entry = await cacheGet(STORES.chatKeys, chatId);
    return entry?.shared === true;
}

export async function markChatKeyShared(chatId) {
    const entry = await cacheGet(STORES.chatKeys, chatId);
    if (!entry?.key) return false;
    await cachePut(STORES.chatKeys, { ...entry, shared: true, sharedAt: Date.now() });
    return true;
}

export async function deleteChatKey(chatId) {
    return await cacheDelete(STORES.chatKeys, chatId);
}


// ===================================================================
// НАСТРОЙКИ
// ===================================================================
export async function getCachedSettings(uid) {
    return await cacheGet(STORES.settings, uid);
}

export async function setCachedSettings(uid, settings) {
    return await cachePut(STORES.settings, { uid, ...settings, updatedAt: Date.now() });
}


// Удаляет только загруженные офлайн-данные чатов. Профиль, настройки и
// локальные ключи шифрования сохраняются, чтобы не нарушить вход и E2E.
export async function clearOfflineContent() {
    for (const name of [STORES.contacts, STORES.chats, STORES.groups, STORES.channels, STORES.messages]) {
        await cacheClear(name);
    }
}

// ===================================================================
// ПОЛНАЯ ОЧИСТКА (logout)
// ===================================================================
export async function clearAllCache() {
    for (const name of Object.values(STORES)) {
        await cacheClear(name);
    }
}

// Только для конкретного пользователя (при выходе)
export async function clearUserCache(uid) {
    await cacheDelete(STORES.profile, uid);
    await cacheDelete(STORES.chats, uid);
    await cacheDelete(STORES.groups, uid);
    await cacheDelete(STORES.channels, uid);
    await cacheDelete(STORES.contacts, uid);
    await cacheDelete(STORES.settings, uid);
}
