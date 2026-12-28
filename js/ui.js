import { db, auth, STICKERS, REACTION_EMOJIS, MAX_MEDIA_SIZE, MAX_PHOTO_DIMENSION, MAX_STORIES, STORY_LIFETIME, RATE_LIMIT, AUTO_DELETE_OPTIONS, THEMES } from './config.js';
import {
    collection, doc, getDoc, getDocFromServer, setDoc, updateDoc, addDoc, deleteDoc,
    query, where, getDocs, getDocsFromServer, onSnapshot, orderBy, limit, serverTimestamp, Timestamp,
    arrayUnion, arrayRemove, writeBatch, runTransaction
} from "https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js";
import {
    generateSedaKey, serializeKey, sedaUltraEncryptWithKey, sedaUltraDecrypt, isSedaUltraPayload,
    generateECDHKeyPair, exportPublicKey, importPublicKey,
    exportPrivateKey, importPrivateKey, deriveSharedKey, aesEncrypt, aesDecrypt
} from './crypto.js';
 
import * as DB from './db.js';
import {
    encryptOfflineText, createOfflineMessageKey, encodeOfflineKeyEnvelope,
    decryptOfflineMessage, isOfflineTextPayload, isOfflineKeyEnvelope, prefetchOfflineDeviceKeys,
    getLocalDeviceIdentity
} from './offline-keys.js';
import { storage } from './config.js';
import { ref as storageRef, getBytes, deleteObject } from 'https://www.gstatic.com/firebasejs/10.8.0/firebase-storage.js';
import { encryptSedaAttachment, decryptSedaAttachment, assembleSedaAttachmentChunks } from './seda-attachments.js';
import { authState } from './auth.js';
import { updateSedaRecoveryBackupIfConfigured } from './seda-recovery.js';

// Keep text messages comfortably below Firestore's document-size ceiling.
const MAX_MESSAGE_LENGTH = 4000;

const SEDA_RECOVERY_REQUEST_PREFIX = 'SEDA_RECOVERY_REQUEST_V1:';
const SEDA_RECOVERY_RESPONSE_PREFIX = 'SEDA_RECOVERY_RESPONSE_V1:';
const SEDA_NEW_CHAT_PREFIX = 'SEDA_NEW_CHAT_V1:';
const appliedSedaRecoveryResponses = new Set();

// Warm the current device's private SEDA identity before the first history render.
// Without this, decryptOfflineMessage can run while IndexedDB is still being opened
// and briefly classify valid messages as unavailable, showing a false recovery banner.
let warmedSedaIdentityUid = null;
let warmedSedaIdentityPromise = null;
function ensureLocalSedaIdentityReady(uid) {
    if (!uid) return Promise.resolve(null);
    if (warmedSedaIdentityUid === uid && warmedSedaIdentityPromise) {
        return warmedSedaIdentityPromise;
    }
    warmedSedaIdentityUid = uid;
    warmedSedaIdentityPromise = getLocalDeviceIdentity(uid, false).catch(error => {
        warmedSedaIdentityUid = null;
        warmedSedaIdentityPromise = null;
        throw error;
    });
    return warmedSedaIdentityPromise;
}

function parseSedaControlMessage(text) {
    if (typeof text !== 'string') return null;
    for (const [prefix, kind] of [
        [SEDA_RECOVERY_REQUEST_PREFIX, 'request'],
        [SEDA_RECOVERY_RESPONSE_PREFIX, 'response'],
        [SEDA_NEW_CHAT_PREFIX, 'new-chat']
    ]) {
        if (!text.startsWith(prefix)) continue;
        try {
            const payload = JSON.parse(text.slice(prefix.length));
            return payload && typeof payload === 'object' ? { kind, payload } : null;
        } catch {
            return null;
        }
    }
    return null;
}

function sedaRecoveryTransferSalt(chatId, requestId, requesterUid, targetDeviceId) {
    return [
        'Iceberg SEDA recovery transfer v1',
        chatId,
        requestId,
        requesterUid,
        targetDeviceId
    ].join('|');
}

async function sendSedaControlMessage(chatId, prefix, payload, preview) {
    const uid = authState.user?.uid;
    if (!uid || !chatId) throw new Error('Нет активного аккаунта или чата.');
    const ref = doc(collection(db, 'messages', chatId, 'msgs'));
    await setDoc(ref, {
        text: prefix + JSON.stringify(payload),
        senderId: uid,
        senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
        timestamp: serverTimestamp(),
        read: false,
        encrypted: false,
        cryptoVersion: null,
        type: 'text',
        replyTo: null,
        reactions: {}
    });
    // Update shared thread metadata so the other participant sees the request
    // in the chat list and receives the same notification path as a normal message.
    const chatContext = {
        chatId,
        currentChat: uiState.currentChat,
        currentGroup: uiState.currentGroup,
        currentChannel: uiState.currentChannel
    };
    void updateChatLastMessage(preview || 'Событие SEDA', chatContext);
    return ref.id;
}

async function requestSedaChatRecovery(chatId = uiState.currentChatId) {
    const uid = authState.user?.uid;
    const chat = uiState.currentChat;
    if (!uid || !chat?.uid || uiState.currentGroup || uiState.currentChannel ||
        !chatId || uiState.currentChatId !== chatId) {
        showToast('Быстрое восстановление сейчас доступно для личных чатов.', 'info');
        return false;
    }

    try {
        const identity = await getLocalDeviceIdentity(uid, true);
        const requestId = crypto.randomUUID
            ? crypto.randomUUID()
            : 'recovery_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);
        await sendSedaControlMessage(chatId, SEDA_RECOVERY_REQUEST_PREFIX, {
            v: 1,
            requestId,
            chatId,
            requesterUid: uid,
            targetUid: chat.uid,
            targetDeviceId: identity.deviceId,
            targetPublicKey: identity.publicKey,
            createdAt: Date.now(),
            expiresAt: Date.now() + 15 * 60 * 1000
        }, 'Запрос на восстановление ключей');
        showToast('Запрос отправлен собеседнику. Он появится у него в этом чате.', 'success', 5000);
        return true;
    } catch (error) {
        console.error('[SEDA recovery request]', error);
        showToast(error?.message || 'Не удалось отправить запрос на восстановление.', 'error', 5500);
        return false;
    }
}

async function collectRecoverableSedaKeys(chatId, ownerUid) {
    const bundle = { version: 1, chatId, messageKeys: [], chatKey: null };
    const localChatKey = await DB.getChatKey(chatId).catch(() => null);
    if (localChatKey?.startsWith('SEDAKEY:') &&
        await DB.isChatKeyShared(chatId).catch(() => false)) {
        bundle.chatKey = localChatKey;
    }

    const snapshot = await getDocs(query(
        collection(db, 'messages', chatId, 'msgs'),
        orderBy('timestamp', 'desc'),
        limit(1000)
    ));
    const messageKeys = new Map();

    for (const item of snapshot.docs) {
        const message = item.data() || {};
        const text = typeof message.text === 'string'
            ? message.text.replace(String.fromCharCode(0xFEFF), '').trimStart()
            : '';

        if (bundle.chatKey && isSedaUltraPayload(text)) {
            const opened = await sedaUltraDecrypt(text, bundle.chatKey);
            if (opened !== null) continue;
        }

        const envelope = isOfflineTextPayload(text) ? text
            : (isOfflineKeyEnvelope(text) ? text
                : (isOfflineKeyEnvelope(message.keyEnvelope) ? message.keyEnvelope : null));
        if (!envelope) continue;

        try {
            const opened = await decryptOfflineMessage(chatId, item.id, envelope, ownerUid);
            if (opened?.messageKey?.startsWith('SEDAKEY:')) {
                messageKeys.set(item.id, opened.messageKey);
            }
        } catch (error) {
            console.debug('[SEDA recovery] This device cannot open one old message key:', item.id);
        }
    }

    bundle.messageKeys = [...messageKeys.entries()].map(([messageId, key]) => ({ messageId, key }));
    return bundle;
}

async function respondToSedaRecoveryRequest(message, request) {
    const uid = authState.user?.uid;
    const chatId = uiState.currentChatId;
    if (!uid || !message?.senderId || !request ||
        request.v !== 1 || request.targetUid !== uid ||
        message.senderId !== uiState.currentChat?.uid ||
        request.requesterUid !== message.senderId ||
        request.chatId !== chatId ||
        Number(request.expiresAt) <= Date.now()) {
        showToast('Запрос восстановления устарел или адресован другому устройству.', 'warning');
        return false;
    }

    try {
        const bundle = await collectRecoverableSedaKeys(chatId, uid);
        if (!bundle.chatKey && !bundle.messageKeys.length) {
            await sendSedaControlMessage(chatId, SEDA_RECOVERY_RESPONSE_PREFIX, {
                v: 1,
                status: 'unavailable',
                requestId: request.requestId,
                chatId,
                senderUid: uid,
                targetUid: request.requesterUid,
                targetDeviceId: request.targetDeviceId,
                expiresAt: Date.now() + 15 * 60 * 1000
            }, 'Ключи для восстановления не найдены');
            showToast('На этом устройстве ключи этой истории тоже не найдены.', 'warning', 5500);
            return true;
        }

        bundle.requestId = request.requestId;
        bundle.requesterUid = request.requesterUid;
        bundle.targetDeviceId = request.targetDeviceId;
        bundle.createdAt = Date.now();

        const ephemeral = await generateECDHKeyPair();
        const ephemeralPublicKey = await exportPublicKey(ephemeral);
        const targetPublicKey = await importPublicKey(request.targetPublicKey);
        const wrappingKey = await deriveSharedKey(
            ephemeral.privateKey,
            targetPublicKey,
            sedaRecoveryTransferSalt(chatId, request.requestId, request.requesterUid, request.targetDeviceId)
        );
        const wrappedBundle = await aesEncrypt(JSON.stringify(bundle), wrappingKey);

        await sendSedaControlMessage(chatId, SEDA_RECOVERY_RESPONSE_PREFIX, {
            v: 1,
            status: 'available',
            requestId: request.requestId,
            chatId,
            senderUid: uid,
            targetUid: request.requesterUid,
            targetDeviceId: request.targetDeviceId,
            ephemeralPublicKey,
            wrappedBundle,
            expiresAt: Date.now() + 15 * 60 * 1000
        }, 'Ключи SEDA переданы');
        showToast('Ключи отправлены на новое устройство по защищённому каналу.', 'success', 5000);
        return true;
    } catch (error) {
        console.error('[SEDA recovery response]', error);
        showToast(error?.message || 'Не удалось передать ключи SEDA.', 'error', 6000);
        return false;
    }
}

async function applySedaRecoveryResponse(chatId, response, messageId) {
    const uid = authState.user?.uid;
    if (!uid || !response || response.status !== 'available' ||
        response.targetUid !== uid || response.chatId !== chatId ||
        Number(response.expiresAt) <= Date.now()) return false;
    if (appliedSedaRecoveryResponses.has(messageId)) return true;

    const identity = await DB.getDeviceIdentity(response.targetDeviceId).catch(() => null);
    if (!identity || identity.uid !== uid || !identity.privateKey) return false;

    appliedSedaRecoveryResponses.add(messageId);
    try {
        const privateKey = await importPrivateKey(identity.privateKey);
        const peerPublicKey = await importPublicKey(response.ephemeralPublicKey);
        const wrappingKey = await deriveSharedKey(
            privateKey,
            peerPublicKey,
            sedaRecoveryTransferSalt(chatId, response.requestId, uid, response.targetDeviceId)
        );
        const plaintext = await aesDecrypt(response.wrappedBundle, wrappingKey);
        if (!plaintext) throw new Error('Не удалось открыть защищённую передачу ключей.');
        const bundle = JSON.parse(plaintext);
        if (bundle?.version !== 1 || bundle.chatId !== chatId ||
            bundle.requestId !== response.requestId ||
            bundle.requesterUid !== uid ||
            bundle.targetDeviceId !== response.targetDeviceId) {
            throw new Error('Переданные ключи не соответствуют этому чату или устройству.');
        }

        let restored = 0;
        if (typeof bundle.chatKey === 'string' && bundle.chatKey.startsWith('SEDAKEY:')) {
            await DB.saveChatKey(chatId, bundle.chatKey, false, true, uid);
            restored++;
        }
        const messageKeyCount = await DB.saveRecoveredMessageKeys(
            chatId, uid, Array.isArray(bundle.messageKeys) ? bundle.messageKeys : []
        );
        restored += messageKeyCount;
        if (!restored) throw new Error('Собеседник не передал ключей, которыми можно открыть сообщения.');

        updateSedaRecoveryBackupIfConfigured(uid).catch(error =>
            console.warn('[SEDA recovery] Не удалось обновить резервную копию после переноса:', error?.message || error)
        );
        showToast(`Восстановлено ключей: ${restored}. Обновляем историю…`, 'success', 5000);
        setTimeout(() => {
            if (uiState.currentChatId === chatId) loadMessages().catch(error =>
                console.warn('[SEDA recovery] Не удалось обновить историю:', error?.message || error)
            );
        }, 180);
        return true;
    } catch (error) {
        appliedSedaRecoveryResponses.delete(messageId);
        console.error('[SEDA recovery apply]', error);
        showToast(error?.message || 'Не удалось восстановить ключи.', 'error', 6000);
        return false;
    }
}

async function createNewDirectThreadFromRecovery() {
    const uid = authState.user?.uid;
    const oldChat = uiState.currentChat;
    const oldChatId = uiState.currentChatId;
    const peerUid = oldChat?.uid;
    if (!uid || !peerUid || !oldChatId || uiState.currentGroup || uiState.currentChannel) {
        showToast('Новый личный чат можно создать только из личной переписки.', 'error');
        return false;
    }
    if (!window.confirm('Создать новую переписку? Старая история останется в предыдущем чате и не будет перенесена без ключей восстановления.')) {
        return false;
    }

    try {
        const newChatId = 'sedaultra_' + doc(collection(db, 'messages')).id;
        const newChat = {
            ...oldChat,
            threadId: newChatId,
            isGroup: false,
            unread: false,
            lastMessage: '',
            lastMessageTime: null
        };

        await ensureMessageThread(newChatId, { kind: 'direct', participants: [peerUid] });
        await sendSedaControlMessage(oldChatId, SEDA_NEW_CHAT_PREFIX, {
            v: 1,
            threadId: newChatId,
            inviterUid: uid,
            invitedUid: peerUid,
            createdAt: Date.now()
        }, 'Создан новый защищённый чат');

        const currentChats = ensureArray(authState.userData?.chats);
        let replaced = false;
        const nextChats = currentChats.map(item => {
            if (item?.uid === peerUid && !item?.isGroup) {
                replaced = true;
                return newChat;
            }
            return item;
        });
        if (!replaced) nextChats.push(newChat);
        authState.userData.chats = nextChats;
        await DB.Lists.setChats(uid, nextChats).catch(error =>
            console.warn('[SEDA new chat] Local list update failed:', error?.message || error)
        );
        await updateDoc(doc(db, 'users', uid), { chats: nextChats });
        await selectChat(newChat);
        await loadChats();
        showToast('Создан новый защищённый чат. Старую зашифрованную историю можно будет открыть только при появлении прежних ключей.', 'success', 6500);
        return true;
    } catch (error) {
        console.error('[SEDA new chat]', error);
        showToast(error?.message || 'Не удалось создать новый чат.', 'error', 6000);
        return false;
    }
}

async function acceptNewDirectChatInvite(payload) {
    const uid = authState.user?.uid;
    const oldChat = uiState.currentChat;
    if (!uid || !oldChat?.uid || payload?.v !== 1 ||
        payload.invitedUid !== uid || payload.inviterUid !== oldChat.uid ||
        typeof payload.threadId !== 'string' || !payload.threadId.startsWith('sedaultra_')) {
        showToast('Приглашение в новый чат недействительно.', 'error');
        return false;
    }

    try {
        const newChat = {
            ...oldChat,
            threadId: payload.threadId,
            isGroup: false,
            unread: false,
            lastMessage: '',
            lastMessageTime: null
        };
        await ensureMessageThread(payload.threadId, { kind: 'direct', participants: [oldChat.uid] });

        const currentChats = ensureArray(authState.userData?.chats);
        let replaced = false;
        const nextChats = currentChats.map(item => {
            if (item?.uid === oldChat.uid && !item?.isGroup) {
                replaced = true;
                return newChat;
            }
            return item;
        });
        if (!replaced) nextChats.push(newChat);
        authState.userData.chats = nextChats;
        await DB.Lists.setChats(uid, nextChats).catch(error =>
            console.warn('[SEDA new chat] Local list update failed:', error?.message || error)
        );
        await updateDoc(doc(db, 'users', uid), { chats: nextChats });
        await selectChat(newChat);
        await loadChats();
        showToast('Вы перешли в новую защищённую переписку.', 'success', 4500);
        return true;
    } catch (error) {
        console.error('[SEDA new chat accept]', error);
        showToast(error?.message || 'Не удалось открыть новый чат.', 'error', 6000);
        return false;
    }
}


export const uiState = {
    currentChat: null,
    currentChatId: null,
    currentGroup: null,
    currentChannel: null,
    messagesUnsub: null,
    chatMetaUnsub: null,
    sedaHandshakeUnsub: null,
    replyTo: null,
    editingMessage: null,
    currentTheme: 'light',
    autoDeleteHours: 0,
    sedaSessionReady: false,
    currentChatKey: null,
    typingTimeout: null,
    isSending: false,
    sendingCount: 0,
    messageTimes: [],
    mediaTimes: [],
    reactionTimes: [],
    processedHandshakes: new Set(),
    stickerPickerOpen: false,
    activeActionBar: null,
    recording: false,
    mediaRecorder: null,
    recordedChunks: [],
    selectedContactsForGroup: new Set(),
    currentStories: [],
    storyViewerIndex: 0,
    pinnedMessageId: null
};

function ensureArray(val) {
    // Firestore может вернуть старые/повреждённые данные; оставляем только объекты записей.
    const values = Array.isArray(val)
        ? val
        : (val && typeof val === 'object' ? Object.values(val) : []);
    return values.filter(item => item !== null && typeof item === 'object' && !Array.isArray(item));
}

// Keep mobile Firestore reads concurrent but bounded. Sequential per-chat reads
// made opening the messenger take one network round-trip per conversation.
async function mapWithConcurrency(items, concurrency, worker) {
    const values = Array.from(items || []);
    const results = new Array(values.length);
    let nextIndex = 0;
    const count = Math.min(Math.max(1, Number(concurrency) || 1), values.length);
    await Promise.all(Array.from({ length: count }, async () => {
        while (true) {
            const index = nextIndex++;
            if (index >= values.length) return;
            results[index] = await worker(values[index], index);
        }
    }));
    return results;
}

const PENDING_CHAT_SYNC_KEY = 'iceberg_pending_direct_chat_sync_v1';
let operationIndicatorSequence = 0;
let messageRenderSequence = 0;
// Reuse per-chat summaries until the parent thread timestamp changes.
// This avoids re-reading up to 200 message documents for every list repaint.
const directChatSummaryCache = new Map();
const directThreadIndexCache = new Map();
const chatVisibilityMarkerCache = new Map();
let lastAutoGroupsRefreshAt = 0;
let autoGroupsRefreshInFlight = false;

function pendingChatSyncStorageKey() {
    return PENDING_CHAT_SYNC_KEY + '_' + (authState.user?.uid || 'anonymous');
}

function readPendingChatSyncs() {
    try {
        const value = JSON.parse(localStorage.getItem(pendingChatSyncStorageKey()) || '[]');
        return Array.isArray(value) ? value : [];
    } catch { return []; }
}

function queueDirectChatSync(context, previewText) {
    if (!context?.currentChat?.uid || context.currentGroup || context.currentChannel) return null;
    const chat = context.currentChat;
    const entry = {
        id: String(context.chatId) + ':' + Date.now() + ':' + Math.random().toString(36).slice(2, 8),
        chatId: context.chatId,
        previewText: String(previewText || '').slice(0, 120),
        queuedAt: Date.now(),
        currentChat: {
            uid: chat.uid, nickname: chat.nickname || 'Пользователь',
            globalId: chat.globalId || '', avatar: chat.avatar || null,
            mood: chat.mood || null
        }
    };
    const items = readPendingChatSyncs();
    items.push(entry);
    try { localStorage.setItem(pendingChatSyncStorageKey(), JSON.stringify(items.slice(-100))); } catch {}
    return entry.id;
}

function removePendingChatSync(id) {
    if (!id) return;
    try {
        localStorage.setItem(pendingChatSyncStorageKey(), JSON.stringify(
            readPendingChatSyncs().filter(item => item.id !== id)
        ));
    } catch {}
}

let flushingPendingChatSyncs = false;
export async function flushPendingChatSyncs() {
    if (flushingPendingChatSyncs || !navigator.onLine || !authState.user?.uid) return;
    flushingPendingChatSyncs = true;
    try {
        for (const item of readPendingChatSyncs()) {
            if (!navigator.onLine) break;
            const context = {
                chatId: item.chatId,
                currentChat: item.currentChat,
                currentGroup: null,
                currentChannel: null
            };
            const ok = await updateChatLastMessage(item.previewText, context, true);
            if (ok) removePendingChatSync(item.id);
        }
    } finally {
        flushingPendingChatSyncs = false;
    }
}
window.addEventListener('online', () => { flushPendingChatSyncs(); });
window.addEventListener('pageshow', () => { if (navigator.onLine) flushPendingChatSyncs(); });

function showOperationIndicator(chatId, label, kind = 'upload') {
    if (!chatId || uiState.currentChatId !== chatId) return null;
    const area = document.getElementById('messagesArea');
    if (!area) return null;
    const row = document.createElement('div');
    row.className = 'chat-operation-indicator';
    row.dataset.operationId = String(++operationIndicatorSequence);
    row.dataset.chatId = chatId;
    const spinner = document.createElement('span');
    spinner.className = 'chat-operation-spinner';
    spinner.setAttribute('aria-hidden', 'true');
    const text = document.createElement('span');
    text.className = 'chat-operation-label';
    text.textContent = label;
    const progress = document.createElement('span');
    progress.className = 'chat-operation-progress';
    progress.textContent = kind === 'upload' ? 'Подготовка…' : '';
    row.append(spinner, text, progress);
    area.appendChild(row);
    area.scrollTop = area.scrollHeight;
    return { row, text, progress, chatId };
}

function updateOperationIndicator(indicator, label, progressText = '') {
    if (!indicator?.row?.isConnected) return;
    indicator.text.textContent = label;
    indicator.progress.textContent = progressText;
}

function removeOperationIndicator(indicator) {
    indicator?.row?.remove();
}

function revokeMessageObjectUrls(root) {
    if (!root?.querySelectorAll) return;
    for (const element of root.querySelectorAll('[src^="blob:"], [href^="blob:"]')) {
        const url = element.getAttribute('src') || element.getAttribute('href');
        if (url) URL.revokeObjectURL(url);
    }
}

function messageContentChanged(previous, next) {
    const fields = [
        'senderId', 'senderName', 'text', 'encrypted', 'cryptoVersion',
        'type', 'media', 'mediaEncrypted', 'fileName', 'fileSize',
        'replyTo', 'attachmentPending', 'edited', 'deleted', 'keyEnvelope', 'pending'
    ];
    if (fields.some(field => previous?.[field] !== next?.[field])) return true;
    if (messageTimestampMillis(previous) !== messageTimestampMillis(next)) return true;

    const oldAttachment = previous?.attachment || {};
    const newAttachment = next?.attachment || {};
    return ['path', 'transport', 'version', 'algorithm', 'iv', 'chunkCount', 'chunkSize', 'byteLength', 'wrappedKey', 'encryptedMetadata']
        .some(field => oldAttachment[field] !== newAttachment[field]);
}

function reactionStateSignature(reactions) {
    const value = reactions && typeof reactions === 'object' ? reactions : {};
    return JSON.stringify(Object.keys(value).sort().map(emoji => [
        emoji,
        Array.isArray(value[emoji]) ? [...value[emoji]].sort() : value[emoji]
    ]));
}

function createMessageReactions(msg) {
    if (!msg.reactions || !Object.keys(msg.reactions).length) return null;
    const wrapper = document.createElement('div');
    wrapper.className = 'chat-msg-reactions';
    for (const [emoji, users] of Object.entries(msg.reactions)) {
        if (!Array.isArray(users) || !users.length) continue;
        const mine = users.includes(authState.user.uid);
        const reaction = document.createElement('span');
        reaction.className = `chat-reaction ${mine ? 'mine' : ''}`;
        reaction.textContent = `${emoji} ${users.length}`;
        reaction.onclick = event => toggleReaction(msg.id, emoji, event);
        wrapper.appendChild(reaction);
    }
    return wrapper.childElementCount ? wrapper : null;
}

function syncMessageDecorations(node, msg) {
    const status = node.querySelector('.message-status');
    if (status) status.textContent = msg.read ? '✓✓' : '✓';

    const previousReactions = node.querySelector('.chat-msg-reactions');
    const nextReactions = createMessageReactions(msg);
    if (previousReactions && nextReactions) {
        previousReactions.replaceWith(nextReactions);
    } else if (previousReactions) {
        previousReactions.remove();
    } else if (nextReactions) {
        const anchor = node.querySelector('.seda-badge-msg, .message-time');
        if (anchor) anchor.before(nextReactions);
        else node.appendChild(nextReactions);
    }
    node.__icebergMessage = msg;
}

async function updateRenderedMessages(area, previousMessages, messages, loadVersion, chatId) {
    const previousById = new Map(previousMessages.map(message => [message.id, message]));
    const nodesById = new Map(
        Array.from(area.querySelectorAll('.message-bubble')).map(node => [node.dataset.id, node])
    );
    const wasAtBottom = area.scrollHeight - area.scrollTop - area.clientHeight < 80;
    const renderVersion = messageRenderSequence;

    for (const message of messages) {
        const previous = previousById.get(message.id);
        const currentNode = nodesById.get(message.id);
        if (!previous || !currentNode) {
            return await renderMessagesSequentially(area, messages, loadVersion, chatId);
        }

        if (messageContentChanged(previous, message)) {
            const replacement = await renderMessage(message);
            if (loadVersion !== messageLoadVersion ||
                renderVersion !== messageRenderSequence ||
                uiState.currentChatId !== chatId) {
                revokeMessageObjectUrls(replacement);
                return false;
            }
            if (currentNode.isConnected) {
                revokeMessageObjectUrls(currentNode);
                currentNode.replaceWith(replacement);
                nodesById.set(message.id, replacement);
            } else {
                revokeMessageObjectUrls(replacement);
            }
        } else if (
            previous.read !== message.read ||
            reactionStateSignature(previous.reactions) !== reactionStateSignature(message.reactions)
        ) {
            syncMessageDecorations(currentNode, message);
        }
        const activeNode = nodesById.get(message.id);
        if (activeNode) activeNode.__icebergMessage = message;
    }

    updateSedaRecoveryBanner(area, chatId);
    if (wasAtBottom) area.scrollTop = area.scrollHeight;
    bindChatLongPress();
    return true;
}

async function renderMessagesSequentially(area, messages, loadVersion, chatId) {
    const renderVersion = ++messageRenderSequence;
    const wasAtBottom = area.scrollHeight - area.scrollTop - area.clientHeight < 80;
    const operationRows = Array.from(area.querySelectorAll('.chat-operation-indicator'));
    operationRows.forEach(row => area.appendChild(row));
    area.querySelectorAll('.empty-state').forEach(node => node.remove());

    const nodesById = new Map(
        Array.from(area.querySelectorAll('.message-bubble')).map(node => [node.dataset.id, node])
    );
    const nextMessages = Array.isArray(messages) ? [...messages] : [];
    const nextIds = new Set(nextMessages.map(message => message.id));

    // Keep optimistic messages visible until Firestore acknowledges their writes.
    for (const [id, node] of nodesById) {
        if (!nextIds.has(id) && node.__icebergMessage?.pending) {
            nextMessages.push(node.__icebergMessage);
            nextIds.add(id);
        } else if (!nextIds.has(id)) {
            revokeMessageObjectUrls(node);
            node.remove();
            nodesById.delete(id);
        }
    }
    nextMessages.sort((a, b) => messageTimestampMillis(a) - messageTimestampMillis(b));

    let cursor = area.firstChild;
    for (const message of nextMessages) {
        if (loadVersion !== messageLoadVersion ||
            renderVersion !== messageRenderSequence ||
            uiState.currentChatId !== chatId) return false;

        let node = nodesById.get(message.id);
        const previous = node?.__icebergMessage;
        if (!node || !previous) {
            node = await renderMessage(message);
            if (loadVersion !== messageLoadVersion ||
                renderVersion !== messageRenderSequence ||
                uiState.currentChatId !== chatId) {
                revokeMessageObjectUrls(node);
                return false;
            }
        } else if (messageContentChanged(previous, message)) {
            const replacement = await renderMessage(message);
            if (loadVersion !== messageLoadVersion ||
                renderVersion !== messageRenderSequence ||
                uiState.currentChatId !== chatId) {
                revokeMessageObjectUrls(replacement);
                return false;
            }
            replacement.classList.add('message-updating');
            const wasCursor = cursor === node;
            revokeMessageObjectUrls(node);
            node.replaceWith(replacement);
            if (wasCursor) cursor = replacement;
            node = replacement;
        } else if (
            previous.read !== message.read ||
            reactionStateSignature(previous.reactions) !== reactionStateSignature(message.reactions)
        ) {
            syncMessageDecorations(node, message);
        }

        node.__icebergMessage = message;
        if (node !== cursor) area.insertBefore(node, cursor);
        cursor = node.nextSibling;
        nodesById.set(message.id, node);
    }

    operationRows.forEach(row => area.appendChild(row));
    if (!nextMessages.length && !area.querySelector('.message-bubble')) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = 'Нет сообщений. Напишите первое!';
        area.insertBefore(empty, operationRows[0] || null);
    }

    updateSedaRecoveryBanner(area, chatId);
    if (wasAtBottom) area.scrollTop = area.scrollHeight;
    bindChatLongPress();
    return true;
}

export function showToast(text, type = 'info', duration = 2500) {
    const c = document.getElementById('toastContainer');
    if (!c) return;
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    t.textContent = text;
    c.appendChild(t);
    setTimeout(() => {
        t.style.transition = 'all .4s';
        t.style.opacity = '0';
        t.style.transform = 'translateY(-20px)';
        setTimeout(() => t.remove(), 400);
    }, duration);
}

function escapeHtml(text) {
    if (!text) return '';
    const d = document.createElement('div');
    d.textContent = text;
    return d.innerHTML;
}

function formatTime(date) {
    if (!date) return '';
    const now = new Date();
    const md = new Date(date);
    if (md.toDateString() === now.toDateString()) {
        return md.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }
    if (md.getFullYear() === now.getFullYear()) {
        return md.toLocaleDateString([], { day: 'numeric', month: 'short' });
    }
    return md.toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}

function formatBytes(bytes) {
    if (!bytes) return '0 Б';
    if (bytes < 1024) return bytes + ' Б';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' КБ';
    return (bytes / 1024 / 1024).toFixed(2) + ' МБ';
}

function checkRateLimit(arr, maxCount, windowMs) {
    const now = Date.now();
    while (arr.length && now - arr[0] > windowMs) arr.shift();
    if (arr.length >= maxCount) {
        showToast('⏱ Слишком быстро', 'error');
        return false;
    }
    arr.push(now);
    return true;
}

export async function compressImage(file, maxBytes = 3 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (e) => {
            const img = new Image();
            img.onload = () => {
                let { width, height } = img;
                if (width > MAX_PHOTO_DIMENSION || height > MAX_PHOTO_DIMENSION) {
                    const ratio = Math.min(MAX_PHOTO_DIMENSION / width, MAX_PHOTO_DIMENSION / height);
                    width = Math.floor(width * ratio);
                    height = Math.floor(height * ratio);
                }
                const canvas = document.createElement('canvas');
                canvas.width = width;
                canvas.height = height;
                canvas.getContext('2d').drawImage(img, 0, 0, width, height);
                let quality = 0.85;
                let dataUrl = canvas.toDataURL('image/jpeg', quality);
                while (dataUrl.length * 0.75 > maxBytes && quality > 0.3) {
                    quality -= 0.1;
                    dataUrl = canvas.toDataURL('image/jpeg', quality);
                }
                resolve(dataUrl);
            };
            img.onerror = reject;
            img.src = e.target.result;
        };
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}
 
// SEDA media path: normalize iPhone/HEIC camera photos to a compact JPEG
// before encryption, without expanding the original into a large base64 string.
export async function compressImageBlob(file, maxBytes = 3 * 1024 * 1024) {
    let source = null;
    let objectUrl = null;
    try {
        if (typeof createImageBitmap === 'function') {
            try { source = await createImageBitmap(file, { imageOrientation: 'from-image' }); }
            catch { source = null; }
        }
        if (!source) {
            objectUrl = URL.createObjectURL(file);
            source = await new Promise((resolve, reject) => {
                const image = new Image();
                image.onload = () => resolve(image);
                image.onerror = () => reject(new Error('Браузер не смог открыть фотографию. Попробуйте сохранить её как JPEG.'));
                image.src = objectUrl;
            });
        }
        const originalWidth = source.width, originalHeight = source.height;
        if (!originalWidth || !originalHeight) throw new Error('Не удалось определить размеры фотографии.');
        let ratio = Math.min(1, MAX_PHOTO_DIMENSION / Math.max(originalWidth, originalHeight));
        let width = Math.max(1, Math.round(originalWidth * ratio));
        let height = Math.max(1, Math.round(originalHeight * ratio));
        const canvas = document.createElement('canvas');
        const context = canvas.getContext('2d', { alpha: false });
        if (!context) throw new Error('Не удалось подготовить фотографию.');
        const render = (w, h) => {
            canvas.width = w; canvas.height = h;
            context.fillStyle = '#ffffff';
            context.fillRect(0, 0, w, h);
            context.drawImage(source, 0, 0, w, h);
        };
        const toJpeg = quality => new Promise((resolve, reject) => {
            canvas.toBlob(blob => blob ? resolve(blob) : reject(new Error('Не удалось сжать фотографию.')), 'image/jpeg', quality);
        });
        render(width, height);
        let quality = 0.88;
        let blob = await toJpeg(quality);
        while (blob.size > maxBytes && quality > 0.48) {
            quality = Math.max(0.48, quality - 0.08);
            blob = await toJpeg(quality);
        }
        if (blob.size > maxBytes) {
            ratio = Math.sqrt(maxBytes / blob.size) * 0.90;
            width = Math.max(640, Math.floor(width * ratio));
            height = Math.max(640, Math.floor(height * ratio));
            render(width, height);
            blob = await toJpeg(0.48);
        }
        if (!blob.size) throw new Error('После сжатия фотография оказалась пустой.');
        return blob;
    } finally {
        if (source && typeof source.close === 'function') source.close();
        if (objectUrl) URL.revokeObjectURL(objectUrl);
    }
}

export function setTheme(theme, options = {}) {
    if (!THEMES.includes(theme)) theme = 'light';
    uiState.currentTheme = theme;
    document.body.className = `theme-${theme}`;
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme === 'midnight' || theme === 'graphite' || theme === 'aurora' ? 'dark' : 'light';
    const themeChrome = {
        light: '#F7F9FC',
        midnight: '#080D1C',
        graphite: '#111419',
        aurora: '#081A20'
    };
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', themeChrome[theme] || themeChrome.light);
    try { localStorage.setItem('iceberg_theme', theme); } catch {}

    // Keep the preference with the Global ID profile so it follows the user
    // to another browser/device; localStorage remains the instant fallback.
    const user = authState.user || auth.currentUser;
    if (options.persistRemote !== false && user?.uid) {
        authState.userData = { ...(authState.userData || {}), theme };
        updateDoc(doc(db, 'users', user.uid), { theme }).catch(error =>
            console.warn('[Theme] Не удалось сохранить тему в профиле:', error?.code || error)
        );
    }

    const slider = document.getElementById('themeSlider');
    const themeOrder = ['light', 'midnight', 'graphite', 'aurora'];
    const themeNames = { light: 'Светлая', midnight: 'Полночь', graphite: 'Графит', aurora: 'Аврора' };
    if (slider) {
        slider.value = String(Math.max(0, themeOrder.indexOf(theme)));
        slider.setAttribute('aria-valuetext', themeNames[theme]);
    }
    const themeName = document.getElementById('themeSwitcherName');
    if (themeName) themeName.textContent = themeNames[theme];
}

export function loadTheme() {
    const profileTheme = authState.userData?.theme;
    let localTheme = 'light';
    try { localTheme = localStorage.getItem('iceberg_theme') || 'dark'; } catch {}
    const saved = THEMES.includes(profileTheme) ? profileTheme : localTheme;
    setTheme(saved, { persistRemote: false });
}

export function renderUserProfile() {
    const d = authState.userData;
    if (!d) return;
    // The compact branded sidebar no longer contains the legacy profile header.
    // Keep this renderer safe for layouts where one or more legacy nodes are absent.
    const userName = document.getElementById('userName');
    const userMood = document.getElementById('userMood');
    if (userName) userName.textContent = d.nickname || 'Пользователь';
    if (userMood) userMood.textContent = d.mood || 'Нажмите, чтобы изменить профиль';
    const avatarTargets = [
        document.getElementById('userAvatar'),
        document.getElementById('brandProfileAvatar')
    ].filter(Boolean);
    for (const av of avatarTargets) {
        av.textContent = '';
        if (d.avatar) {
            const img = document.createElement('img');
            img.src = d.avatar;
            img.alt = 'Аватар профиля';
            av.appendChild(img);
        } else {
            av.textContent = (d.nickname || d.globalId || 'U').replace(/^@/, '').charAt(0).toUpperCase();
        }
    }
}

async function getDirectChatDisplayPreview(message, chatId, uid) {
    if (!message) return '';
    if (message.deleted) return 'Сообщение удалено';

    const typeLabels = {
        sticker: 'Стикер',
        photo: 'Фото',
        video: 'Видео',
        audio: 'Голосовое сообщение',
        file: 'Файл'
    };
    if (message.type && typeLabels[message.type] && message.type !== 'sticker') {
        return typeLabels[message.type];
    }

    if (message.cryptoVersion === 'SEDA_OFFLINE_1' || isOfflineTextPayload(message.text) || isOfflineKeyEnvelope(message.keyEnvelope)) {
        try {
            const payload = isOfflineTextPayload(message.text) ? message.text : message.keyEnvelope;
            const opened = await decryptOfflineMessage(chatId, message.id, payload, uid);
            if (typeof opened?.text === 'string' && opened.text.trim()) return opened.text.trim();
        } catch (error) {
            console.debug('[Chat preview] Offline message is not available on this device:', error?.code || '');
        }
        return typeLabels[message.type] || 'Сообщение';
    }

    if (message.encrypted === true || message.mediaEncrypted === true || isSedaUltraPayload(message.text)) {
        if (message.text && isSedaUltraPayload(message.text)) {
            try {
                const key = await DB.getChatKey(chatId).catch(() => null);
                const shared = key?.startsWith('SEDAKEY:') &&
                    await DB.isChatKeyShared(chatId).catch(() => false);
                if (shared) {
                    const opened = await sedaUltraDecrypt(message.text, key);
                    if (typeof opened === 'string' && opened.trim()) return opened.trim();
                }
            } catch (error) {
                console.debug('[Chat preview] Legacy encrypted message is not available:', error?.code || '');
            }
        }
        return typeLabels[message.type] || 'Сообщение';
    }

    if (message.type === 'sticker') {
        return String(message.text || 'Стикер').trim();
    }
    const text = String(message.text || '').trim();
    return text || typeLabels[message.type] || (message.attachmentPending ? 'Отправка вложения…' : 'Вложение');
}

export async function loadChats(forceRefresh = false) {
    const uid = authState.user?.uid;
    const container = document.getElementById('chatsList');
    if (!container || !uid) return;

    const rawChats = authState.userData?.chats;
    const profileChats = ensureArray(rawChats);
    const cachedChats = ensureArray(await DB.Lists.getChats(uid).catch(() => []));
    if (authState.user?.uid !== uid) return;

    const identity = chat => (chat?.isGroup
        ? 'group:' + (chat.id || chat.uid || '')
        : 'direct:' + (chat?.uid || ''));
    const merged = new Map();
    for (const chat of [...cachedChats, ...profileChats]) {
        if (!chat || chat.isChannel || !identity(chat).split(':').pop()) continue;
        const key = identity(chat);
        merged.set(key, { ...(merged.get(key) || {}), ...chat });
    }
    let chats = [...merged.values()].filter(chat => !chat.isChannel);
    let didChange = false;
    const toMillis = value => {
        if (value && typeof value.toMillis === 'function') return value.toMillis();
        if (value && typeof value.toDate === 'function') return value.toDate().getTime();
        if (value && typeof value.seconds === 'number') {
            return value.seconds * 1000 + Number(value.nanoseconds || 0) / 1e6;
        }
        const n = value instanceof Date
            ? value.getTime()
            : (typeof value === 'number' ? value : Date.parse(value || ''));
        return Number.isFinite(n) ? n : 0;
    };

    // Recover direct conversations from the shared thread index. Fetch missing
    // public profiles with bounded concurrency instead of awaiting each one serially.
    if (navigator.onLine) {
        try {
            let threadRows = null;
            const cachedThreadIndex = directThreadIndexCache.get(uid);
            if (!forceRefresh && cachedThreadIndex && Date.now() - cachedThreadIndex.checkedAt < 10000) {
                threadRows = cachedThreadIndex.rows;
            } else {
                const threadQuery = query(
                    collection(db, 'messages'),
                    where('kind', '==', 'direct'),
                    where('participants', 'array-contains', uid),
                    limit(100)
                );
                const threads = forceRefresh ? await getDocsFromServer(threadQuery) : await getDocs(threadQuery);
                threadRows = threads.docs.map(thread => ({ id: thread.id, data: thread.data() }));
                directThreadIndexCache.set(uid, { rows: threadRows, checkedAt: Date.now() });
            }
            const recovered = [];
            for (const thread of threadRows) {
                if (!thread.id.startsWith('sedaultra_')) continue;
                const data = thread.data;
                const participants = Array.isArray(data.participants) ? data.participants : [];
                const peerUid = participants.find(participant =>
                    typeof participant === 'string' && participant !== uid
                );
                if (peerUid) recovered.push({ peerUid, data });
            }

            const profiles = await mapWithConcurrency(recovered, 6, async ({ peerUid }) => {
                const existing = chats.find(chat => chat.uid === peerUid && !chat.isGroup);
                if (existing?.nickname || existing?.globalId) return {};
                try {
                    const profileSnap = await getDoc(doc(db, 'public_profiles', peerUid));
                    return profileSnap.exists() ? profileSnap.data() : {};
                } catch (error) {
                    console.debug('[loadChats] Public profile unavailable:', error?.code || '');
                    return {};
                }
            });

            if (authState.user?.uid !== uid) return;
            recovered.forEach(({ peerUid, data }, index) => {
                const publicProfile = profiles[index] || {};
                const chatIndex = chats.findIndex(chat => chat.uid === peerUid && !chat.isGroup);
                if (chatIndex === -1) {
                    chats.push({
                        uid: peerUid,
                        globalId: publicProfile.globalId || '',
                        nickname: publicProfile.nickname ||
                            (publicProfile.globalId ? '@' + publicProfile.globalId : 'Пользователь'),
                        avatar: publicProfile.avatar || null,
                        mood: publicProfile.mood || '',
                        isGroup: false,
                        unread: !!(data.lastMessageSenderId && data.lastMessageSenderId !== uid),
                        lastMessage: data.lastMessage || '',
                        lastMessageTime: data.lastMessageTime || data.updatedAt || data.createdAt || null
                    });
                    didChange = true;
                    return;
                }

                const existing = chats[chatIndex];
                const remoteTime = toMillis(data.lastMessageTime);
                const localTime = toMillis(existing.lastMessageTime);
                const next = {
                    ...existing,
                    globalId: existing.globalId || publicProfile.globalId || '',
                    nickname: existing.nickname || publicProfile.nickname ||
                        (publicProfile.globalId ? '@' + publicProfile.globalId : 'Пользователь'),
                    avatar: existing.avatar || publicProfile.avatar || null,
                    mood: existing.mood || publicProfile.mood || ''
                };
                if (data.lastMessageTime && remoteTime >= localTime) {
                    next.lastMessage = data.lastMessage || existing.lastMessage || '';
                    next.lastMessageTime = data.lastMessageTime;
                    if (data.lastMessageSenderId) next.unread = data.lastMessageSenderId !== uid;
                }
                if (next.lastMessage !== existing.lastMessage ||
                    toMillis(next.lastMessageTime) !== toMillis(existing.lastMessageTime) ||
                    next.nickname !== existing.nickname || next.avatar !== existing.avatar ||
                    next.globalId !== existing.globalId || next.unread !== existing.unread) {
                    chats[chatIndex] = next;
                    didChange = true;
                }
            });
        } catch (error) {
            // Profile/cache conversations remain visible if the index is unavailable.
            console.warn('[loadChats] Shared thread recovery failed:', error?.code || error);
        }
    }

    if (forceRefresh && navigator.onLine) {
        await mapWithConcurrency(chats, 6, async chat => {
            if (!chat?.uid || chat.isGroup || chat.isChannel) return;
            try {
                const peerSnapshot = await getDocFromServer(doc(db, 'public_profiles', chat.uid));
                if (!peerSnapshot.exists()) return;
                const profile = normalizePeerPublicProfile(peerSnapshot.data() || {});
                for (const key of ['globalId', 'nickname', 'firstName', 'lastName', 'displayName', 'avatar', 'mood']) {
                    if (Object.prototype.hasOwnProperty.call(profile, key)) chat[key] = profile[key];
                }
            } catch (error) {
                console.debug('[loadChats] Could not refresh peer profile:', chat.uid, error?.code || '');
            }
        });
    }

    const localPreviewByUid = new Map();

    // One bounded query per direct chat supplies both the latest preview and unread
    // count. Previously two separate queries ran serially for every chat.
    if (navigator.onLine) {
        await mapWithConcurrency(chats, 6, async chat => {
            if (!chat?.uid || chat.isGroup || chat.isChannel) return;
            const chatId = chat.threadId || ('sedaultra_' + [uid, chat.uid].sort().join('_'));
            const sourceThreadMillis = toMillis(chat.lastMessageTime);
            const cachedSummary = directChatSummaryCache.get(chatId);
            if (!forceRefresh && cachedSummary &&
                cachedSummary.sourceThreadMillis === sourceThreadMillis &&
                Date.now() - cachedSummary.checkedAt < 15000) {
                chat.unreadCount = cachedSummary.unreadCount;
                chat.unread = cachedSummary.unreadCount > 0;
                if (cachedSummary.lastMessage !== undefined) chat.lastMessage = cachedSummary.lastMessage;
                if (cachedSummary.lastMessageTime) chat.lastMessageTime = cachedSummary.lastMessageTime;
                if (cachedSummary.displayPreview) localPreviewByUid.set(chat.uid, cachedSummary.displayPreview);
                return;
            }

            try {
                const messagesQuery = query(
                    collection(db, 'messages', chatId, 'msgs'),
                    orderBy('timestamp', 'desc'),
                    limit(200)
                );
                const snapshot = forceRefresh
                    ? await getDocsFromServer(messagesQuery)
                    : await getDocs(messagesQuery);
                if (authState.user?.uid !== uid) return;

                const documents = snapshot.docs;
                chat.unreadCount = documents.reduce((count, messageDoc) => {
                    const message = messageDoc.data();
                    return count + (message.senderId !== uid && message.read !== true ? 1 : 0);
                }, 0);
                chat.unread = chat.unreadCount > 0;

                const latestDoc = documents[0];
                let displayPreview = '';
                if (latestDoc) {
                    const latestMessage = { id: latestDoc.id, ...latestDoc.data() };
                    const latestMillis = toMillis(latestMessage.timestamp);
                    const knownMillis = toMillis(chat.lastMessageTime);

                    if (!knownMillis || !latestMillis || latestMillis >= knownMillis) {
                        const encrypted = latestMessage.encrypted === true ||
                            latestMessage.mediaEncrypted === true ||
                            latestMessage.cryptoVersion === 'SEDA_OFFLINE_1' ||
                            isOfflineTextPayload(latestMessage.text) ||
                            isOfflineKeyEnvelope(latestMessage.keyEnvelope) ||
                            isSedaUltraPayload(latestMessage.text);
                        const safePreview = encrypted
                            ? (latestMessage.type === 'sticker' ? 'Стикер' : 'Сообщение')
                            : (latestMessage.text || latestMessage.type || 'Вложение');
                        if (chat.lastMessage !== safePreview ||
                            (latestMillis && latestMillis !== knownMillis)) didChange = true;
                        chat.lastMessage = safePreview;
                        if (latestMessage.timestamp) chat.lastMessageTime = latestMessage.timestamp;
                    }

                    displayPreview = await getDirectChatDisplayPreview(latestMessage, chatId, uid);
                    if (displayPreview) localPreviewByUid.set(chat.uid, displayPreview);
                }

                directChatSummaryCache.set(chatId, {
                    sourceThreadMillis,
                    checkedAt: Date.now(),
                    unreadCount: chat.unreadCount,
                    lastMessage: chat.lastMessage,
                    lastMessageTime: chat.lastMessageTime || null,
                    displayPreview
                });
                if (directChatSummaryCache.size > 500) {
                    const oldestKeys = directChatSummaryCache.keys();
                    for (let i = 0; i < 100; i++) {
                        const next = oldestKeys.next();
                        if (next.done) break;
                        directChatSummaryCache.delete(next.value);
                    }
                }
            } catch (error) {
                // A failed preview/count must not remove or disable a conversation.
                chat.unreadCount = Number(chat.unreadCount || 0);
                console.debug('[loadChats] Latest message data unavailable:', error?.code || '');
                if (chat.lastMessage) localPreviewByUid.set(chat.uid, chat.lastMessage);
            }
        });
    }

    if (authState.user?.uid !== uid) return;

    let hideMarkerReadFailed = false;
    if (navigator.onLine) {
        const visibility = await mapWithConcurrency(chats, 8, async chat => {
            if (!chat?.uid || chat.isGroup) return { chat, visible: true, failed: false };
            const chatId = 'sedaultra_' + [uid, chat.uid].sort().join('_');
            try {
                const visibilityKey = uid + ':' + chatId;
                let markerEntry = chatVisibilityMarkerCache.get(visibilityKey);
                if (!markerEntry || Date.now() - markerEntry.checkedAt >= 5000) {
                    const hiddenRef = doc(db, 'chat_clears', uid, 'items', chatId);
                    const hiddenSnap = forceRefresh ? await getDocFromServer(hiddenRef) : await getDoc(hiddenRef);
                    markerEntry = { marker: hiddenSnap.exists() ? hiddenSnap.data() : null, checkedAt: Date.now() };
                    chatVisibilityMarkerCache.set(visibilityKey, markerEntry);
                }
                const marker = markerEntry.marker;
                if (!marker) return { chat, visible: true, failed: false };
                const hiddenAt = toMillis(marker.hiddenAt || marker.clearedAt);
                const latestMessageAt = toMillis(chat.lastMessageTime);
                const hidden = marker.hidden === true &&
                    (!latestMessageAt || latestMessageAt <= hiddenAt);
                return { chat, visible: !hidden, failed: false };
            } catch (error) {
                console.debug('[loadChats] Could not verify chat hide marker:', error?.code || '');
                return { chat, visible: true, failed: true };
            }
        });
        if (authState.user?.uid !== uid) return;
        hideMarkerReadFailed = visibility.some(item => item.failed);
        chats = visibility.filter(item => item.visible).map(item => item.chat);
        if (visibility.some(item => !item.visible)) didChange = true;
    }

    chats = chats.filter(chat => chat && (chat.uid || chat.id) && !chat.isChannel);
    chats.sort((a, b) => Number(!!b.pinned) - Number(!!a.pinned) || toMillis(b.lastMessageTime) - toMillis(a.lastMessageTime) ||
        (a.nickname || a.globalId || '').localeCompare(b.nickname || b.globalId || '', 'ru'));

    if (authState.user?.uid !== uid) return;
    if (authState.userData && !hideMarkerReadFailed) authState.userData.chats = chats;

    // Paint the list before best-effort writes or group refreshes. Neither an
    // IndexedDB write nor a Firestore write should hold chat navigation hostage.
    container.replaceChildren();
    if (!chats.length) {
        container.innerHTML = '<div class="empty-state">Здесь появятся ваши диалоги</div>';
    } else {
        for (const chat of chats) {
            container.appendChild(renderChatItem(chat, localPreviewByUid.get(chat.uid)));
        }
    }

    if (!hideMarkerReadFailed) {
        DB.Lists.setChats(uid, chats).catch(error =>
            console.warn('[loadChats] Local list cache unavailable:', error?.message || error)
        );
    }

    if (!hideMarkerReadFailed &&
        (didChange || (!Array.isArray(rawChats) && chats.length)) &&
        navigator.onLine) {
        updateDoc(doc(db, 'users', uid), { chats }).catch(error =>
            console.warn('[loadChats] Could not persist the signed-in user chat list:', error?.code || error)
        );
    }

    // Chat-list snapshots are frequent; avoid re-reading the groups collection
    // on every message/metadata update. Explicit group actions still call loadGroups().
    if (!forceRefresh && !autoGroupsRefreshInFlight && Date.now() - lastAutoGroupsRefreshAt >= 15000) {
        autoGroupsRefreshInFlight = true;
        lastAutoGroupsRefreshAt = Date.now();
        loadGroups()
            .catch(error => console.warn('[Groups] Background refresh failed:', error?.code || error))
            .finally(() => { autoGroupsRefreshInFlight = false; });
    }
    subscribePeerProfileUpdates();
}

const ICEBERG_ICON_PATHS = {"chat":"<path d=\"M20 11.5a7.5 7.5 0 0 1-7.5 7.5H7l-3.5 2v-5A7.5 7.5 0 1 1 20 11.5Z\"/><path d=\"M8 10h8M8 14h5\"/>","megaphone":"<path d=\"M3 11v2a2 2 0 0 0 2 2h2l9 4V5l-9 4H5a2 2 0 0 0-2 2Z\"/><path d=\"m7 15 2 5h3l-2-4M19 9l2-2M19 15l2 2\"/>","plus":"<path d=\"M12 5v14M5 12h14\"/>","users":"<circle cx=\"9\" cy=\"8\" r=\"3\"/><path d=\"M3.5 20v-1.5A5.5 5.5 0 0 1 9 13h0a5.5 5.5 0 0 1 5.5 5.5V20Z\"/><path d=\"M16 5.5a3 3 0 0 1 0 5.8M17 14a5 5 0 0 1 3.5 4.8V20\"/>","settings":"<circle cx=\"12\" cy=\"12\" r=\"3\"/><path d=\"m19.4 15 .1.1 1.1 1.9-1.8 1.8-1.9-1.1a8 8 0 0 1-1.7.7l-.5 2.1h-2.6l-.5-2.1a8 8 0 0 1-1.7-.7l-1.9 1.1-1.8-1.8 1.1-1.9a8 8 0 0 1-.7-1.7L5 12.8v-2.6l2.1-.5a8 8 0 0 1 .7-1.7L6.7 6.1l1.8-1.8 1.9 1.1a8 8 0 0 1 1.7-.7l.5-2.1h2.6l.5 2.1a8 8 0 0 1 1.7.7l1.9-1.1 1.8 1.8-1.1 1.9a8 8 0 0 1 .7 1.7l2.1.5v2.6l-2.1.5a8 8 0 0 1-.8 1.7Z\"/>","smile":"<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M8.5 14.5s1.2 2 3.5 2 3.5-2 3.5-2M9 9.5h.01M15 9.5h.01\"/>","paperclip":"<path d=\"m8 12.5 6.8-6.8a3.5 3.5 0 0 1 5 5L10 20.5a5 5 0 0 1-7.1-7.1L13 3.3\"/>","mic":"<rect x=\"9\" y=\"2.5\" width=\"6\" height=\"12\" rx=\"3\"/><path d=\"M5.5 11.5a6.5 6.5 0 0 0 13 0M12 18v3.5M8.5 21.5h7\"/>","send":"<path d=\"m21 3-7.5 18-3.8-7.7L2 9.5 21 3Z\"/><path d=\"M9.7 13.3 21 3\"/>","search":"<circle cx=\"10.8\" cy=\"10.8\" r=\"6.8\"/><path d=\"m16 16 5 5\"/>","qr":"<rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/><path d=\"M14 14h3v3h-3zM20 14v2M17 20h4M20 18v3\"/>","pin":"<path d=\"m8 3 8 0-1 6 3 3v2H6v-2l3-3-1-6Z\"/><path d=\"M12 14v7\"/>","lock":"<rect x=\"4\" y=\"10\" width=\"16\" height=\"11\" rx=\"2\"/><path d=\"M8 10V7a4 4 0 1 1 8 0v3M12 14v3\"/>","broom":"<path d=\"m14.5 3.5 6 6-9.8 9.8-6-6z\"/><path d=\"m12.5 5.5 6 6M4.7 13.3l6 6M3 21l4.8-.8\"/>","trash":"<path d=\"M4 7h16M10 11v6M14 11v6M6 7l1 14h10l1-14M9 7V4h6v3\"/>","more":"<circle cx=\"5\" cy=\"12\" r=\"1\"/><circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/>","camera":"<path d=\"M3 8h4l2-3h6l2 3h4v12H3Z\"/><circle cx=\"12\" cy=\"14\" r=\"4\"/>","file":"<path d=\"M6 3h8l4 4v14H6Z\"/><path d=\"M14 3v5h5M9 13h6M9 17h6\"/>","back":"<path d=\"M19 12H5M12 19l-7-7 7-7\"/>","clear":"<path d=\"M4 7h16M7 7l1 14h8l1-14M9 7V4h6v3\"/><path d=\"m10 11 4 4m0-4-4 4\"/>","close":"<path d=\"m6 6 12 12M18 6 6 18\"/>"};
function icebergIcon(name, size = 22, className = 'ig-icon') {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('class', className);
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const template = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    template.innerHTML = ICEBERG_ICON_PATHS[name] || ICEBERG_ICON_PATHS.chat;
    while (template.firstChild) svg.appendChild(template.firstChild);
    return svg;
}

async function persistChatList(chats) {
    const uid = authState.user?.uid;
    if (!uid) return false;
    const normalized = ensureArray(chats);
    authState.userData.chats = normalized;
    await DB.Lists.setChats(uid, normalized).catch(() => {});
    await updateDoc(doc(db, 'users', uid), { chats: normalized });
    return true;
}
async function chatPasswordHash(value, saltHex = null) {
    const salt = saltHex
        ? new Uint8Array(saltHex.match(/.{2}/g).map(part => parseInt(part, 16)))
        : crypto.getRandomValues(new Uint8Array(16));
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(value)), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' }, key, 256);
    const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    return hex(salt) + ':' + hex(new Uint8Array(bits));
}
async function verifyChatPassword(value, stored) {
    const salt = String(stored || '').split(':')[0];
    if (!/^[a-f0-9]{32}$/i.test(salt)) return false;
    return await chatPasswordHash(value, salt) === stored;
}
function closeChatContextMenu() { document.querySelector('.chat-context-menu')?.remove(); }
function openChatContextMenu(chat, x, y) {
    closeChatContextMenu();
    const menu = document.createElement('div');
    menu.className = 'chat-context-menu';
    const actions = [
        { label: chat.pinned ? 'Открепить' : 'Закрепить', icon: 'pin', run: async () => {
            const chats = ensureArray(authState.userData?.chats).map(item => item.uid === chat.uid ? { ...item, pinned: !item.pinned } : item);
            await persistChatList(chats); await loadChats();
        }},
        { label: chat.lockHash ? 'Снять блокировку' : 'Заблокировать паролем', icon: 'lock', run: async () => {
            let nextHash = null;
            if (chat.lockHash) {
                const password = prompt('Введите пароль для снятия блокировки:');
                if (password === null) return;
                if (!(await verifyChatPassword(password, chat.lockHash))) { showToast('Неверный пароль', 'error'); return; }
            } else {
                const password = prompt('Придумайте пароль для блокировки этого чата:');
                if (password === null) return;
                if (password.length < 4) { showToast('Пароль должен содержать минимум 4 символа', 'error'); return; }
                if (prompt('Повторите пароль:') !== password) { showToast('Пароли не совпадают', 'error'); return; }
                nextHash = await chatPasswordHash(password);
            }
            const chats = ensureArray(authState.userData?.chats).map(item => item.uid === chat.uid ? { ...item, lockHash: chat.lockHash ? null : nextHash } : item);
            await persistChatList(chats); await loadChats();
        }},
        { label: 'Очистить историю у всех', icon: 'broom', run: () => clearChatById(chat.uid) },
        { label: 'Удалить чат у всех', icon: 'trash', danger: true, run: () => deleteChatById(chat.uid) }
    ];
    for (const action of actions) {
        const button = document.createElement('button');
        button.type = 'button'; button.className = action.danger ? 'chat-context-danger' : '';
        button.append(icebergIcon(action.icon, 18), document.createTextNode(action.label));
        button.onclick = async event => { event.stopPropagation(); closeChatContextMenu(); await action.run(); };
        menu.appendChild(button);
    }
    document.body.appendChild(menu);
    const width = menu.offsetWidth, height = menu.offsetHeight;
    menu.style.left = Math.max(8, Math.min(x, innerWidth - width - 8)) + 'px';
    menu.style.top = Math.max(8, Math.min(y, innerHeight - height - 8)) + 'px';
    const outside = event => {
        if (!menu.contains(event.target)) {
            closeChatContextMenu();
            document.removeEventListener('pointerdown', outside, true);
            document.removeEventListener('contextmenu', outside, true);
        }
    };
    setTimeout(() => { document.addEventListener('pointerdown', outside, true); document.addEventListener('contextmenu', outside, true); }, 0);
}
function renderChatItem(chat, displayPreview = '') {
    const div = document.createElement('div');
    div.className = 'chat-item' + (chat.unread ? ' unread' : '') + (chat.pinned ? ' is-pinned' : '') + (chat.lockHash ? ' is-locked' : '');
    const av = document.createElement('div'); av.className = 'avatar-small';
    if (chat.avatar) { const img = document.createElement('img'); img.src = chat.avatar; av.appendChild(img); }
    else av.textContent = (chat.nickname?.charAt(0) || '👤').toUpperCase();
    const info = document.createElement('div'); info.className = 'info-small';
    const nameRow = document.createElement('div'); nameRow.className = 'name-row';
    const nameSpan = document.createElement('span'); nameSpan.className = 'item-name';
    nameSpan.textContent = peerDisplayName(chat);
    nameSpan.title = [peerDisplayName(chat), peerUsername(chat)].filter(Boolean).join(' · ');
    nameRow.appendChild(nameSpan);
    const identity = document.createElement('div');
    identity.className = 'peer-username';
    identity.textContent = peerUsername(chat);
    identity.hidden = !identity.textContent;
    if (chat.pinned || chat.lockHash) {
        const state = document.createElement('span'); state.className = 'chat-state-icons';
        if (chat.pinned) state.appendChild(icebergIcon('pin', 13));
        if (chat.lockHash) state.appendChild(icebergIcon('lock', 13));
        nameRow.appendChild(state);
    }
    if (chat.mood) { const mood = document.createElement('span'); mood.className = 'mood-badge'; mood.textContent = chat.mood; nameRow.appendChild(mood); }
    const sub = document.createElement('div'); sub.className = 'item-subtitle';
    sub.textContent = chat.lockHash ? 'Чат защищён паролем' : (String(displayPreview || chat.lastMessage || '').trim().substring(0, 64) || 'Нет сообщений');
    const meta = document.createElement('div'); meta.className = 'chat-item-meta';
    const time = document.createElement('span'); time.className = 'chat-item-time';
    time.textContent = chat.lastMessageTime ? formatTime(typeof chat.lastMessageTime?.toDate === 'function' ? chat.lastMessageTime.toDate() : chat.lastMessageTime) : '';
    meta.appendChild(time);
    const unreadCount = Math.max(0, Number(chat.unreadCount || 0));
    if (unreadCount > 0) { const unread = document.createElement('span'); unread.className = 'chat-unread-count'; unread.textContent = unreadCount > 99 ? '99+' : String(unreadCount); meta.appendChild(unread); }
    info.append(nameRow);
    if (!identity.hidden) info.appendChild(identity);
    info.append(sub, meta);
    const menuButton = document.createElement('button'); menuButton.type = 'button'; menuButton.className = 'chat-menu-trigger';
    menuButton.appendChild(icebergIcon('more', 21)); menuButton.setAttribute('aria-label', 'Меню чата');
    menuButton.onclick = event => { event.stopPropagation(); const rect = menuButton.getBoundingClientRect(); openChatContextMenu(chat, rect.right, rect.bottom + 6); };
    div.append(av, info, menuButton);
    let pressTimer = null, startX = 0, startY = 0, longPressed = false;
    div.addEventListener('pointerdown', event => {
        if (event.target.closest('button')) return;
        startX = event.clientX; startY = event.clientY; longPressed = false;
        pressTimer = setTimeout(() => { longPressed = true; openChatContextMenu(chat, startX, startY); }, 520);
    });
    const cancelPress = () => { if (pressTimer) clearTimeout(pressTimer); pressTimer = null; };
    div.addEventListener('pointermove', event => { if (Math.abs(event.clientX - startX) > 10 || Math.abs(event.clientY - startY) > 10) cancelPress(); });
    div.addEventListener('pointerup', cancelPress); div.addEventListener('pointercancel', cancelPress);
    div.addEventListener('contextmenu', event => { event.preventDefault(); openChatContextMenu(chat, event.clientX, event.clientY); });
    div.onclick = event => {
        if (event.target.closest('button') || longPressed) { longPressed = false; return; }
        selectChat(chat);
    };
    return div;
}

export async function renderStoriesBar() {
    const bar = document.getElementById('storiesBar');
    const user = authState.user || auth.currentUser;
    if (!bar || !user?.uid) return;

    const uid = user.uid;
    let profile = authState.userData || {};

    // Refresh the signed-in user's profile from Firestore before rendering the
    // avatar. This is owner-only and works with the existing rules.
    try {
        const freshProfile = await getDocFromServer(doc(db, 'users', uid));
        if (freshProfile.exists()) {
            profile = { ...profile, ...freshProfile.data() };
            authState.userData = profile;
        }
    } catch (error) {
        console.warn('[Stories] Could not refresh own profile from server:', error?.code || error);
    }

    const ownName = profile.nickname || profile.globalId || 'Вы';
    // Keep the previous strip visible while remote stories are loading.
    let ownStories = [];
    try {
        ownStories = await fetchUserStories(uid);
    } catch (error) {
        console.warn('[Stories] Cannot load own stories for the strip:', error);
    }

    const openOwnStoryViewer = () => {
        if (!ownStories.length) return;
        uiState.currentStories = ownStories.map(item => ({
            ...item, ownerUid: uid, ownerName: ownName
        }));
        uiState.storyViewerIndex = 0;
        renderStoryViewer();
    };

    const openOwnStoryManager = async () => {
        document.getElementById('storiesModal')?.classList.add('active');
        await loadOwnStories();
    };

    const ownWrap = document.createElement('div');
    ownWrap.className = 'story-own-wrap';

    const ownButton = document.createElement('button');
    ownButton.type = 'button';
    ownButton.className = 'story-add-item story-own-item';
    ownButton.id = 'headerAddStoryBtn';
    ownButton.setAttribute('aria-label', ownStories.length ? 'Открыть мои истории' : 'Добавить историю');

    const ownCircle = document.createElement('span');
    if (ownStories.length) {
        ownCircle.className = 'story-contact-circle has-story';
        if (profile.avatar) {
            const image = document.createElement('img');
            image.src = profile.avatar;
            image.alt = '';
            ownCircle.appendChild(image);
        } else {
            ownCircle.textContent = (ownName || '👤').replace(/^@/, '').charAt(0).toUpperCase();
        }
        const label = document.createElement('span');
        label.className = 'story-name';
        label.textContent = 'Моя история';
        ownButton.append(ownCircle, label);
        ownButton.onclick = openOwnStoryViewer;

        const addButton = document.createElement('button');
        addButton.type = 'button';
        addButton.className = 'story-own-add';
        addButton.textContent = '+';
        addButton.setAttribute('aria-label', 'Добавить ещё историю');
        addButton.title = 'Добавить ещё историю';
        addButton.onclick = event => {
            event.stopPropagation();
            openOwnStoryManager();
        };
        ownWrap.append(ownButton, addButton);
    } else {
        ownCircle.className = 'story-add-circle';
        ownCircle.innerHTML = '<span aria-hidden="true">+</span>';
        const label = document.createElement('span');
        label.textContent = 'Моя история';
        ownButton.append(ownCircle, label);
        ownButton.onclick = openOwnStoryManager;
        ownWrap.appendChild(ownButton);
    }
    bar.replaceChildren();
    bar.appendChild(ownWrap);

    const contacts = ensureArray(profile.contacts)
        .filter(contact => contact?.uid && contact.uid !== uid);

    const rows = await Promise.all(contacts.slice(0, 80).map(async contact => {
        try {
            const [stories, publicSnapshot] = await Promise.all([
                fetchUserStories(contact.uid),
                getDocFromServer(doc(db, 'public_profiles', contact.uid)).catch(() => getDoc(doc(db, 'public_profiles', contact.uid)).catch(() => null))
            ]);
            if (!stories.length) return null;

            // Saved contact data can contain an old avatar. Prefer the latest public profile.
            const publicProfile = publicSnapshot?.exists() ? publicSnapshot.data() : null;
            const currentContact = {
                ...contact,
                nickname: publicProfile?.nickname || contact.nickname,
                globalId: publicProfile?.globalId || contact.globalId,
                avatar: publicProfile
                    ? (publicProfile.avatar || null)
                    : (contact.avatar || null)
            };
            return { contact: currentContact, stories };
        } catch (error) {
            console.warn('[Stories] Cannot load contact stories:', contact.uid, error);
            return null;
        }
    }));

    rows.filter(Boolean).forEach(({ contact, stories }) => {
        const ownerName = contact.nickname || contact.globalId || 'Контакт';
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'story-add-item story-contact-item';
        button.setAttribute('aria-label', 'Открыть истории: ' + ownerName);

        const circle = document.createElement('span');
        circle.className = 'story-contact-circle has-story';
        if (contact.avatar) {
            const image = document.createElement('img');
            image.src = contact.avatar;
            image.alt = '';
            circle.appendChild(image);
        } else {
            circle.textContent = ownerName.replace(/^@/, '').charAt(0).toUpperCase();
        }

        const label = document.createElement('span');
        label.className = 'story-name';
        label.textContent = ownerName;

        button.append(circle, label);
        button.onclick = () => {
            uiState.currentStories = stories.map(item => ({
                ...item, ownerUid: contact.uid, ownerName
            }));
            uiState.storyViewerIndex = 0;
            renderStoryViewer();
        };
        bar.appendChild(button);
    });
}
export async function loadContacts(forceRefresh = false) {
    const uid = authState.user?.uid;
    let contacts = ensureArray(authState.userData?.contacts);
    if (forceRefresh && uid && navigator.onLine) {
        contacts = await mapWithConcurrency(contacts, 6, async contact => {
            if (!contact?.uid || contact.uid === uid) return contact;
            try {
                const snapshot = await getDocFromServer(doc(db, 'public_profiles', contact.uid));
                if (!snapshot.exists()) return contact;
                const profile = normalizePeerPublicProfile(snapshot.data() || {});
                return { ...contact, ...profile, uid: contact.uid };
            } catch (error) {
                console.debug('[Contacts] Public profile refresh failed:', contact.uid, error?.code || '');
                return contact;
            }
        });
        if (authState.user?.uid !== uid) return;
        if (authState.userData) authState.userData.contacts = contacts;
        DB.Lists.setContacts(uid, contacts).catch(error =>
            console.warn('[Contacts] Local cache unavailable:', error?.message || error)
        );
    }
    subscribePeerProfileUpdates();
    const c = document.getElementById('contactsList');
    // Story documents are fetched from the server by renderStoriesBar().
    renderStoriesBar().catch(error => console.warn('[Contacts] Stories refresh failed:', error));
    if (!c) return;
    if (!contacts.length) {
        c.innerHTML = '<div class="empty-state">Нет контактов</div>';
        await loadGroups(forceRefresh);
        return;
    }
    const sorted = [...contacts].sort((a, b) =>
        (a.nickname || a.globalId || '').localeCompare(b.nickname || b.globalId || '')
    );
    c.innerHTML = '';
    for (const contact of sorted) {
        c.appendChild(renderContactItem(contact));
    }
    await loadGroups(forceRefresh);
}

function renderContactItem(contact) {
    const div = document.createElement('div');
    div.className = 'contact-item';

    const av = document.createElement('div');
    av.className = 'avatar-small';
    if (contact.avatar) {
        const img = document.createElement('img');
        img.src = contact.avatar;
        av.appendChild(img);
    } else {
        av.textContent = (contact.nickname?.charAt(0) || '👤').toUpperCase();
    }

    const info = document.createElement('div');
    info.className = 'info-small';
    const nameRow = document.createElement('div');
    nameRow.className = 'name-row';
    const nameSpan = document.createElement('span');
    nameSpan.className = 'item-name';
    nameSpan.textContent = peerDisplayName(contact);
    nameSpan.title = contact.nickname || contact.globalId || '';
    nameRow.appendChild(nameSpan);
    if (contact.mood) {
        const mb = document.createElement('span');
        mb.className = 'mood-badge';
        mb.textContent = contact.mood;
        nameRow.appendChild(mb);
    }
    const sub = document.createElement('div');
    sub.className = 'item-subtitle';
    sub.textContent = [
        contact.nickname ? (String(contact.nickname).startsWith('@') ? contact.nickname : '@' + contact.nickname) : '',
        contact.globalId ? 'Global ID: ' + contact.globalId : ''
    ].filter(Boolean).join(' · ');

    info.appendChild(nameRow);
    info.appendChild(sub);
    div.appendChild(av);
    div.appendChild(info);
    av.style.cursor = 'pointer';
    av.title = 'Посмотреть истории';
    av.onclick = event => {
        event.stopPropagation();
        openUserStories(contact.uid, contact.nickname || contact.globalId || 'Пользователь');
    };
    div.onclick = () => showContactCard(contact);
    return div;
}



// Build a safe contact profile from the public projection rather than reading another
// user's private /users document.
export async function showContactCard(contact, refreshProfile = true) {
    if (!contact?.uid) return;
    const profile = { ...contact };

    let modal = document.getElementById('contactCardModal');
    if (!modal) {
        modal = document.createElement('div');
        modal.id = 'contactCardModal';
        modal.className = 'modal-overlay';
        modal.innerHTML = '<div class="modal-content contact-card-content"></div>';
        modal.addEventListener('click', event => {
            if (event.target === modal) modal.classList.remove('active');
        });
        document.body.appendChild(modal);
    }
    const body = modal.querySelector('.modal-content');
    body.replaceChildren();

    const top = document.createElement('div');
    top.className = 'modal-header';
    const title = document.createElement('h3');
    title.textContent = 'Карточка контакта';
    const close = document.createElement('button');
    close.className = 'close-modal';
    close.type = 'button';
    close.setAttribute('aria-label', 'Закрыть');
    close.textContent = '×';
    close.onclick = () => modal.classList.remove('active');
    top.append(title, close);

    const avatar = document.createElement('button');
    avatar.type = 'button';
    avatar.className = 'contact-card-avatar';
    avatar.setAttribute('aria-label', 'Посмотреть историю пользователя');
    if (profile.avatar) {
        const img = document.createElement('img');
        img.src = profile.avatar;
        img.alt = 'Аватар ' + (profile.nickname || 'пользователя');
        avatar.appendChild(img);
    } else {
        avatar.textContent = (profile.nickname || '👤').charAt(0).toUpperCase();
    }
    avatar.onclick = () => openUserStories(profile.uid, profile.nickname || profile.globalId || 'Пользователь');

    const name = document.createElement('h3');
    name.className = 'contact-card-name';
    name.textContent = peerDisplayName(profile);
    const gid = document.createElement('p');
    gid.className = 'contact-card-meta';
    gid.textContent = [
        profile.nickname ? (String(profile.nickname).startsWith('@') ? profile.nickname : '@' + profile.nickname) : '',
        profile.globalId ? 'Global ID: ' + profile.globalId : 'Global ID не указан'
    ].filter(Boolean).join(' · ');
    const mood = document.createElement('p');
    mood.className = 'contact-card-mood';
    mood.textContent = profile.mood || 'Статус не указан';

    const hint = document.createElement('p');
    hint.className = 'contact-card-hint';
    hint.textContent = 'Нажмите на аватар, чтобы открыть истории, если они есть.';

    const actions = document.createElement('div');
    actions.className = 'contact-card-actions';
    const chatButton = document.createElement('button');
    chatButton.type = 'button';
    chatButton.className = 'btn btn-primary';
    chatButton.textContent = '💬 Создать / открыть чат';
    chatButton.onclick = async () => {
        modal.classList.remove('active');
        await openChatWithContact(profile);
    };
    actions.append(chatButton);
    body.append(top, avatar, name, gid, mood, hint, actions);
    modal.dataset.contactUid = profile.uid;
    modal.classList.add('active');

    // Render from the saved contact immediately. Refresh the public projection
    // without holding the click handler or replacing a different contact's card.
    if (refreshProfile) {
        getDocFromServer(doc(db, 'public_profiles', profile.uid)).then(snapshot => {
            if (!snapshot.exists() || !modal.isConnected ||
                !modal.classList.contains('active') ||
                modal.dataset.contactUid !== profile.uid) return;
            showContactCard({ ...profile, ...normalizePeerPublicProfile(snapshot.data()), uid: profile.uid }, false);
        }).catch(error => {
            console.debug('[Contact card] Public profile refresh unavailable:', error?.code || error);
        });
    }
}

async function deleteStoryAndSocial(ownerUid, storyId) {
    for (const subcollectionName of ['likes', 'views']) {
        const records = collection(db, 'user_stories', ownerUid, 'items', storyId, subcollectionName);
        while (true) {
            const snapshot = await getDocsFromServer(query(records, limit(400)));
            if (snapshot.empty) break;
            const batch = writeBatch(db);
            snapshot.docs.forEach(item => batch.delete(item.ref));
            await batch.commit();
            if (snapshot.size < 400) break;
        }
    }
    await deleteDoc(doc(db, 'user_stories', ownerUid, 'items', storyId));
}

async function pruneExpiredStories(uid) {
    const q = query(
        collection(db, 'user_stories', uid, 'items'),
        where('expiresAt', '<=', Timestamp.fromMillis(Date.now())),
        limit(50)
    );
    const snap = await getDocs(q);
    for (const story of snap.docs) {
        try {
            await deleteStoryAndSocial(uid, story.id);
        } catch (error) {
            // Keep the expired parent if its social subcollections could not be cleaned.
            console.warn('[Stories] Could not clean expired story:', story.id, error?.code || error);
        }
    }
}

async function fetchUserStories(uid) {
    const q = query(
        collection(db, 'user_stories', uid, 'items'),
        where('expiresAt', '>', Timestamp.fromMillis(Date.now())),
        orderBy('expiresAt', 'asc'),
        limit(MAX_STORIES)
    );

    // Story strips must reflect server state, not an old IndexedDB snapshot.
    // If the device is offline, fall back to the normal cache-aware read.
    let snap;
    try {
        snap = await getDocsFromServer(q);
    } catch (serverError) {
        if (serverError?.code === 'permission-denied') throw serverError;
        snap = await getDocs(q);
    }
    return snap.docs.map(d => ({ id: d.id, ...d.data(), ownerUid: uid }));
}

async function refreshStorySocial(story) {
    const likeBtn = document.getElementById('storyLikeBtn'), social = document.getElementById('storySocialInfo');
    if (!likeBtn || !social || !authState.user?.uid) return;
    const ownerUid = story.ownerUid, uid = authState.user.uid;
    const likeRef = doc(db,'user_stories',ownerUid,'items',story.id,'likes',uid);
    const viewRef = doc(db,'user_stories',ownerUid,'items',story.id,'views',uid);
    try {
        if (ownerUid !== uid) await setDoc(viewRef,{uid,nickname:authState.userData?.nickname||authState.userData?.globalId||'Контакт',viewedAt:serverTimestamp()});
        const [mine,likes] = await Promise.all([getDoc(likeRef),getDocs(collection(db,'user_stories',ownerUid,'items',story.id,'likes'))]);
        likeBtn.textContent = mine.exists() ? '♥ Вам нравится' : '♡ Нравится';
        likeBtn.classList.toggle('is-liked',mine.exists());
        likeBtn.onclick = async () => {
            try { const current=await getDoc(likeRef); if(current.exists()) await deleteDoc(likeRef); else await setDoc(likeRef,{uid,nickname:authState.userData?.nickname||authState.userData?.globalId||'Контакт',createdAt:serverTimestamp()}); await refreshStorySocial(story); }
            catch(err) { console.error('[Stories] Like failed:',err); showToast('Не удалось поставить лайк. Проверьте правила Firebase.','error'); }
        };
        if(ownerUid===uid) {
            const views=await getDocs(collection(db,'user_stories',ownerUid,'items',story.id,'views'));
            social.textContent='♥ '+likes.size+' · Просмотры: '+views.size;
            social.onclick=()=>showToast(views.size?'Посмотрели: '+views.docs.map(d=>d.data().nickname||'Контакт').join(', '):'Пока никто не посмотрел','info',5000);
            social.title='Нажмите, чтобы посмотреть список зрителей';
        } else { social.textContent='♥ '+likes.size; social.onclick=null; social.title=''; }
    } catch(err) { console.warn('[Stories] Social data unavailable:',err); likeBtn.textContent='♡ Нравится'; social.textContent='Реакции недоступны: проверьте Firebase Rules'; }
}
function renderStoryViewer() {
    const items=uiState.currentStories||[], current=items[uiState.storyViewerIndex], modal=document.getElementById('storyViewerModal');
    if(!current||!modal){modal?.classList.remove('active');return;}
    const image=document.getElementById('storyImage'); image.src=current.image; image.alt='История '+(current.ownerName||'пользователя');
    const del=document.getElementById('deleteStoryBtn'); if(del) del.style.display=current.ownerUid===authState.user?.uid?'block':'none';
    const owner=document.getElementById('storyOwnerName'); if(owner) owner.textContent=current.ownerName||'Пользователь';
    const progress=document.getElementById('storyProgress');
    if(progress){progress.replaceChildren();items.forEach((item,index)=>{const bar=document.createElement('div');bar.className='story-progress-bar';const fill=document.createElement('div');fill.className='story-progress-fill';if(index<=uiState.storyViewerIndex)fill.style.width='100%';bar.appendChild(fill);progress.appendChild(bar);});}
    modal.classList.add('active'); refreshStorySocial(current);
}
export async function openUserStories(uid, ownerName = 'Пользователь') {
    if (!uid) return;
    try {
        const items = await fetchUserStories(uid);
        if (!items.length) {
            showToast('У пользователя пока нет активных историй', 'info');
            return;
        }
        uiState.currentStories = items.map(item => ({ ...item, ownerName, ownerUid: uid }));
        uiState.storyViewerIndex = 0;
        renderStoryViewer();
    } catch (err) {
        console.error('[Stories] Не удалось загрузить истории:', err);
        showToast('Не удалось загрузить истории. Проверьте права Firestore.', 'error');
    }
}

async function ensureStoriesSession() {
    const user = authState.user || auth.currentUser;
    if (!user?.uid) return null;
    authState.user = user;

    // Firebase Auth may be restored a moment before the messenger's profile state.
    // Hydrate the profile so opening/uploading stories does not falsely ask to log in.
    if (!authState.userData) {
        try {
            const profileSnap = await getDoc(doc(db, 'users', user.uid));
            if (profileSnap.exists()) authState.userData = profileSnap.data();
        } catch (error) {
            console.warn('[Stories] Could not hydrate signed-in profile:', error);
        }
    }
    return user;
}

export async function loadOwnStories() {
    const user = await ensureStoriesSession();
    const list = document.getElementById('myStoriesList');
    if (!list || !user?.uid) {
        if (list) showToast('Сначала войдите в Айсберг', 'error');
        return;
    }
    list.replaceChildren();
    let items = [];
    try {
        await pruneExpiredStories(authState.user.uid);
        items = await fetchUserStories(authState.user.uid);
    } catch (err) {
        console.warn('[Stories] Не удалось загрузить свои истории:', err);
        showToast('Не удалось загрузить истории. Обновите Firestore Rules.', 'error');
        return;
    }
    if (!items.length) {
        const empty = document.createElement('p');
        empty.className = 'contact-card-hint';
        empty.textContent = 'Активных историй пока нет.';
        list.appendChild(empty);
        return;
    }
    for (const item of items) {
        const tile = document.createElement('div');
        tile.className = 'own-story-tile';
        const image = document.createElement('img');
        image.src = item.image;
        image.alt = 'Моя история';
        image.onclick = () => {
            uiState.currentStories = items.map(story => ({ ...story, ownerName: authState.userData?.nickname || 'Вы', ownerUid: authState.user.uid }));
            uiState.storyViewerIndex = items.findIndex(story => story.id === item.id);
            renderStoryViewer();
        };
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'own-story-delete';
        remove.textContent = '×';
        remove.setAttribute('aria-label', 'Удалить историю');
        remove.onclick = async event => {
            event.stopPropagation();
            if (!confirm('Удалить эту историю?')) return;
            try {
                await deleteStoryAndSocial(authState.user.uid, item.id);
                await loadOwnStories();
                showToast('История удалена', 'success');
            } catch (err) {
                showToast('Не удалось удалить историю', 'error');
            }
        };
        tile.append(image, remove);
        list.appendChild(tile);
    }
}

async function decorateStoryImage(file) {
    const caption = (prompt('Текст на фото (необязательно):') || '').trim().slice(0, 180);
    const sticker = (prompt('Стикер — введите эмодзи (❤️ ✨ 😂 🔥 🌸) или оставьте пустым:') || '').trim().slice(0, 12);
    const effect = (prompt('Эффект: 1 — обычный, 2 — чёрно-белый, 3 — тёплый, 4 — контрастный') || '1').trim();
    const bitmap = await createImageBitmap(file);
    const canvas = document.createElement('canvas');
    const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const ctx = canvas.getContext('2d');
    ctx.filter = effect === '2' ? 'grayscale(1)' : effect === '3' ? 'sepia(.25) saturate(1.2)' : effect === '4' ? 'contrast(1.18) saturate(1.12)' : 'none';
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    ctx.filter = 'none';
    if (sticker) {
        ctx.font = Math.max(32, Math.round(canvas.width * .12)) + 'px system-ui,sans-serif';
        ctx.textAlign = 'center'; ctx.shadowColor = 'rgba(0,0,0,.5)'; ctx.shadowBlur = 8;
        ctx.fillText(sticker, canvas.width / 2, canvas.height * .28);
    }
    if (caption) {
        const size = Math.max(20, Math.round(canvas.width * .045));
        ctx.font = '700 ' + size + 'px system-ui,sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'bottom';
        ctx.lineWidth = Math.max(3, size * .16); ctx.strokeStyle = 'rgba(0,0,0,.85)'; ctx.fillStyle = '#fff';
        const words = caption.split(/\s+/), lines = []; let line = '';
        for (const word of words) { const test = line ? line + ' ' + word : word; if (ctx.measureText(test).width > canvas.width * .86 && line) { lines.push(line); line = word; } else line = test; }
        if (line) lines.push(line);
        lines.slice(-4).forEach((t,i,arr) => { const y=canvas.height-28-(arr.length-1-i)*size*1.25; ctx.strokeText(t,canvas.width/2,y); ctx.fillText(t,canvas.width/2,y); });
    }
    bitmap.close?.();
    const blob = await new Promise(resolve => canvas.toBlob(resolve,'image/jpeg',.84));
    if (!blob) throw new Error('Не удалось обработать фото');
    return new File([blob], 'iceberg-story.jpg', {type:'image/jpeg'});
}

export async function uploadOwnStories(files) {
    if (!files?.length) return;
    const user = await ensureStoriesSession();
    if (!user?.uid) {
        showToast('Сначала войдите в Айсберг', 'error');
        return;
    }
    try {
        await pruneExpiredStories(user.uid);
        const current = await fetchUserStories(authState.user.uid);
        const remaining = MAX_STORIES - current.length;
        if (remaining <= 0) { showToast('Можно хранить не более 5 активных историй', 'error'); return; }
        const images = Array.from(files).filter(file => file.type.startsWith('image/')).slice(0, remaining);
        if (!images.length) { showToast('Выберите изображения', 'error'); return; }
        for (const file of images) {
            const decorated = await decorateStoryImage(file);
            const image = await compressImage(decorated, 400 * 1024);
            if (typeof image !== 'string' || image.length >= 700000) throw new Error('Фото слишком большое после сжатия');
            await addDoc(collection(db, 'user_stories', user.uid, 'items'), {
                image, createdAt: serverTimestamp(),
                expiresAt: Timestamp.fromMillis(Date.now() + STORY_LIFETIME - 60000)
            });
        }
        await loadOwnStories();
        await renderStoriesBar();
        showToast('Истории опубликованы на 24 часа', 'success');
    } catch (err) {
        console.error('[Stories] Upload failed:', err);
        showToast('Не удалось опубликовать историю. ' + (err?.code === 'permission-denied' ? 'Firebase отклонил запись: проверьте правила user_stories.' : (err?.message || 'Проверьте подключение и размер фото.')), 'error', 5000);
    }
}

export function moveStory(direction) {
    const total = uiState.currentStories?.length || 0;
    if (!total) return;
    uiState.storyViewerIndex = (uiState.storyViewerIndex + direction + total) % total;
    renderStoryViewer();
}

export async function deleteCurrentStory() {
    const item = uiState.currentStories?.[uiState.storyViewerIndex];
    if (!item || item.ownerUid !== authState.user?.uid) return;
    try {
        await deleteStoryAndSocial(item.ownerUid, item.id);
        uiState.currentStories.splice(uiState.storyViewerIndex, 1);
        if (!uiState.currentStories.length) {
            document.getElementById('storyViewerModal')?.classList.remove('active');
        } else {
            uiState.storyViewerIndex = Math.min(uiState.storyViewerIndex, uiState.currentStories.length - 1);
            renderStoryViewer();
        }
        await loadOwnStories();
        showToast('История удалена', 'success');
    } catch (err) {
        showToast('Не удалось удалить историю', 'error');
    }
}

export async function loadGroups(forceRefresh = false) {
    const uid = authState.user?.uid;
    const list = document.getElementById('groupsList');
    if (!list) return;
    let groups = ensureArray(authState.userData?.groups);
    if (uid && navigator.onLine) {
        try {
            const groupsQuery = query(collection(db, 'groups'), where('memberIds', 'array-contains', uid), limit(100));
            const snap = forceRefresh ? await getDocsFromServer(groupsQuery) : await getDocs(groupsQuery);
            // When online, trust the authoritative membership query. Merging stale
            // profile copies here would keep removed users seeing a group forever.
            const remoteGroups = snap.docs.map(d => ({ ...d.data(), id: d.id }));
            const remoteIds = new Set(remoteGroups.map(group => group.id));
            // Keep legacy groups only after the server verifies that this user is
            // still a member, or is the legacy creator who can migrate the schema.
            const legacyGroups = ensureArray(authState.userData?.groups)
                .filter(legacy => legacy?.id && !remoteIds.has(legacy.id));
            const verifiedLegacy = await mapWithConcurrency(legacyGroups, 6, async legacy => {
                try {
                    const legacyRef = doc(db, 'groups', legacy.id);
                    const legacySnap = forceRefresh ? await getDocFromServer(legacyRef) : await getDoc(legacyRef);
                    if (!legacySnap.exists()) return null;
                    const data = legacySnap.data();
                    const legacyMembers = Array.isArray(data.members) ? data.members : [];
                    const memberIds = Array.isArray(data.memberIds) ? data.memberIds : [];
                    const adminIds = Array.isArray(data.adminIds) ? data.adminIds : [];
                    const isMember = memberIds.includes(uid)
                        || adminIds.includes(uid)
                        || legacyMembers.some(member =>
                            member === uid || (member && typeof member === 'object' && member.uid === uid)
                        )
                        || data.createdBy === uid;
                    if (isMember) return { ...data, id: legacy.id };
                } catch (error) {
                    console.debug('[Groups] Legacy membership verification failed:', error?.code || '');
                }
                return null;
            });
            verifiedLegacy.filter(Boolean).forEach(group => remoteGroups.push(group));
            groups = remoteGroups;
            if (authState.user?.uid !== uid) return;
            if (authState.userData) authState.userData.groups = groups;
            DB.Lists.setGroups(uid, groups).catch(error =>
                console.warn('[Groups] Local cache unavailable:', error?.message || error)
            );
        } catch (err) {
            console.warn('[Groups] Не удалось обновить группы с сервера:', err);
        }
    }
    groups = groups.filter(g => g && g.id);
    list.innerHTML = '';
    const contactsList = document.getElementById('contactsList');
    if (!groups.length) {
        list.innerHTML = '<div class="empty-state">Нет групп</div>';
        document.getElementById('chatsList')?.querySelector('.chats-groups-section')?.remove();
        return;
    }
    for (const g of groups) {
        const div = document.createElement('div');
        div.className = 'group-item';

        const av = document.createElement('div');
        av.className = 'avatar-small';
        if (g.avatar) {
            const img = document.createElement('img');
            img.src = g.avatar;
            img.alt = 'Аватар группы';
            av.appendChild(img);
        } else av.textContent = '👥';

        const info = document.createElement('div');
        info.className = 'info-small';
        const nameRow = document.createElement('div');
        nameRow.className = 'name-row';
        const nameSpan = document.createElement('span');
        nameSpan.className = 'item-name';
        nameSpan.textContent = g.name;
        nameRow.appendChild(nameSpan);
        const sub = document.createElement('div');
        sub.className = 'item-subtitle';
        sub.textContent = `${g.memberCount || 0} участников`;

        info.appendChild(nameRow);
        info.appendChild(sub);
        div.appendChild(av);
        div.appendChild(info);
        div.onclick = () => selectGroup(g);
        list.appendChild(div);
    }
    // Render groups below conversations in the Chats pane.
    const chatsList = document.getElementById('chatsList');
    if (chatsList) {
        chatsList.querySelector('.chats-groups-section')?.remove();
        const section = document.createElement('section');
        section.className = 'chats-groups-section';
        const heading = document.createElement('div');
        heading.className = 'contacts-section-title';
        heading.textContent = 'Группы';
        section.appendChild(heading);
        for (const item of [...list.children]) section.appendChild(item.cloneNode(true));
        [...section.querySelectorAll('.group-item')].forEach((row, index) => {
            row.onclick = () => selectGroup(groups[index]);
        });
        chatsList.appendChild(section);
    }
}

export async function loadChannels(forceRefresh = false) {
    const uid = authState.user?.uid;
    const list = document.getElementById('channelsList');
    if (!list) return;

    // Cached/profile records allow instant offline display; online records must be
    // checked against the authoritative /channels membership fields.
    const cached = uid ? ensureArray(await DB.Lists.getChannels(uid).catch(() => [])) : [];
    const candidates = new Map();
    for (const channel of [...cached, ...ensureArray(authState.userData?.channels)]) {
        if (!channel?.id) continue;
        const key = String(channel.id);
        candidates.set(key, { ...(candidates.get(key) || {}), ...channel, id: key });
    }
    let channels = [...candidates.values()];

    if (uid && navigator.onLine) {
        const verified = new Map();
        const membershipQueries = await Promise.all(['members', 'memberIds'].map(async field => {
            try {
                const membershipQuery = query(
                    collection(db, 'channels'),
                    where(field, 'array-contains', uid),
                    limit(100)
                );
                return forceRefresh ? await getDocsFromServer(membershipQuery) : await getDocs(membershipQuery);
            } catch (error) {
                console.warn('[Channels] Membership query failed for ' + field + ':', error?.code || error);
                return null;
            }
        }));
        for (const snap of membershipQueries.filter(Boolean)) {
            for (const item of snap.docs) {
                const data = item.data();
                verified.set(item.id, {
                    ...data,
                    id: item.id,
                    isChannel: true,
                    isAdmin: (Array.isArray(data.admins) && data.admins.includes(uid)) || data.createdBy === uid
                });
            }
        }

        // Verify old cache/profile memberships concurrently, with bounded reads.
        const missingCandidates = [...candidates.values()].filter(candidate => !verified.has(candidate.id));
        const legacyChannels = await mapWithConcurrency(missingCandidates, 6, async candidate => {
            try {
                const channelRef = doc(db, 'channels', candidate.id);
                const snap = forceRefresh ? await getDocFromServer(channelRef) : await getDoc(channelRef);
                if (!snap.exists()) return null;
                const data = snap.data();
                const members = Array.isArray(data.members) ? data.members : [];
                const memberIds = Array.isArray(data.memberIds) ? data.memberIds : [];
                const isMember = members.some(member =>
                    member === uid || (member && typeof member === 'object' && member.uid === uid)
                ) || memberIds.includes(uid)
                    || (Array.isArray(data.admins) && data.admins.includes(uid))
                    || data.createdBy === uid;
                if (!isMember) return null;
                return {
                    ...data,
                    id: snap.id,
                    isChannel: true,
                    isAdmin: (Array.isArray(data.admins) && data.admins.includes(uid)) || data.createdBy === uid
                };
            } catch (error) {
                console.debug('[Channels] Legacy entry could not be verified:', candidate.id, error?.code || '');
                return null;
            }
        });
        legacyChannels.filter(Boolean).forEach(channel => verified.set(channel.id, channel));
        channels = [...verified.values()];
        if (authState.user?.uid !== uid) return;
        if (authState.userData) authState.userData.channels = channels;
        DB.Lists.setChannels(uid, channels).catch(error =>
            console.warn('[Channels] Local cache unavailable:', error?.message || error)
        );
    }

    channels = channels.filter(channel => channel && channel.id);
    if (!channels.length) {
        list.innerHTML = '<div class="empty-state">Нет каналов</div>';
        return;
    }

    list.innerHTML = '';
    for (const channel of channels) {
        const div = document.createElement('div');
        div.className = 'channel-item';
        const avatar = document.createElement('div');
        avatar.className = 'avatar-small';
        avatar.style.background = 'linear-gradient(135deg,#f59e0b,#d97706)';
        if (channel.avatar) {
            const img = document.createElement('img');
            img.src = channel.avatar;
            img.alt = 'Аватар канала';
            avatar.appendChild(img);
        } else {
            avatar.textContent = '📢';
        }
        const info = document.createElement('div');
        info.className = 'info-small';
        const nameRow = document.createElement('div');
        nameRow.className = 'name-row';
        const name = document.createElement('span');
        name.className = 'item-name';
        name.textContent = channel.name || 'Канал';
        nameRow.appendChild(name);
        if (channel.isAdmin) {
            const badge = document.createElement('span');
            badge.className = 'channel-badge';
            badge.textContent = 'АДМИН';
            nameRow.appendChild(badge);
        }
        const subtitle = document.createElement('div');
        subtitle.className = 'item-subtitle';
        subtitle.textContent = channel.lastMessage || channel.description ||
            ((channel.memberCount || (Array.isArray(channel.members) ? channel.members.length : 0)) + ' подписчиков');
        info.appendChild(nameRow);
        info.appendChild(subtitle);
        div.appendChild(avatar);
        div.appendChild(info);
        div.onclick = () => selectChannel(channel);
        list.appendChild(div);
    }
}
// Automatically negotiate one SEDA Ultra session for each direct conversation.
const sedaEnsurePromises = new Map();

function ensureSedaKey(chatId, peerUid) {
    if (sedaEnsurePromises.has(chatId)) return sedaEnsurePromises.get(chatId);
    const pending = ensureSedaKeyInternal(chatId, peerUid);
    const tracked = pending.finally(() => {
        if (sedaEnsurePromises.get(chatId) === tracked) sedaEnsurePromises.delete(chatId);
    });
    sedaEnsurePromises.set(chatId, tracked);
    return tracked;
}

async function ensureSedaKeyInternal(chatId, peerUid) {
    const uid = authState.user?.uid;
    if (!uid || !chatId || !peerUid) return null;

    const cached = await DB.getChatKey(chatId).catch(() => null);
    if (cached?.startsWith('SEDAKEY:') && await DB.isChatKeyShared(chatId).catch(() => false)) {
        if (uiState.currentChatId === chatId) {
            uiState.currentChatKey = cached;
            uiState.sedaSessionReady = true;
        }
        resolveSedaKeyWaiters(chatId, cached);
        return cached;
    }

    const ref = doc(db, 'seda_handshakes', chatId);
    const snap = await getDoc(ref);
    if (snap.exists()) {
        const data = snap.data();
        const expired = Number(data.expiresAt) > 0 && Number(data.expiresAt) <= Date.now();

        if (!expired) {
            if (data.initiator === uid && data.peer === peerUid) {
                watchSedaInitiatorHandshake(chatId);
            } else if (data.peer === uid && data.initiator === peerUid) {
                watchSedaPeerHandshake(chatId);
            }
            return null;
        }

        // Either participant may remove an expired handshake and negotiate a fresh key.
        if (data.initiator !== uid && data.peer !== uid) return null;
        await deleteDoc(ref);
        await DB.deleteECDHKeys(chatId);
        await DB.deleteChatKey(chatId);
    }

    // New conversations use pre-published device keys and per-message envelopes.
    // Do not create a live two-party handshake here: it would require both users online.
    return null;
}
// Ensure the parent document exists: Firestore rules for message subcollections
// must be able to verify membership against messages/{chatId}.
async function ensureMessageThread(chatId, membership) {
    if (!authState.user?.uid || !chatId || !membership) return;
    const threadRef = doc(db, 'messages', chatId);
    const uid = authState.user.uid;
    const isGroup = membership.kind === 'group';
    const isChannel = membership.kind === 'channel';
    const memberIds = Array.from(new Set((membership.memberIds || [uid]).filter(Boolean)));
    if (!memberIds.includes(uid)) memberIds.push(uid);
    const adminIds = Array.from(new Set((membership.adminIds || []).filter(Boolean)));
    const existing = await getDoc(threadRef);

    if (existing.exists()) {
        const oldData = existing.data();
        // Migrate legacy direct-thread parents whose earlier schema omitted participant IDs.
        if (!isGroup && !isChannel
            && (!Array.isArray(oldData.participants) || !oldData.kind)) {
            const participants = Array.from(new Set([uid, ...(membership.participants || [])].filter(Boolean))).sort();
            await updateDoc(threadRef, {
                kind: membership.kind === 'seda' ? 'seda' : 'direct',
                participants,
                updatedAt: serverTimestamp()
            });
        } else if (isGroup && (membership.createdBy === uid || adminIds.includes(uid))) {
            // Synchronize/migrate ACL metadata only if this user is an administrator.
            // Firestore Rules verify these values against the authoritative group.
            await updateDoc(threadRef, {
                kind: 'group',
                resourceId: membership.resourceId,
                createdBy: membership.createdBy || uid,
                memberIds, adminIds,
                updatedAt: serverTimestamp()
            });
        } else if (isChannel && (membership.createdBy === uid || adminIds.includes(uid))) {
            await updateDoc(threadRef, {
                kind: 'channel',
                resourceId: membership.resourceId,
                createdBy: membership.createdBy || uid,
                members: memberIds, admins: adminIds,
                updatedAt: serverTimestamp()
            });
        }
        return;
    }

    const payload = {
        kind: membership.kind || 'direct',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp()
    };
    if (isGroup) {
        payload.resourceId = membership.resourceId;
        payload.memberIds = memberIds;
        payload.adminIds = adminIds;
        if (membership.createdBy) payload.createdBy = membership.createdBy;
    } else if (isChannel) {
        payload.resourceId = membership.resourceId;
        payload.members = memberIds;
        payload.admins = adminIds;
        if (membership.createdBy) payload.createdBy = membership.createdBy;
    } else {
        payload.participants = Array.from(new Set([uid, ...(membership.participants || [])].filter(Boolean))).sort();
    }
    await setDoc(threadRef, payload);
}

export async function selectChat(chat) {
    const uid = authState.user?.uid;
    if (!chat?.uid || !uid) return;
    if (chat.lockHash) {
        const password = prompt('Этот чат заблокирован. Введите пароль:');
        if (password === null) return;
        if (!(await verifyChatPassword(password, chat.lockHash))) {
            showToast('Неверный пароль', 'error');
            return;
        }
    }
    closeCurrentSubscriptions();
    const selectionId = ++chatSelectionSequence;
    const chatId = chat.threadId || ('sedaultra_' + [uid, chat.uid].sort().join('_'));
    prefetchOfflineDeviceKeys([chat.uid]).catch(error =>
        console.warn('[SEDA offline] Could not cache peer device keys:', error?.code || error)
    );
    uiState.currentChat = chat;
    uiState.currentGroup = null;
    uiState.currentChannel = null;
    uiState.currentChatId = chatId;
    uiState.currentChatKey = null;
    uiState.sedaSessionReady = false;
    renderChatHeader();
    document.getElementById('chatInputArea').style.display = 'flex';
    document.getElementById('clearChatBtn').style.display = 'inline-block';
    document.getElementById('deleteChatBtn').style.display = 'inline-block';
    const messagesArea = document.getElementById('messagesArea');
    if (messagesArea) messagesArea.innerHTML = '<div class="empty-state">Загрузка сообщений…</div>';
    moveToChatOnMobile();

    // Parent thread verification is background work, never a navigation gate.
    const threadTask = ensureMessageThread(chatId, { kind: 'direct', participants: [chat.uid] }).catch(error => {
        console.error('[Messages] Thread setup:', error?.code || error);
        showToast('Не удалось подготовить историю чата. Проверьте права Firestore.', 'error', 4000);
    });
    markChatRead(chat).catch(error =>
        console.debug('[Messages] Could not update read state:', error?.code || error)
    );
    // Do not make navigation wait for IndexedDB, Firestore or message decryption.
    // The chat screen and its reveal animation are interactive immediately; history
    // starts as soon as the local SEDA key state is available.
    startChatMetaListener(chat);
    void (async () => {
        // Load the local private device key from IndexedDB before decrypting history.
        // This is local-only; public-key registration remains handled by app startup.
        await ensureLocalSedaIdentityReady(uid);
        const [cachedKey, keyReady] = await Promise.all([
            DB.getChatKey(chatId).catch(error => {
                console.warn('[SEDA] Local chat key is unavailable:', error?.message || error);
                return null;
            }),
            DB.isChatKeyShared(chatId).catch(() => false)
        ]);
        if (selectionId !== chatSelectionSequence || uiState.currentChatId !== chatId) return;

        const hasLocalKey = cachedKey?.startsWith('SEDAKEY:') === true;
        uiState.currentChatKey = hasLocalKey ? cachedKey : null;
        uiState.sedaSessionReady = hasLocalKey && !!keyReady;

        await loadMessages();
        if (selectionId !== chatSelectionSequence || uiState.currentChatId !== chatId) return;

        threadTask.then(() => {
            if (selectionId === chatSelectionSequence && uiState.currentChatId === chatId && !uiState.messagesUnsub) {
                loadMessages().catch(error => console.warn('[Messages] Retry after thread setup:', error?.code || error));
            }
        });
    })().catch(error => {
        if (selectionId === chatSelectionSequence && uiState.currentChatId === chatId) {
            console.error('[Messages] Background chat opening failed:', error);
            showToast('Не удалось загрузить историю чата.', 'error', 4000);
        }
    });

    setTimeout(() => {
        if (uiState.currentChatId === chatId) document.getElementById('messageInput')?.focus();
    }, 100);
}
export async function selectGroup(group) {
    const uid = authState.user?.uid;
    if (!group?.id || !uid) return;
    closeCurrentSubscriptions();
    const selectionId = ++chatSelectionSequence;
    const chatId = `group_${group.id}`;

    // Open the chat immediately; server verification and parent-thread repair
    // are allowed to finish in the background.
    uiState.currentGroup = group;
    uiState.currentChat = null;
    uiState.currentChannel = null;
    uiState.currentChatId = chatId;
    uiState.currentChatKey = null;
    uiState.sedaSessionReady = false;
    document.getElementById('chatInputArea').style.display = 'flex';
    document.getElementById('clearChatBtn').style.display = 'inline-block';
    document.getElementById('deleteChatBtn').style.display = 'none';
    renderChatHeader();
    const messagesArea = document.getElementById('messagesArea');
    if (messagesArea) messagesArea.innerHTML = '<div class="empty-state">Загрузка сообщений…</div>';
    moveToChatOnMobile();

    const refreshGroupAndThread = (async () => {
        let freshGroup = group;
        try {
            const groupSnap = await getDoc(doc(db, 'groups', group.id));
            if (groupSnap.exists()) {
                freshGroup = { ...group, ...groupSnap.data(), id: group.id };
                if (selectionId !== chatSelectionSequence || authState.user?.uid !== uid) return;

                // Migrate old creator-owned membership data once. The UI is already
                // open, so a slow migration cannot make the group appear unclickable.
                if (freshGroup.createdBy === uid && !Array.isArray(freshGroup.memberIds)) {
                    const oldMembers = Array.isArray(freshGroup.members) ? freshGroup.members : [];
                    const memberIds = Array.from(new Set(oldMembers
                        .map(member => typeof member === 'string' ? member : member?.uid)
                        .filter(Boolean)));
                    if (!memberIds.includes(uid)) memberIds.push(uid);
                    const adminIds = Array.from(new Set([
                        freshGroup.createdBy,
                        ...(freshGroup.adminIds || []),
                        ...oldMembers.filter(member => member?.role === 'admin').map(member => member.uid)
                    ].filter(Boolean)));
                    freshGroup = { ...freshGroup, memberIds, adminIds, memberCount: memberIds.length };
                    updateDoc(doc(db, 'groups', group.id), {
                        memberIds, adminIds, memberCount: memberIds.length
                    }).catch(error => console.warn('[Group] Membership migration failed:', error?.code || error));
                }
            }
        } catch (error) {
            console.warn('[Group] Не удалось обновить данные/участников группы:', error?.code || error);
        }

        if (selectionId !== chatSelectionSequence || authState.user?.uid !== uid) return;
        uiState.currentGroup = freshGroup;
        renderChatHeader();

        const ids = freshGroup.memberIds || (Array.isArray(freshGroup.members)
            ? freshGroup.members.map(member => typeof member === 'string' ? member : member?.uid).filter(Boolean)
            : []);
        prefetchOfflineDeviceKeys(ids.filter(memberUid => memberUid !== uid)).catch(error =>
            console.warn('[SEDA offline] Group device-key prefetch failed:', error?.code || error)
        );

        try {
            await ensureMessageThread(chatId, {
                kind: 'group',
                resourceId: freshGroup.id,
                memberIds: ids,
                adminIds: freshGroup.adminIds || (Array.isArray(freshGroup.members)
                    ? freshGroup.members.filter(member => member?.role === 'admin').map(member => member.uid)
                    : []),
                createdBy: freshGroup.createdBy
            });
        } catch (error) {
            console.error('[Messages] Не удалось подготовить группу:', error);
            showToast('Не удалось подготовить историю группы. Проверьте права Firestore.', 'error', 4000);
        }
    })();

    const messagesTask = loadMessages();
    const savedKey = await DB.getChatKey(chatId).catch(error => {
        console.warn('[SEDA] Group key cache unavailable:', error?.message || error);
        return null;
    });
    if (selectionId !== chatSelectionSequence || uiState.currentChatId !== chatId) return;
    uiState.sedaSessionReady = !!savedKey?.startsWith('SEDAKEY:');
    uiState.currentChatKey = savedKey;

    await messagesTask;
    if (selectionId !== chatSelectionSequence || uiState.currentChatId !== chatId) return;
    refreshGroupAndThread.then(() => {
        if (selectionId === chatSelectionSequence && uiState.currentChatId === chatId && !uiState.messagesUnsub) {
            loadMessages().catch(error => console.warn('[Messages] Group retry after thread setup:', error?.code || error));
        }
    });
    startChatMetaListener();
}

export async function selectChannel(channel) {
    const uid = authState.user?.uid;
    if (!channel?.id || !uid) return;
    closeCurrentSubscriptions();
    const selectionId = ++chatSelectionSequence;
    const chatId = `channel_${channel.id}`;

    // Show the channel history immediately. Publishing stays disabled until the
    // authoritative channel document confirms this account's admin membership.
    uiState.currentChannel = channel;
    uiState.currentChat = null;
    uiState.currentGroup = null;
    uiState.currentChatId = chatId;
    uiState.sedaSessionReady = false;
    uiState.currentChatKey = null;
    document.getElementById('chatInputArea').style.display = 'none';
    document.getElementById('clearChatBtn').style.display = 'none';
    document.getElementById('deleteChatBtn').style.display = 'none';
    renderChatHeader();
    const messagesArea = document.getElementById('messagesArea');
    if (messagesArea) messagesArea.innerHTML = '<div class="empty-state">Загрузка сообщений…</div>';
    moveToChatOnMobile();

    const refreshChannelAndThread = (async () => {
        let freshChannel = channel;
        try {
            const channelSnap = await getDoc(doc(db, 'channels', channel.id));
            if (channelSnap.exists()) {
                const remote = channelSnap.data();
                freshChannel = {
                    ...channel,
                    ...remote,
                    id: channel.id,
                    isAdmin: (Array.isArray(remote.admins) && remote.admins.includes(uid))
                        || remote.createdBy === uid
                };
            }
        } catch (error) {
            console.warn('[Channel] Не удалось обновить данные канала:', error?.code || error);
        }

        if (selectionId !== chatSelectionSequence || authState.user?.uid !== uid) return;
        uiState.currentChannel = freshChannel;
        renderChatHeader();
        document.getElementById('clearChatBtn').style.display = freshChannel.isAdmin ? 'inline-block' : 'none';

        if (freshChannel.isAdmin) {
            document.getElementById('chatInputArea').style.display = 'flex';
            document.getElementById('messageInput').disabled = false;
            document.getElementById('chatSend').disabled = false;
            document.getElementById('messageInput').placeholder = 'Публикация в канале...';
        } else {
            document.getElementById('chatInputArea').style.display = 'none';
        }

        const channelMembers = Array.isArray(freshChannel.members) ? freshChannel.members : [uid];
        const channelRecipientUids = [
            ...channelMembers,
            ...(Array.isArray(freshChannel.memberIds) ? freshChannel.memberIds : []),
            ...(Array.isArray(freshChannel.admins) ? freshChannel.admins : [])
        ].map(member => typeof member === 'string' ? member : member?.uid)
         .filter(memberUid => memberUid && memberUid !== uid);
        prefetchOfflineDeviceKeys(channelRecipientUids).catch(error =>
            console.warn('[SEDA offline] Channel device-key prefetch failed:', error?.code || error)
        );

        try {
            await ensureMessageThread(chatId, {
                kind: 'channel',
                resourceId: freshChannel.id,
                memberIds: channelMembers,
                adminIds: freshChannel.admins || [],
                createdBy: freshChannel.createdBy
            });
        } catch (error) {
            console.error('[Messages] Не удалось подготовить канал:', error);
            showToast('Не удалось подготовить историю канала. Проверьте права Firestore.', 'error', 4000);
        }
    })();

    await loadMessages();
    if (selectionId !== chatSelectionSequence || uiState.currentChatId !== chatId) return;
    refreshChannelAndThread.then(() => {
        if (selectionId === chatSelectionSequence && uiState.currentChatId === chatId && !uiState.messagesUnsub) {
            loadMessages().catch(error => console.warn('[Messages] Channel retry after thread setup:', error?.code || error));
        }
    });
}
function ensureChatSettingsButton(shouldExist) {
    const header = document.querySelector('#chatScreen .header-buttons');
    if (!header) return null;
    let button = header.querySelector('#chatSettingsBtn');
    if (!shouldExist) {
        button?.remove();
        return null;
    }
    if (!button) {
        button = document.createElement('button');
        button.id = 'chatSettingsBtn';
        button.className = 'btn-icon';
        button.type = 'button';
        button.setAttribute('aria-label', 'Настройки группы или канала');
        button.title = 'Настройки';
        button.appendChild(icebergIcon('settings', 20));
        header.prepend(button);
    }
    return button;
}

function renderChatHeader() {
    const c = uiState.currentChat;
    const g = uiState.currentGroup;
    const ch = uiState.currentChannel;

    const nameEl = document.getElementById('chatName');
    const avEl = document.getElementById('chatAvatar');
    const statusEl = document.getElementById('chatStatus');
    const messageInput = document.getElementById('messageInput');
    const sendButton = document.getElementById('chatSend');
    ensureChatSettingsButton(!!g || (!!ch && !!ch.isAdmin));
    const canPublish = !ch || !!ch.isAdmin;
    if (messageInput) {
        messageInput.disabled = !canPublish;
        messageInput.placeholder = ch ? 'Публикация в канале...' : 'Сообщение...';
    }
    if (sendButton) sendButton.disabled = !canPublish;

    avEl.innerHTML = '';

    if (c) {
        nameEl.textContent = peerDisplayName(c);
        nameEl.title = [peerDisplayName(c), peerUsername(c)].filter(Boolean).join(' · ');
        const usernameEl = document.getElementById('chatUsername');
        if (usernameEl) {
            usernameEl.textContent = peerUsername(c);
            usernameEl.hidden = !usernameEl.textContent;
        }
        if (c.avatar) {
            const img = document.createElement('img');
            img.src = c.avatar;
            avEl.appendChild(img);
        } else {
            avEl.textContent = (c.nickname?.charAt(0) || '👤').toUpperCase();
        }
        statusEl.dataset.presence = '';
        setDirectChatStatus('');
    } else if (g) {
        const usernameEl = document.getElementById('chatUsername');
        if (usernameEl) { usernameEl.textContent = ''; usernameEl.hidden = true; }
        nameEl.textContent = g.name || 'Группа';
        if (g.avatar) {
            const img = document.createElement('img');
            img.src = g.avatar;
            img.alt = 'Аватар группы';
            avEl.appendChild(img);
        } else avEl.textContent = '👥';
        statusEl.textContent = '';
    } else if (ch) {
        const usernameEl = document.getElementById('chatUsername');
        if (usernameEl) { usernameEl.textContent = ''; usernameEl.hidden = true; }
        nameEl.textContent = ch.name || 'Канал';
        if (ch.avatar) {
            const img = document.createElement('img');
            img.src = ch.avatar;
            img.alt = 'Аватар канала';
            avEl.appendChild(img);
        } else avEl.textContent = '📢';
        statusEl.textContent = '';
    }
}

function getChatRevealGeometry(screen) {
    const rect = screen.getBoundingClientRect();
    const rawX = lastChatLaunchOrigin ? lastChatLaunchOrigin.x - rect.left : rect.width / 2;
    const rawY = lastChatLaunchOrigin ? lastChatLaunchOrigin.y - rect.top : rect.height / 2;
    const x = Math.max(0, Math.min(rect.width, rawX));
    const y = Math.max(0, Math.min(rect.height, rawY));
    const radius = Math.ceil(Math.hypot(
        Math.max(x, rect.width - x),
        Math.max(y, rect.height - y)
    ) * 1.22 + 36);
    return { x, y, radius };
}

function clearLiquidRevealEdge() {
    if (activeChatRevealEdgeAnimation) {
        activeChatRevealEdgeAnimation.onfinish = null;
        activeChatRevealEdgeAnimation.cancel();
    }
    activeChatRevealEdgeAnimation = null;
    activeChatRevealEdge?.remove();
    activeChatRevealEdge = null;
}

function cancelChatRevealAnimation() {
    if (activeChatRevealAnimation) {
        activeChatRevealAnimation.onfinish = null;
        activeChatRevealAnimation.cancel();
        activeChatRevealAnimation = null;
    }
    clearLiquidRevealEdge();
}

function clearChatRevealStyles(screen) {
    screen.style.removeProperty('clip-path');
    screen.style.removeProperty('border-radius');
    screen.style.removeProperty('transition');
    screen.style.removeProperty('transform');
}

function animateLiquidRevealEdge(screen, x, y, radius, reverse = false) {
    if (typeof screen.animate !== 'function') return null;

    const edge = document.createElement('div');
    edge.className = 'ice-glass-reveal-edge';
    edge.setAttribute('aria-hidden', 'true');
    screen.appendChild(edge);
    activeChatRevealEdge = edge;

    const diameter = radius * 2;
    // Keep the glass rim at its final size and animate only transform/opacity.
    // Animating left/top/width/height forces layout on every frame and stutters
    // badly in mobile emulation and on lower-powered phones.
    edge.style.left = (x - radius) + 'px';
    edge.style.top = (y - radius) + 'px';
    edge.style.width = diameter + 'px';
    edge.style.height = diameter + 'px';
    const start = reverse
        ? { opacity: .82, transform: 'rotate(72deg) scale(1)' }
        : { opacity: .96, transform: 'rotate(0deg) scale(0)' };
    const finish = reverse
        ? { opacity: 0, transform: 'rotate(0deg) scale(0)' }
        : { opacity: 0, transform: 'rotate(72deg) scale(1)' };

    const animation = edge.animate([start, finish], {
        duration: reverse ? 480 : 520,
        easing: reverse ? 'cubic-bezier(.4, 0, .2, 1)' : 'cubic-bezier(.22, 1, .36, 1)',
        fill: 'forwards'
    });
    activeChatRevealEdgeAnimation = animation;
    return animation;
}

function moveToChatOnMobile() {
    const mobilePortrait = window.innerWidth <= 768
        && window.matchMedia('(orientation:portrait)').matches;
    if (!mobilePortrait) return;

    const sidebar = document.getElementById('sidebar');
    const screen = document.getElementById('chatScreen');
    if (!screen) return;

    chatCloseSequence++;
    cancelChatRevealAnimation();
    screen.classList.remove('ice-chat-closing', 'ice-chat-opening');
    screen.style.removeProperty('clip-path');
    screen.style.removeProperty('border-radius');
    screen.style.removeProperty('filter');
    screen.style.setProperty('transition', 'none', 'important');
    screen.style.setProperty('transform', 'none', 'important');
    screen.classList.add('show-on-mobile');
    sidebar?.classList.add('hide-on-mobile');
    lastChatLaunchOrigin = null;

    // Lightweight native-compositor transition: opacity + a short horizontal shift.
    // No clip-path, blur, scaling, canvas or per-frame geometry calculations.
    if (typeof screen.animate === 'function'
        && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        const animation = screen.animate([
            { opacity: 0.88, transform: 'translate3d(14px, 0, 0)' },
            { opacity: 1, transform: 'translate3d(0, 0, 0)' }
        ], {
            duration: 210,
            easing: 'cubic-bezier(.2, .75, .25, 1)',
            fill: 'both'
        });
        activeChatRevealAnimation = animation;
        animation.onfinish = () => {
            if (activeChatRevealAnimation !== animation) return;
            activeChatRevealAnimation = null;
            animation.cancel();
            screen.style.removeProperty('transform');
            screen.style.removeProperty('opacity');
            screen.style.removeProperty('transition');
        };
    } else {
        screen.style.removeProperty('transform');
        screen.style.removeProperty('opacity');
        screen.style.removeProperty('transition');
    }
}

export function closeChat() {
    const mobilePortrait = window.innerWidth <= 768
        && window.matchMedia('(orientation:portrait)').matches;
    const screen = document.getElementById('chatScreen');
    let closeSequence = 0;

    if (mobilePortrait) {
        document.getElementById('sidebar')?.classList.remove('hide-on-mobile');
        if (screen) {
            closeSequence = ++chatCloseSequence;
            cancelChatRevealAnimation();

            const finishClose = () => {
                if (closeSequence !== chatCloseSequence) return;
                screen.classList.remove('show-on-mobile', 'ice-chat-opening', 'ice-chat-closing');
                screen.style.removeProperty('clip-path');
                screen.style.removeProperty('border-radius');
                screen.style.removeProperty('transform');
                screen.style.removeProperty('opacity');
                screen.style.removeProperty('filter');
                screen.style.removeProperty('transition');
                screen.style.removeProperty('--ice-origin-x');
                screen.style.removeProperty('--ice-origin-y');
            };

            if (screen.classList.contains('show-on-mobile')
                && typeof screen.animate === 'function'
                && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
                const animation = screen.animate([
                    { opacity: 1, transform: 'translate3d(0, 0, 0)' },
                    { opacity: 0.9, transform: 'translate3d(10px, 0, 0)' }
                ], {
                    duration: 160,
                    easing: 'cubic-bezier(.4, 0, .8, .2)',
                    fill: 'both'
                });
                activeChatRevealAnimation = animation;
                animation.onfinish = () => {
                    if (activeChatRevealAnimation !== animation) return;
                    activeChatRevealAnimation = null;
                    animation.cancel();
                    finishClose();
                };
            } else {
                finishClose();
            }
        }
    }

    closeCurrentSubscriptions();
    uiState.currentChat = null;
    uiState.currentGroup = null;
    uiState.currentChannel = null;
    uiState.currentChatId = null;
    uiState.sedaSessionReady = false;
    uiState.currentChatKey = null;
    uiState.replyTo = null;

    const resetChatView = () => {
        if (mobilePortrait && closeSequence !== chatCloseSequence) return;
        const inputArea = document.getElementById('chatInputArea');
        if (inputArea) inputArea.style.display = 'none';
        ['clearChatBtn', 'deleteChatBtn'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.style.display = 'none';
        });
        const messagesArea = document.getElementById('messagesArea');
        revokeMessageObjectUrls(messagesArea);
        if (messagesArea) messagesArea.innerHTML = '<div class="empty-state">Выберите чат</div>';
    };
    if (mobilePortrait) setTimeout(resetChatView, 190);
    else resetChatView();
}

function closeCurrentSubscriptions() {
    if (uiState.messagesUnsub) { try { uiState.messagesUnsub(); } catch {} uiState.messagesUnsub = null; }
    if (uiState.chatMetaUnsub) { try { uiState.chatMetaUnsub(); } catch {} uiState.chatMetaUnsub = null; }
    const area = document.getElementById('messagesArea');
    const host = area?.parentElement;
    const recoveryBanner = host
        ? Array.from(host.children).find(child => child.classList?.contains('seda-recovery-banner'))
        : null;
    recoveryBanner?.remove();
}

// Полная отписка используется только при выходе/смене аккаунта, не при переключении чатов.
export function closeAllSubscriptions() {
    closeCurrentSubscriptions();
    if (uiState.sedaHandshakeUnsub) {
        try { uiState.sedaHandshakeUnsub(); } catch {}
        uiState.sedaHandshakeUnsub = null;
    }
    uiState.processedHandshakes.clear();
    stopSedaHandshakeWatchers();
}

async function markChatRead(chat) {
    if (!chat) return;
    let chats = ensureArray(authState.userData?.chats);
    let idx = chats.findIndex(c => c.uid === chat.uid && !c.isGroup);
    if (idx === -1) return;
    if (!chats[idx].unread) return;
    const updated = [...chats];
    updated[idx] = { ...updated[idx], unread: false };
    try {
        await updateDoc(doc(db, 'users', authState.user.uid), { chats: updated });
        authState.userData.chats = updated;
        loadChats();
    } catch {}
}

let messageLoadVersion = 0;
let chatSelectionSequence = 0;

/**
 * Releases Firestore listeners and invalidates in-flight message rendering.
 * Call this when leaving a chat session or signing out.
 */
let directChatListUnsubscribe = null;
let directChatListUid = null;
let directChatListRefreshTimer = null;

// Live profile projections keep every existing chat/contact up to date.
const peerProfileUnsubscribers = new Map();
let peerProfileSubscriptionUid = null;
let peerProfileRefreshTimer = null;

function normalizePeerPublicProfile(source = {}) {
    const profile = source && typeof source === 'object' ? source : {};
    const normalized = { ...profile };
    const firstNonEmpty = (...values) => {
        for (const value of values) {
            const text = String(value ?? '').trim();
            if (text) return text;
        }
        return '';
    };
    const has = (...keys) => keys.some(key => Object.prototype.hasOwnProperty.call(profile, key));

    // Do not use ?? here: an empty firstName/lastName field must not hide a
    // populated legacy alias such as first_name or surname.
    if (has('firstName', 'first_name', 'givenName', 'given_name', 'nameFirst')) {
        normalized.firstName = firstNonEmpty(profile.firstName, profile.first_name, profile.givenName, profile.given_name, profile.nameFirst);
    }
    if (has('lastName', 'last_name', 'surname', 'familyName', 'family_name')) {
        normalized.lastName = firstNonEmpty(profile.lastName, profile.last_name, profile.surname, profile.familyName, profile.family_name);
    }
    if (has('nickname', 'username')) {
        normalized.nickname = firstNonEmpty(profile.nickname, profile.username);
    }
    if (has('avatar', 'photoURL', 'photoUrl', 'photo')) {
        normalized.avatar = profile.avatar || profile.photoURL || profile.photoUrl || profile.photo || null;
    }
    const fullName = [normalized.firstName, normalized.lastName].filter(Boolean).join(' ');
    if (fullName || has('displayName', 'fullName', 'fio', 'name')) {
        normalized.displayName = fullName || firstNonEmpty(profile.displayName, profile.fullName, profile.fio, profile.name);
    }
    return normalized;
}
function peerDisplayName(source) {
    const profile = normalizePeerPublicProfile(source);
    const fullName = [profile.firstName, profile.lastName].map(value => String(value || '').trim()).filter(Boolean).join(' ');
    return fullName || profile.displayName || profile.nickname || profile.globalId || 'Пользователь';
}
function peerUsername(source) {
    const profile = normalizePeerPublicProfile(source);
    const username = String(profile.nickname || '').trim().replace(/^@+/, '');
    return username ? '@' + username : '';
}

function applyPeerPublicProfile(peerUid, publicProfile, ownerUid) {
    if (authState.user?.uid !== ownerUid || !authState.userData) return;
    const normalizedProfile = normalizePeerPublicProfile(publicProfile);
    const fields = {};
    for (const key of ['globalId', 'nickname', 'firstName', 'lastName', 'displayName', 'avatar', 'mood']) {
        if (Object.prototype.hasOwnProperty.call(normalizedProfile, key)) fields[key] = normalizedProfile[key];
    }
    const mergePeer = item => item?.uid === peerUid ? { ...item, ...fields } : item;
    const contacts = ensureArray(authState.userData.contacts).map(mergePeer);
    const chats = ensureArray(authState.userData.chats).map(mergePeer);
    authState.userData = { ...authState.userData, contacts, chats };

    if (uiState.currentChat?.uid === peerUid) {
        uiState.currentChat = { ...uiState.currentChat, ...fields };
        renderChatHeader();
    }

    const contactModal = document.getElementById('contactCardModal');
    if (contactModal?.dataset.contactUid === peerUid && contactModal.classList.contains('active')) {
        const updated = contacts.find(item => item.uid === peerUid) ||
            chats.find(item => item.uid === peerUid) || { uid: peerUid, ...fields };
        showContactCard(updated, false);
    }

    DB.Lists.setChats(ownerUid, chats).catch(() => {});
    DB.Lists.setContacts(ownerUid, contacts).catch(() => {});
    if (peerProfileRefreshTimer) clearTimeout(peerProfileRefreshTimer);
    peerProfileRefreshTimer = setTimeout(() => {
        peerProfileRefreshTimer = null;
        if (authState.user?.uid !== ownerUid) return;
        loadChats(false).catch(error => console.warn('[Peer profile] Chat refresh failed:', error?.code || error));
        loadContacts().catch(error => console.warn('[Peer profile] Contact refresh failed:', error?.code || error));
    }, 100);
}

export function subscribePeerProfileUpdates() {
    const ownerUid = authState.user?.uid;
    if (!ownerUid || !authState.userData) return;
    if (peerProfileSubscriptionUid && peerProfileSubscriptionUid !== ownerUid) {
        for (const unsubscribe of peerProfileUnsubscribers.values()) {
            try { unsubscribe(); } catch {}
        }
        peerProfileUnsubscribers.clear();
    }
    peerProfileSubscriptionUid = ownerUid;

    const peerUids = new Set();
    for (const item of [...ensureArray(authState.userData.contacts), ...ensureArray(authState.userData.chats)]) {
        const peerUid = typeof item === 'string' ? item : item?.uid;
        if (typeof peerUid === 'string' && peerUid && peerUid !== ownerUid) peerUids.add(peerUid);
    }

    for (const [peerUid, unsubscribe] of peerProfileUnsubscribers) {
        if (peerUids.has(peerUid)) continue;
        try { unsubscribe(); } catch {}
        peerProfileUnsubscribers.delete(peerUid);
    }

    for (const peerUid of peerUids) {
        if (peerProfileUnsubscribers.has(peerUid)) continue;
        const unsubscribe = onSnapshot(doc(db, 'public_profiles', peerUid), snapshot => {
            if (authState.user?.uid !== ownerUid || !snapshot.exists()) return;
            applyPeerPublicProfile(peerUid, snapshot.data() || {}, ownerUid);
        }, error => console.warn('[Peer profile] Listener failed:', peerUid, error?.code || error));
        peerProfileUnsubscribers.set(peerUid, unsubscribe);
    }
}

const directThreadSignatures = new Map();
let incomingIslandSequence = 0;
let incomingIslandTimer = null;

function threadMessageSignature(data) {
    const stamp = data?.lastMessageTime;
    const millis = typeof stamp?.toMillis === 'function' ? stamp.toMillis()
        : (typeof stamp?.seconds === 'number' ? stamp.seconds * 1000 : Number(stamp) || 0);
    return [data?.lastMessageSenderId || '', millis, String(data?.lastMessage || '')].join('|');
}

async function showIncomingMessageIsland(threadId, threadData, uid) {
    const participants = Array.isArray(threadData?.participants) ? threadData.participants : [];
    const peerUid = participants.find(value => typeof value === 'string' && value !== uid);
    if (!peerUid || uiState.currentChatId === threadId || document.visibilityState !== 'visible') return;

    const sequence = ++incomingIslandSequence;
    let contact = ensureArray(authState.userData?.chats).find(item => item.uid === peerUid && !item.isGroup) || null;
    if (!contact) {
        try {
            const profile = await getDoc(doc(db, 'public_profiles', peerUid));
            if (profile.exists()) contact = { uid: peerUid, ...normalizePeerPublicProfile(profile.data()), isGroup: false };
        } catch (error) {
            console.debug('[Incoming island] Contact profile unavailable:', error?.code || '');
        }
    }
    if (sequence !== incomingIslandSequence || uiState.currentChatId === threadId) return;

    contact = contact || { uid: peerUid, nickname: 'Новый контакт', isGroup: false };
    let island = document.getElementById('iceIncomingIsland');
    if (!island) {
        island = document.createElement('button');
        island.id = 'iceIncomingIsland';
        island.className = 'ice-incoming-island';
        island.type = 'button';
        island.setAttribute('aria-label', 'Открыть входящее сообщение');
        document.body.appendChild(island);
    }
    island.replaceChildren();

    const avatar = document.createElement('span');
    avatar.className = 'ice-incoming-avatar';
    if (contact.avatar) {
        const image = document.createElement('img');
        image.src = contact.avatar;
        image.alt = '';
        avatar.appendChild(image);
    } else {
        avatar.textContent = (contact.nickname || contact.globalId || '👤').charAt(0).toUpperCase();
    }

    const copy = document.createElement('span');
    copy.className = 'ice-incoming-copy';
    const name = document.createElement('strong');
    name.textContent = contact.nickname || (contact.globalId ? '@' + contact.globalId : 'Пользователь');
    const preview = document.createElement('span');
    preview.textContent = String(threadData.lastMessage || 'Новое сообщение').slice(0, 110);
    copy.append(name, preview);

    const mark = document.createElement('span');
    mark.className = 'ice-incoming-mark';
    mark.textContent = '●';
    island.append(avatar, copy, mark);
    island.dataset.threadId = threadId;
    island.onclick = async () => {
        const selectedThreadId = island.dataset.threadId;
        if (selectedThreadId !== threadId) return;
        setChatLaunchOriginFromElement(island);
        island.classList.add('is-leaving');
        const chat = {
            uid: peerUid,
            threadId,
            globalId: contact.globalId || '',
            nickname: contact.nickname || '',
            firstName: contact.firstName || '',
            lastName: contact.lastName || '',
            displayName: contact.displayName || '',
            email: contact.email || '',
            avatar: contact.avatar || null,
            mood: contact.mood || null,
            isGroup: false
        };
        if (incomingIslandTimer) clearTimeout(incomingIslandTimer);
        island.remove();
        await selectChat(chat);
    };

    island.classList.remove('is-leaving', 'is-visible');
    void island.offsetWidth;
    requestAnimationFrame(() => island.classList.add('is-visible'));
    if (incomingIslandTimer) clearTimeout(incomingIslandTimer);
    incomingIslandTimer = setTimeout(() => {
        island.classList.remove('is-visible');
        setTimeout(() => island.remove(), 300);
    }, 6500);
}

export function subscribeDirectChatUpdates() {
    const uid = authState.user?.uid;
    if (!uid) return;
    if (directChatListUid === uid && typeof directChatListUnsubscribe === 'function') return;
    if (typeof directChatListUnsubscribe === 'function') {
        try { directChatListUnsubscribe(); } catch {}
    }
    directChatListUid = uid;
    const q = query(collection(db, 'messages'), where('kind', '==', 'direct'),
        where('participants', 'array-contains', uid), limit(100));
    directChatListUnsubscribe = onSnapshot(q, snapshot => {
        if (authState.user?.uid !== uid) return;
        snapshot.docChanges().forEach(change => {
            directChatSummaryCache.delete(change.doc.id);
            const data = change.doc.data();
            const nextSignature = threadMessageSignature(data);
            const previousSignature = directThreadSignatures.get(change.doc.id);
            directThreadSignatures.set(change.doc.id, nextSignature);

            // Added documents seed the baseline; only a later remote modification
            // from the other participant can raise the in-app island.
            if (change.type === 'modified' &&
                previousSignature !== undefined &&
                previousSignature !== nextSignature &&
                data.lastMessageSenderId &&
                data.lastMessageSenderId !== uid &&
                data.lastMessageTime &&
                String(data.lastMessage || '').trim()) {
                showIncomingMessageIsland(change.doc.id, data, uid)
                    .catch(error => console.warn('[Incoming island]', error?.code || error));
            }
        });
        // Keep participant-only document listeners ready for delayed legacy SEDA handshakes.
        directThreadIndexCache.set(uid, {
            rows: snapshot.docs.map(thread => ({ id: thread.id, data: thread.data() })),
            checkedAt: Date.now()
        });
        snapshot.docs.forEach(thread => watchSedaPeerHandshake(thread.id));
        // Firestore can emit several metadata snapshots close together. Debounce
        // the expensive list reconciliation; changed thread timestamps invalidate
        // only the affected per-chat summary cache entries.
        if (directChatListRefreshTimer) clearTimeout(directChatListRefreshTimer);
        directChatListRefreshTimer = setTimeout(() => {
            directChatListRefreshTimer = null;
            loadChats(false).catch(error => console.warn('[Chat list listener]', error?.code || error));
        }, 350);
    }, error => console.warn('[Chat list listener] Subscription failed:', error?.code || error));
}

export function cleanupChatSubscriptions() {
    messageLoadVersion++;
    if (directChatListRefreshTimer) {
        clearTimeout(directChatListRefreshTimer);
        directChatListRefreshTimer = null;
    }
    if (typeof directChatListUnsubscribe === 'function') {
        try { directChatListUnsubscribe(); } catch {}
    }
    directChatListUnsubscribe = null;
    directChatListUid = null;
    for (const unsubscribe of peerProfileUnsubscribers.values()) {
        try { unsubscribe(); } catch {}
    }
    peerProfileUnsubscribers.clear();
    peerProfileSubscriptionUid = null;
    if (peerProfileRefreshTimer) clearTimeout(peerProfileRefreshTimer);
    peerProfileRefreshTimer = null;
    directThreadIndexCache.clear();
    directThreadSignatures.clear();
    directChatSummaryCache.clear();
    incomingIslandSequence++;
    if (incomingIslandTimer) clearTimeout(incomingIslandTimer);
    document.getElementById('iceIncomingIsland')?.remove();
    chatVisibilityMarkerCache.clear();
    stopSedaHandshakeWatchers();
    for (const key of ['messagesUnsub', 'chatMetaUnsub', 'sedaHandshakeUnsub']) {
        const unsubscribe = uiState[key];
        if (typeof unsubscribe === 'function') {
            try { unsubscribe(); } catch (error) {
                console.warn(`[Chat cleanup] Не удалось закрыть подписку ${key}:`, error);
            }
        }
        uiState[key] = null;
    }
    if (uiState.typingTimeout) {
        clearTimeout(uiState.typingTimeout);
        uiState.typingTimeout = null;
    }
}


function cachedTimestampToFirestore(value) {
    if (!value) return null;
    if (typeof value.toMillis === 'function') return value;
    if (typeof value.toDate === 'function') return Timestamp.fromDate(value.toDate());
    if (value instanceof Date) return Timestamp.fromDate(value);
    if (typeof value === 'number' && Number.isFinite(value)) return Timestamp.fromMillis(value);
    if (typeof value.seconds === 'number') {
        return new Timestamp(value.seconds, Number(value.nanoseconds || 0));
    }
    return null;
}

function messageTimestampMillis(message) {
    const value = message?.timestamp;
    if (typeof value?.toMillis === 'function') return value.toMillis();
    if (typeof value?.seconds === 'number') return value.seconds * 1000 + Number(value.nanoseconds || 0) / 1e6;
    if (value instanceof Date) return value.getTime();
    if (typeof value === 'number') return value;
    return 0;
}

async function getHistoryClearedAt(chatId) {
    if (!authState.user?.uid || !chatId) return 0;
    let timer = null;
    try {
        // A stalled marker read must not leave the selected chat looking frozen.
        // On timeout we fail closed rather than risk showing locally cleared history.
        const snap = await Promise.race([
            getDoc(doc(db, 'chat_clears', authState.user.uid, 'items', chatId)),
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error('Тайм-аут проверки истории (7 секунд)')), 7000);
            })
        ]);
        if (!snap.exists()) return 0;
        const value = snap.data().clearedAt;
        if (value && typeof value.toMillis === 'function') return value.toMillis();
        if (value instanceof Date) return value.getTime();
        const n = Number(value);
        return Number.isFinite(n) ? n : 0;
    } catch (err) {
        console.warn('[History] Не удалось проверить отметку очистки:', err?.code || err?.message || err);
        return null;
    } finally {
        if (timer) clearTimeout(timer);
    }
}

async function markHistoryCleared(chatId) {
    await setDoc(doc(db, 'chat_clears', authState.user.uid, 'items', chatId), {
        clearedAt: serverTimestamp(),
        updatedAt: serverTimestamp()
    }, { merge: true });
}

export async function loadMessages() {
    if (uiState.messagesUnsub) {
        try { uiState.messagesUnsub(); } catch {}
        uiState.messagesUnsub = null;
    }

    const chatId = uiState.currentChatId;
    const loadVersion = ++messageLoadVersion;
    const area = document.getElementById('messagesArea');
    if (!chatId || !area) return;

    // Render IndexedDB history first; the remote clear-marker read must not block it.
    revokeMessageObjectUrls(area);
    area.innerHTML = '';
    const loading = null;
    let cachedMessages = [];
    let hasCache = false;
    let cachedResult;
    try { cachedResult = { value: await DB.getCachedMessages(chatId) }; }
    catch (error) { cachedResult = { error }; }
    if (loadVersion !== messageLoadVersion || uiState.currentChatId !== chatId) return;

    try {
        if (cachedResult.error) throw cachedResult.error;
        cachedMessages = Array.isArray(cachedResult.value) ? cachedResult.value : [];
        hasCache = cachedMessages.length > 0;
        if (hasCache) await renderMessagesSequentially(area, cachedMessages, loadVersion, chatId);
    } catch (err) {
        console.warn('[Messages] Локальный кэш недоступен:', err);
    }
    if (loadVersion !== messageLoadVersion || uiState.currentChatId !== chatId) return;

    // Fail closed if the per-user clear marker cannot be verified.
    const historyClearedAt = await getHistoryClearedAt(chatId);
    if (loadVersion !== messageLoadVersion || uiState.currentChatId !== chatId) return;
    if (historyClearedAt === null) {
        revokeMessageObjectUrls(area);
        area.innerHTML = '<div class="empty-state">Не удалось проверить состояние истории. Старые сообщения скрыты до восстановления доступа.</div>';
        showToast('Не удалось проверить отметку очистки истории. Старые сообщения не показаны.', 'error', 5000);
        return;
    }
    const safeCachedMessages = cachedMessages.filter(message =>
        messageTimestampMillis(message) > historyClearedAt &&
        !(Array.isArray(message.hiddenFor) && message.hiddenFor.includes(authState.user.uid))
    );
    if (safeCachedMessages.length !== cachedMessages.length) {
        cachedMessages = safeCachedMessages;
        await renderMessagesSequentially(area, cachedMessages, loadVersion, chatId);
    } else cachedMessages = safeCachedMessages;
    hasCache = cachedMessages.length > 0;

    const mRef = collection(db, 'messages', chatId, 'msgs');
    const messagesQuery = query(mRef, orderBy('timestamp', 'desc'), limit(200));
    let firstSnapshot = true;

    uiState.messagesUnsub = onSnapshot(
        messagesQuery,
        { includeMetadataChanges: true },
        async (snap) => {
            if (loadVersion !== messageLoadVersion || uiState.currentChatId !== chatId) return;
            let incoming = [];
            snap.forEach(d => incoming.push({ id: d.id, ...d.data({ serverTimestamps: 'estimate' }), pending: d.metadata.hasPendingWrites }));
            incoming.reverse();
            incoming = incoming.filter(message => messageTimestampMillis(message) > historyClearedAt &&
                !(Array.isArray(message.hiddenFor) && message.hiddenFor.includes(authState.user.uid)));

            const snapshotIds = new Set(incoming.map(message => message.id));
            const locallyQueued = cachedMessages.filter(message =>
                message?.pending === true &&
                messageTimestampMillis(message) > historyClearedAt &&
                !snapshotIds.has(message.id)
            );
            const msgs = [...incoming, ...locallyQueued].sort(
                (a, b) => messageTimestampMillis(a) - messageTimestampMillis(b)
            );

            const currentIds = Array.from(area.querySelectorAll('.message-bubble')).map(el => el.dataset.id);
            const nextIds = msgs.map(m => m.id);
            const sameMessages = currentIds.length === nextIds.length &&
                currentIds.every((id, i) => id === nextIds[i]);

            if (!sameMessages) {
                await renderMessagesSequentially(area, msgs, loadVersion, chatId);
            } else if (!(await updateRenderedMessages(area, cachedMessages, msgs, loadVersion, chatId))) {
                return;
            }

            cachedMessages = msgs;
            if (firstSnapshot) {
                firstSnapshot = false;
                hasCache = hasCache || msgs.length > 0;
                removeOperationIndicator(loading);
                if (!msgs.length && !area.querySelector('.message-bubble')) {
                    area.innerHTML = '<div class="empty-state">Нет сообщений. Напишите первое!</div>';
                }
            }

            try {
                await DB.setCachedMessages(chatId, msgs);
            } catch (err) {
                console.warn('[Messages] Не удалось обновить локальный кэш:', err);
            }
            if (loadVersion === messageLoadVersion && uiState.currentChatId === chatId) {
                markIncomingRead(msgs, chatId);
            }
        },
        (err) => {
            if (loadVersion !== messageLoadVersion || uiState.currentChatId !== chatId) return;
            console.error('[onSnapshot] Ошибка:', err);
            uiState.messagesUnsub = null;
            removeOperationIndicator(loading);
            showToast('Не удалось загрузить сообщения. Проверьте соединение или доступ.', 'error', 4000);
            if (!area.querySelector('.message-bubble')) {
                area.innerHTML = '<div class="empty-state">Не удалось загрузить сообщения</div>';
            }
        }
    );
}

async function markIncomingRead(msgs, chatId) {
    if (!authState.user?.uid || !chatId) return;
    try {
        const batch = writeBatch(db);
        let updated = 0;
        for (const m of msgs) {
            if (m.senderId !== authState.user.uid && m.read !== true) {
                batch.update(doc(db, 'messages', chatId, 'msgs', m.id), {
                    read: true, readAt: Date.now()
                });
                updated++;
            }
        }
        if (updated > 0) {
            await batch.commit();
            // The cached unread summary is now stale; refresh it once after the
            // read batch succeeds instead of allowing repeated list paints to re-read it.
            directChatSummaryCache.delete(chatId);
            if (typeof loadChats === 'function') await loadChats(false);
        }
    } catch (err) {
        console.warn('[Messages] Не удалось отметить сообщения прочитанными:', err);
    }
}

async function renderSedaControlMessage(msg, control) {
    const isSent = msg.senderId === authState.user?.uid;
    const div = document.createElement('div');
    div.className = 'message-bubble seda-recovery-event ' + (isSent ? 'message-sent' : 'message-received');
    div.id = `msg-${msg.id}`;
    div.dataset.id = msg.id;

    const title = document.createElement('strong');
    const description = document.createElement('div');
    description.className = 'seda-recovery-event-description';
    div.appendChild(title);
    div.appendChild(description);

    const addAction = (label, callback) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'seda-recovery-event-action';
        button.textContent = label;
        button.addEventListener('click', async () => {
            button.disabled = true;
            const oldLabel = button.textContent;
            button.textContent = 'Выполняется…';
            try {
                const result = await callback();
                if (result === false) {
                    button.disabled = false;
                    button.textContent = oldLabel;
                } else {
                    button.textContent = 'Готово';
                }
            } catch (error) {
                button.disabled = false;
                button.textContent = oldLabel;
                showToast(error?.message || 'Не удалось выполнить действие.', 'error', 5000);
            }
        });
        div.appendChild(button);
    };

    if (control.kind === 'request') {
        const request = control.payload;
        if (request?.targetUid === authState.user?.uid && request.requesterUid === msg.senderId &&
            Number(request.expiresAt) > Date.now()) {
            title.textContent = 'Запрос на восстановление чата';
            description.textContent = 'Собеседник потерял ключи на своём устройстве. Ваше устройство может безопасно передать ему доступные ключи этой переписки.';
            addAction('Передать ключи', () => respondToSedaRecoveryRequest(msg, request));
        } else if (isSent && request?.requesterUid === authState.user?.uid &&
            request.targetUid === uiState.currentChat?.uid &&
            Number(request.expiresAt) <= Date.now()) {
            title.textContent = 'Не удалось восстановить старую историю';
            description.textContent = 'Собеседник не ответил в течение 15 минут. Можно попробовать ещё раз позже или начать новую защищённую переписку.';
            addAction('Создать новый чат', createNewDirectThreadFromRecovery);
        } else {
            title.textContent = 'Запрос на восстановление ключей';
            description.textContent = isSent
                ? 'Запрос отправлен собеседнику. Когда он откроет чат, ему будет предложено передать доступные ключи.'
                : 'Запрос на восстановление больше не активен.';
        }
    } else if (control.kind === 'response') {
        const response = control.payload;
        if (response?.targetUid === authState.user?.uid &&
            response.senderUid === msg.senderId &&
            msg.senderId === uiState.currentChat?.uid &&
            response.status === 'available') {
            title.textContent = 'Получена защищённая передача ключей';
            description.textContent = 'Проверяем контекст и восстанавливаем ключи для этого устройства…';
            applySedaRecoveryResponse(uiState.currentChatId, response, msg.id).then(ok => {
                if (!ok) {
                    description.textContent = 'Не удалось применить переданные ключи. Проверьте, что открыта исходная переписка.';
                } else {
                    description.textContent = 'Ключи восстановлены. История обновляется.';
                }
            });
        } else if (response?.targetUid === authState.user?.uid &&
            response.senderUid === msg.senderId &&
            msg.senderId === uiState.currentChat?.uid &&
            response.status === 'unavailable') {
            title.textContent = 'Ключи не найдены';
            description.textContent = 'На устройстве собеседника тоже не осталось ключей этой истории. Старые сообщения восстановить не получится, но можно начать новую защищённую переписку.';
            addAction('Создать новый чат', createNewDirectThreadFromRecovery);
        } else {
            title.textContent = response?.status === 'available' ? 'Ключи переданы' : 'Ключи не найдены';
            description.textContent = response?.status === 'available'
                ? 'Защищённая передача ключей отправлена на другое устройство.'
                : 'На устройстве собеседника не осталось ключей этой истории.';
        }
    } else if (control.kind === 'new-chat') {
        const invitation = control.payload;
        if (invitation?.invitedUid === authState.user?.uid && invitation.inviterUid === uiState.currentChat?.uid) {
            title.textContent = 'Создан новый защищённый чат';
            description.textContent = 'Старая история останется в предыдущей переписке. Перейдите в новый чат, чтобы продолжить общение с новой историей шифрования.';
            addAction('Открыть новый чат', () => acceptNewDirectChatInvite(invitation));
        } else {
            title.textContent = 'Приглашение в новый чат';
            description.textContent = isSent
                ? 'Новое защищённое пространство создано. Собеседник сможет открыть его из этого сообщения.'
                : 'Создан новый чат.';
        }
    }

    const time = document.createElement('div');
    time.className = 'message-time';
    const stamp = msg.timestamp;
    const messageDate = typeof stamp?.toDate === 'function'
        ? stamp.toDate()
        : (typeof stamp?.seconds === 'number'
            ? new Date(stamp.seconds * 1000 + Number(stamp.nanoseconds || 0) / 1e6)
            : (stamp ? new Date(stamp) : null));
    time.textContent = formatTime(messageDate);
    div.appendChild(time);
    div.__icebergMessage = msg;
    return div;
}

async function renderMessage(msg) {
    const control = parseSedaControlMessage(msg.text);
    if (control) return await renderSedaControlMessage(msg, control);

    const isSent = msg.senderId === authState.user.uid;
    const div = document.createElement('div');
    div.className = `message-bubble ${isSent ? 'message-sent' : 'message-received'}`;
    div.id = `msg-${msg.id}`;
    div.dataset.id = msg.id;
    if (msg.pending) div.classList.add('sending');

    let displayText = msg.deleted ? '🗑 Удалено' : (msg.text || '');
    // Normalize transport whitespace/BOM before checking SEDA markers. Some older
    // cached records contain a leading line break, which must never expose ciphertext.
    const storedText = typeof msg.text === 'string'
        ? msg.text.replace(String.fromCharCode(0xFEFF), '').trimStart()
        : '';
    const offlinePayload = isOfflineTextPayload(storedText);
    const keyEnvelopePayload = isOfflineKeyEnvelope(storedText);
    const ultraPayload = isSedaUltraPayload(storedText);
    // The SEDA prefix is authoritative even when an older sender omitted the encrypted flag.
    const isEncrypted = !msg.deleted && (
        msg.encrypted === true || msg.mediaEncrypted === true ||
        msg.cryptoVersion === 'SEDA_OFFLINE_1' ||
        offlinePayload || keyEnvelopePayload || isOfflineKeyEnvelope(msg.keyEnvelope) || ultraPayload
    );
    let isDecrypted = false;
    let messageKey = null;

    if (!msg.deleted && (msg.cryptoVersion === 'SEDA_OFFLINE_1' || offlinePayload || keyEnvelopePayload || isOfflineKeyEnvelope(msg.keyEnvelope))) {
        try {
            const payload = offlinePayload ? storedText : msg.keyEnvelope;
            const opened = await decryptOfflineMessage(
                uiState.currentChatId, msg.id, payload, authState.user.uid
            );
            if (opened?.messageKey?.startsWith('SEDAKEY:')) {
                // A successfully opened key envelope is sufficient for media messages:
                // their plaintext is in the encrypted attachment, not in msg.text.
                messageKey = opened.messageKey;
                isDecrypted = true;
            }
            if (opened && opened.text !== null) {
                displayText = opened.text;
                isDecrypted = true;
            } else if (!opened && msg.type === 'text') {
                displayText = '[Сообщение недоступно на этом устройстве]';
            }
            div.classList.add('message-seda');
        } catch (error) {
            console.error('[SEDA offline decrypt]', error);
            displayText = msg.type === 'text' ? '[Не удалось открыть сообщение]' : '';
        }
    } else if (!msg.deleted && isEncrypted && msg.text) {
        if (ultraPayload) {
            const chatIdAtRender = uiState.currentChatId;
            const localKey = uiState.currentChatKey ||
                await DB.getChatKey(chatIdAtRender).catch(() => null);
            if (localKey?.startsWith('SEDAKEY:')) {
                const decrypted = await sedaUltraDecrypt(storedText, localKey);
                if (decrypted !== null) {
                    displayText = decrypted;
                    isDecrypted = true;
                    messageKey = localKey;
                    div.classList.add('message-seda');
                    if (uiState.currentChatId === chatIdAtRender) uiState.currentChatKey = localKey;
                } else {
                    displayText = '[Не удалось открыть сообщение]';
                }
            } else {
                displayText = '[Сообщение недоступно на этом устройстве]';
                div.classList.add('message-seda');
            }
        } else {
            displayText = '[Сообщение недоступно на этом устройстве]';
            div.classList.add('message-seda');
        }
    }

    // Last-resort rendering guard: never show SEDA transport envelopes as chat text,
    // even if a malformed legacy record bypassed one of the decrypt branches above.
    if (!msg.deleted && !isDecrypted &&
        (offlinePayload || keyEnvelopePayload || ultraPayload ||
         msg.cryptoVersion === 'SEDA_OFFLINE_1' || msg.cryptoVersion === 'SEDA_ULTRA_1')) {
        displayText = '[Сообщение недоступно на этом устройстве]';
        div.classList.add('message-seda');
    }

    let mediaSrc = null;
    let decryptedAttachment = null;
    const attachmentKey = messageKey || uiState.currentChatKey;
    if (!msg.deleted && msg.attachment?.transport === 'firestore-c2a-lite-v1' && attachmentKey) {
        try {
            const bytes = await readFirestoreAttachmentBytes(
                uiState.currentChatId, msg.id, msg.attachment
            );
            decryptedAttachment = await decryptSedaAttachment(bytes, msg.attachment, attachmentKey);
            mediaSrc = URL.createObjectURL(decryptedAttachment.blob);
            if (isEncrypted) isDecrypted = true;
        } catch (error) {
            console.error('[SEDA Attachments Lite] Не удалось собрать или расшифровать вложение:', error);
        }
    } else if (!msg.deleted && msg.attachment?.path && attachmentKey) {
        try {
            // Backward compatibility for old messages stored in Firebase Storage.
            const bytes = await getBytes(storageRef(storage, msg.attachment.path));
            decryptedAttachment = await decryptSedaAttachment(bytes, msg.attachment, attachmentKey);
            mediaSrc = URL.createObjectURL(decryptedAttachment.blob);
            if (isEncrypted) isDecrypted = true;
        } catch (error) {
            console.error('[SEDA legacy attachment]', error);
        }
    } else if (!msg.deleted && msg.media && !msg.mediaEncrypted) {
        mediaSrc = msg.media;
    }

    if (msg.replyTo) {
        const r = document.createElement('div');
        r.className = 'chat-msg-reply';
        r.textContent = '↩ Ответ на сообщение';
        r.onclick = () => scrollToMessage(msg.replyTo);
        div.appendChild(r);
    }

    if (!isSent && msg.senderName && (uiState.currentGroup || uiState.currentChannel)) {
        const sn = document.createElement('div');
        sn.style.cssText = 'font-size:10px;opacity:0.7;margin-bottom:3px;';
        sn.textContent = msg.senderName;
        div.appendChild(sn);
    }

    if (msg.type === 'sticker') {
        const s = document.createElement('div');
        s.className = 'chat-msg-sticker';
        s.textContent = displayText;
        div.appendChild(s);
    } else if (msg.type === 'photo' && mediaSrc) {
        const img = document.createElement('img');
        img.className = 'chat-msg-photo';
        img.src = mediaSrc;
        img.onclick = () => window.open(mediaSrc, '_blank');
        div.appendChild(img);
    } else if (msg.type === 'video' && mediaSrc) {
        const v = document.createElement('video');
        v.className = 'chat-msg-video';
        v.src = mediaSrc;
        v.controls = true;
        div.appendChild(v);
    } else if (msg.type === 'audio') {
        if (mediaSrc) {
            const player = document.createElement('div');
            player.className = 'chat-msg-audio-player';

            const audio = document.createElement('audio');
            audio.className = 'chat-msg-audio-source';
            audio.src = mediaSrc;
            audio.preload = 'metadata';

            const play = document.createElement('button');
            play.type = 'button';
            play.className = 'voice-player-play';
            play.textContent = '▶';
            play.setAttribute('aria-label', 'Воспроизвести голосовое');

            const current = document.createElement('span');
            current.className = 'voice-player-time current';
            current.textContent = '0:00';

            const progress = document.createElement('input');
            progress.type = 'range';
            progress.className = 'voice-player-progress';
            progress.min = '0';
            progress.max = '1000';
            progress.value = '0';
            progress.step = '1';
            progress.setAttribute('aria-label', 'Позиция воспроизведения');

            const duration = document.createElement('span');
            duration.className = 'voice-player-time duration';
            duration.textContent = '0:00';

            const mute = document.createElement('button');
            mute.type = 'button';
            mute.className = 'voice-player-mute';
            mute.textContent = '◖';
            mute.setAttribute('aria-label', 'Выключить звук');

            const formatAudioTime = value => {
                if (!Number.isFinite(value) || value < 0) return '0:00';
                const seconds = Math.floor(value);
                return Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
            };
            const syncAudioProgress = () => {
                const total = Number.isFinite(audio.duration) ? audio.duration : 0;
                current.textContent = formatAudioTime(audio.currentTime);
                duration.textContent = formatAudioTime(total);
                progress.value = total > 0 ? String(Math.round(audio.currentTime / total * 1000)) : '0';
            };

            play.addEventListener('click', async event => {
                event.stopPropagation();
                if (audio.paused) {
                    try {
                        await audio.play();
                    } catch (error) {
                        console.warn('[Voice] Не удалось воспроизвести аудио:', error);
                    }
                } else {
                    audio.pause();
                }
            });
            audio.addEventListener('play', () => {
                play.textContent = 'Ⅱ';
                play.setAttribute('aria-label', 'Приостановить голосовое');
                player.classList.add('is-playing');
            });
            audio.addEventListener('pause', () => {
                play.textContent = '▶';
                play.setAttribute('aria-label', 'Воспроизвести голосовое');
                player.classList.remove('is-playing');
            });
            audio.addEventListener('loadedmetadata', syncAudioProgress);
            audio.addEventListener('durationchange', syncAudioProgress);
            audio.addEventListener('timeupdate', syncAudioProgress);
            audio.addEventListener('ended', () => {
                audio.currentTime = 0;
                syncAudioProgress();
            });
            audio.addEventListener('error', () => {
                player.classList.add('has-error');
                play.disabled = true;
                play.textContent = '!';
                play.setAttribute('aria-label', 'Не удалось загрузить голосовое');
            });
            progress.addEventListener('input', () => {
                if (Number.isFinite(audio.duration) && audio.duration > 0) {
                    audio.currentTime = Number(progress.value) / 1000 * audio.duration;
                    syncAudioProgress();
                }
            });
            mute.addEventListener('click', event => {
                event.stopPropagation();
                audio.muted = !audio.muted;
                mute.textContent = audio.muted ? '×' : '◖';
                mute.setAttribute('aria-label', audio.muted ? 'Включить звук' : 'Выключить звук');
                player.classList.toggle('is-muted', audio.muted);
            });

            player.append(audio, play, current, progress, duration, mute);
            div.appendChild(player);
        } else {
            const pendingAudio = document.createElement('div');
            pendingAudio.className = 'chat-msg-audio-pending';
            const icon = document.createElement('span');
            icon.className = 'audio-pending-icon';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = msg.attachmentPending ? '◌' : '♫';
            const label = document.createElement('span');
            label.className = 'audio-pending-text';
            label.textContent = msg.attachmentPending
                ? 'Загрузка голосового…'
                : (msg.mediaEncrypted
                    ? 'Голосовое пока не удалось загрузить'
                    : 'Голосовое сообщение недоступно');
            pendingAudio.append(icon, label);
            if (!msg.attachmentPending) {
                const retry = document.createElement('button');
                retry.type = 'button';
                retry.className = 'audio-pending-retry';
                retry.setAttribute('aria-label', 'Повторить загрузку голосового');
                retry.title = 'Повторить загрузку';
                retry.textContent = '↻';
                retry.addEventListener('click', event => {
                    event.stopPropagation();
                    retry.disabled = true;
                    retry.textContent = '…';
                    loadMessages().catch(error => {
                        console.warn('[Voice] Повторная загрузка не удалась:', error);
                        retry.disabled = false;
                        retry.textContent = '↻';
                    });
                });
                pendingAudio.appendChild(retry);
            }
            div.appendChild(pendingAudio);
        }
    } else if (msg.type === 'file' && mediaSrc) {
        const link = document.createElement('a');
        link.className = 'chat-msg-file';
        link.href = mediaSrc;
        link.download = decryptedAttachment?.fileName || 'file';
        const icon = document.createElement('div');
        icon.className = 'file-icon';
        icon.textContent = '📄';
        const info = document.createElement('div');
        info.className = 'file-info';
        const n = document.createElement('div');
        n.className = 'file-name';
        n.textContent = decryptedAttachment?.fileName || 'Файл';
        const sz = document.createElement('div');
        sz.className = 'file-size';
        sz.textContent = formatBytes(decryptedAttachment?.size ?? msg.fileSize ?? 0);
        info.appendChild(n);
        info.appendChild(sz);
        link.appendChild(icon);
        link.appendChild(info);
        div.appendChild(link);
    } else {
        const t = document.createElement('div');
        t.className = 'message-text-content';
        t.textContent = msg.deleted ? '🗑 Удалено' :
            (msg.attachmentPending ? '⏳ Вложение загружается…' : (displayText || ''));
        div.appendChild(t);
    }


    const reactionNode = createMessageReactions(msg);
    if (reactionNode) div.appendChild(reactionNode);

    const time = document.createElement('div');
    time.className = 'message-time';
    const stamp = msg.timestamp;
    const messageDate = typeof stamp?.toDate === 'function'
        ? stamp.toDate()
        : (typeof stamp?.seconds === 'number'
            ? new Date(stamp.seconds * 1000 + Number(stamp.nanoseconds || 0) / 1e6)
            : (stamp ? new Date(stamp) : null));
    time.textContent = formatTime(messageDate);
    if (isSent) {
        const s = document.createElement('span');
        s.className = 'message-status';
        s.textContent = msg.pending ? '◷' : (msg.read ? '✓✓' : '✓');
        time.appendChild(document.createTextNode(' '));
        time.appendChild(s);
    }
    div.appendChild(time);
    if (!msg.deleted && isEncrypted && !isDecrypted) {
        div.dataset.sedaUnavailable = 'true';
    }
    div.__icebergMessage = msg;

    return div;}

function openSedaRecoverySettings() {
    const modal = document.getElementById('settingsModal');
    if (!modal?.classList.contains('active')) {
        document.getElementById('bottomSettingsBtn')?.click();
    }
    setTimeout(() => {
        const section = document.getElementById('sedaRecoverySection');
        section?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        section?.classList.add('seda-recovery-section-highlight');
        setTimeout(() => section?.classList.remove('seda-recovery-section-highlight'), 1400);
    }, 180);
}

function updateSedaRecoveryBanner(area, chatId) {
    if (!area || uiState.currentChatId !== chatId) return;
    const host = area.parentElement || area;
    let banner = Array.from(host.children).find(child => child.classList?.contains('seda-recovery-banner')) || null;
    const hasUnavailableMessages = !!area.querySelector('.message-bubble[data-seda-unavailable="true"]');
    const isDirectChat = !!uiState.currentChat?.uid && !uiState.currentGroup && !uiState.currentChannel;

    if (!hasUnavailableMessages || !isDirectChat) {
        banner?.remove();
        return;
    }

    if (!banner) {
        banner = document.createElement('div');
        banner.className = 'seda-recovery-banner';

        const title = document.createElement('strong');
        title.textContent = 'Не хватает ключей для расшифровки';

        const description = document.createElement('p');
        description.textContent = 'Выберите способ восстановления. QR KEY постоянный — его не нужно создавать заново.';

        const actions = document.createElement('div');
        actions.className = 'seda-recovery-banner-actions';

        const peerButton = document.createElement('button');
        peerButton.type = 'button';
        peerButton.className = 'seda-recovery-banner-action';
        peerButton.textContent = 'Через собеседника';
        peerButton.addEventListener('click', async () => {
            peerButton.disabled = true;
            peerButton.textContent = 'Отправляем запрос…';
            const sent = await requestSedaChatRecovery(chatId);
            peerButton.disabled = false;
            peerButton.textContent = sent ? 'Запрос отправлен' : 'Повторить запрос';
        });

        const qrButton = document.createElement('button');
        qrButton.type = 'button';
        qrButton.className = 'seda-recovery-banner-action';
        qrButton.textContent = 'По QR KEY';
        qrButton.addEventListener('click', openSedaRecoverySettings);

        const newChatButton = document.createElement('button');
        newChatButton.type = 'button';
        newChatButton.className = 'seda-recovery-banner-action seda-recovery-new-chat-action';
        newChatButton.textContent = 'Создать новый чат';
        newChatButton.addEventListener('click', async () => {
            newChatButton.disabled = true;
            const oldLabel = newChatButton.textContent;
            newChatButton.textContent = 'Создаём чат…';
            const created = await createNewDirectThreadFromRecovery();
            newChatButton.disabled = false;
            newChatButton.textContent = created ? 'Новый чат создан' : oldLabel;
        });

        actions.append(peerButton, qrButton, newChatButton);
        banner.append(title, description, actions);
    }
    host.insertBefore(banner, area);
}

function getConversationRecipientUids(context) {
    const uid = authState.user?.uid;
    if (!uid || !context) return [];

    if (context.currentChat?.uid) return [context.currentChat.uid];

    const result = new Set();
    const collect = value => {
        const candidates = Array.isArray(value) ? value : [];
        for (const item of candidates) {
            const memberUid = typeof item === 'string' ? item : item?.uid;
            if (typeof memberUid === 'string' && memberUid && memberUid !== uid) {
                result.add(memberUid);
            }
        }
    };

    const group = context.currentGroup;
    if (group) {
        collect(group.memberIds);
        collect(group.members);
        collect(group.adminIds);
        if (group.createdBy && group.createdBy !== uid) result.add(group.createdBy);
    }

    const channel = context.currentChannel;
    if (channel) {
        collect(channel.memberIds);
        collect(channel.members);
        collect(channel.admins);
        if (channel.createdBy && channel.createdBy !== uid) result.add(channel.createdBy);
    }

    return [...result];
}

function isEncryptedConversation(context) {
    return !!(context?.currentChat || context?.currentGroup || context?.currentChannel);
}

export async function sendMessage() {
    const input = document.getElementById('messageInput');
    if (!(input instanceof HTMLTextAreaElement)) return;

    const originalText = input.value.trim();
    const chatIdAtSend = uiState.currentChatId;
    const editingMessageId = uiState.editingMessage;
    const replyToAtSend = uiState.replyTo;
    if (!originalText || !chatIdAtSend) return;
    if (editingMessageId && uiState.isSending) return;
    if (Array.from(originalText).length > MAX_MESSAGE_LENGTH) {
        showToast(`Сообщение слишком длинное. Максимум ${MAX_MESSAGE_LENGTH.toLocaleString('ru-RU')} символов`, 'error', 4000);
        return;
    }
    if (uiState.currentChannel && !uiState.currentChannel.isAdmin) {
        showToast('❌ Только администраторы', 'error');
        return;
    }
    if (!checkRateLimit(uiState.messageTimes, RATE_LIMIT.messages.count, RATE_LIMIT.messages.windowMs)) return;

    uiState.sendingCount = (uiState.sendingCount || 0) + 1;
    uiState.isSending = true;
    const chatContext = {
        chatId: chatIdAtSend,
        currentChat: uiState.currentChat,
        currentGroup: uiState.currentGroup,
        currentChannel: uiState.currentChannel,
        sedaEnabled: uiState.sedaSessionReady,
        sedaKey: uiState.currentChatKey
    };
    input.value = '';
    input.style.height = 'auto';
    let optimisticNode = null;
    let messageRef = null;

    try {
        if (editingMessageId) {
            let editText = originalText;
            let editCryptoVersion = null;
            if (isEncryptedConversation(chatContext)) {
                try {
                    const sealed = await encryptOfflineText(
                        chatIdAtSend, editingMessageId, authState.user.uid,
                        getConversationRecipientUids(chatContext), originalText
                    );
                    editText = sealed.payload;
                    editCryptoVersion = 'SEDA_OFFLINE_1';
                } catch (offlineError) {
                    if (!chatContext.currentChat) throw offlineError;
                    console.warn('[SEDA offline edit] Falling back to an existing legacy chat key:', offlineError);
                    const key = chatContext.sedaKey || await DB.getChatKey(chatIdAtSend).catch(() => null);
                    if (!key?.startsWith('SEDAKEY:') || !await DB.isChatKeyShared(chatIdAtSend).catch(() => false)) throw offlineError;
                    editText = await sedaUltraEncryptWithKey(originalText, key);
                    editCryptoVersion = 'SEDA_ULTRA_1';
                }
            }
            await updateDoc(doc(db, 'messages', chatIdAtSend, 'msgs', editingMessageId), {
                text: editText, edited: true, editedAt: serverTimestamp(),
                encrypted: isEncryptedConversation(chatContext),
                cryptoVersion: editCryptoVersion
            });
            if (uiState.editingMessage === editingMessageId) uiState.editingMessage = null;
            document.getElementById('replyPreview')?.classList.add('hidden');
            return;
        }

        messageRef = doc(collection(db, 'messages', chatIdAtSend, 'msgs'));
        const optimisticMessage = {
            id: messageRef.id,
            text: originalText,
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: new Date(),
            read: false,
            encrypted: false,
            cryptoVersion: null,
            type: 'text',
            replyTo: replyToAtSend || null,
            reactions: {},
            pending: true
        };

        const area = document.getElementById('messagesArea');
        if (area && uiState.currentChatId === chatIdAtSend) {
            const wasAtBottom = area.scrollHeight - area.scrollTop - area.clientHeight < 80;
            optimisticNode = await renderMessage(optimisticMessage);
            if (uiState.currentChatId === chatIdAtSend && area.isConnected) {
                area.querySelector('.empty-state')?.remove();
                area.appendChild(optimisticNode);
                if (wasAtBottom) area.scrollTop = area.scrollHeight;
                bindChatLongPress();
            } else {
                optimisticNode = null;
            }
        }

        if (uiState.currentChatId === chatIdAtSend && uiState.replyTo === replyToAtSend) {
            uiState.replyTo = null;
            document.getElementById('replyPreview')?.classList.add('hidden');
        }

        let textToSend = originalText;
        let encrypted = false;
        let cryptoVersion = null;

        if (isEncryptedConversation(chatContext)) {
            try {
                const sealed = await encryptOfflineText(
                    chatIdAtSend, messageRef.id, authState.user.uid,
                    getConversationRecipientUids(chatContext), originalText
                );
                textToSend = sealed.payload;
                encrypted = true;
                cryptoVersion = 'SEDA_OFFLINE_1';
            } catch (offlineError) {
                if (!chatContext.currentChat) throw offlineError;
                console.warn('[SEDA offline send] Device envelope unavailable; trying a legacy session:', offlineError);
                const key = chatContext.sedaKey || await DB.getChatKey(chatIdAtSend).catch(() => null);
                if (!key?.startsWith('SEDAKEY:') || !await DB.isChatKeyShared(chatIdAtSend).catch(() => false)) throw offlineError;
                textToSend = await sedaUltraEncryptWithKey(originalText, key);
                encrypted = true;
                cryptoVersion = 'SEDA_ULTRA_1';
                chatContext.sedaKey = key;
                if (uiState.currentChatId === chatIdAtSend) {
                    uiState.currentChatKey = key;
                    uiState.sedaSessionReady = true;
                }
            }
        }

        const localMessage = {
            id: messageRef.id,
            text: textToSend,
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: new Date(),
            read: false,
            encrypted,
            cryptoVersion,
            type: 'text',
            replyTo: replyToAtSend || null,
            reactions: {},
            pending: true
        };
        await DB.appendCachedMessage(chatIdAtSend, localMessage);

        // Firestore applies the write to its local persistent cache immediately
        // and syncs it when connectivity returns. Keep the composer responsive.
        const syncPromise = setDoc(messageRef, {
            text: textToSend,
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: serverTimestamp(),
            read: false,
            encrypted,
            cryptoVersion,
            type: 'text',
            replyTo: replyToAtSend || null,
            reactions: {}
        });
        syncPromise.then(() => {
            DB.updateCachedMessage(chatIdAtSend, messageRef.id, { pending: false }).catch(() => {});
        }).catch(error => {
            console.error('[Messages] Сервер отклонил отложенную отправку:', error?.code || error);
            DB.removeCachedMessage(chatIdAtSend, messageRef.id).catch(() => {});
            if (uiState.currentChatId === chatIdAtSend) {
                showToast('Сообщение не доставлено: ' + (error?.message || error?.code || 'ошибка синхронизации'), 'error', 6000);
            }
        });

        const safePreview = isEncryptedConversation(chatContext) ? 'Сообщение' : originalText;
        // The message document is already committed. Do not make its send state
        // wait for secondary conversation-preview/profile synchronization.
        void updateChatLastMessage(safePreview, chatContext);
    } catch (error) {
        if (optimisticNode?.isConnected) {
            revokeMessageObjectUrls(optimisticNode);
            optimisticNode.remove();
        }
        if (messageRef && uiState.currentChatId === chatIdAtSend) {
            const pendingNode = document.getElementById('msg-' + messageRef.id);
            if (pendingNode?.__icebergMessage?.pending) {
                revokeMessageObjectUrls(pendingNode);
                pendingNode.remove();
            }
        }
        console.error('[Messages] Не удалось отправить сообщение:', error?.code || '', error);
        if (uiState.currentChatId === chatIdAtSend) {
            if (input.value.trim() === '') {
                input.value = originalText;
                input.style.height = 'auto';
                input.style.height = Math.min(input.scrollHeight, 90) + 'px';
            }
            if (replyToAtSend) {
                uiState.replyTo = replyToAtSend;
                document.getElementById('replyPreview')?.classList.remove('hidden');
            }
        }
        const code = error?.code ? ' (' + error.code + ')' : '';
        showToast((error?.message || 'Не удалось отправить сообщение. Проверьте подключение и права Firestore.') + code, 'error', 5500);
    } finally {
        uiState.sendingCount = Math.max(0, (uiState.sendingCount || 1) - 1);
        uiState.isSending = uiState.sendingCount > 0;
    }
}

async function updateChatLastMessage(previewText, context, fromQueue = false) {
    try {
        const chatIdAtSend = context?.chatId;
        const currentChat = context?.currentChat;
        const currentGroup = context?.currentGroup;
        const currentChannel = context?.currentChannel;
        const uid = authState.user?.uid;
        if (!uid || !chatIdAtSend || (!currentChat && !currentGroup && !currentChannel)) return false;

        const metadata = {
            lastMessage: previewText,
            lastMessageTime: serverTimestamp(),
            updatedAt: serverTimestamp()
        };
        if (currentChat && !currentGroup && !currentChannel) metadata.lastMessageSenderId = uid;
        // Shared thread metadata is visible to participants; never write to another
        // person's private /users/{uid} document from this client.
        await updateDoc(doc(db, 'messages', chatIdAtSend), metadata);
        directChatSummaryCache.delete(chatIdAtSend);

        if (currentGroup?.id) {
            await updateDoc(doc(db, 'groups', currentGroup.id), {
                lastMessage: previewText,
                lastMessageTime: serverTimestamp()
            });
        }
        if (currentChannel?.id) {
            await updateDoc(doc(db, 'channels', currentChannel.id), {
                lastMessage: previewText,
                lastMessageTime: serverTimestamp()
            });
        }

        if (currentChat?.uid && !currentGroup && !currentChannel) {
            const chats = ensureArray(authState.userData?.chats);
            const index = chats.findIndex(chat => chat?.uid === currentChat.uid);
            const nextChat = {
                ...(index >= 0 ? chats[index] : {}),
                ...currentChat,
                lastMessage: previewText,
                lastMessageTime: new Date(),
                unread: false
            };
            if (index >= 0) chats[index] = nextChat;
            else chats.push(nextChat);
            authState.userData.chats = chats;
            // The shared thread write above is the delivery-critical metadata.
            // Persist the private profile list and IndexedDB copy in the background.
            updateDoc(doc(db, 'users', uid), { chats }).catch(error =>
                console.warn('[Chat metadata] Could not update private chat list:', error?.code || error)
            );
            DB.Lists.setChats(uid, chats).catch(() => {});
        }
        return true;
    } catch (error) {
        console.error('[Chat metadata] Synchronization failed:', error);
        if (!fromQueue && context?.currentChat?.uid && !context.currentGroup && !context.currentChannel) {
            queueDirectChatSync(context, previewText);
        }
        return false;
    }
}

export function initStickerPicker() {
    const p = document.getElementById('stickerPicker');
    if (!p) return;
    p.innerHTML = '';
    for (const s of STICKERS) {
        const el = document.createElement('div');
        el.className = 'sticker-item';
        el.textContent = s;
        el.onclick = () => sendSticker(s);
        p.appendChild(el);
    }
}

export async function sendSticker(sticker) {
    if (!uiState.currentChatId) return;
    if (uiState.currentChannel && !uiState.currentChannel.isAdmin) {
        showToast('❌ Только администраторы', 'error');
        return;
    }
    if (!checkRateLimit(uiState.messageTimes, RATE_LIMIT.messages.count, RATE_LIMIT.messages.windowMs)) return;

    const chatContext = {
        chatId: uiState.currentChatId,
        currentChat: uiState.currentChat,
        currentGroup: uiState.currentGroup,
        currentChannel: uiState.currentChannel
    };
    const picker = document.getElementById('stickerPicker');
    if (picker) picker.classList.remove('show');
    uiState.stickerPickerOpen = false;

    try {
        const messageRef = doc(collection(db, 'messages', chatContext.chatId, 'msgs'));
        let text = sticker;
        let encrypted = false;
        let cryptoVersion = null;

        if (isEncryptedConversation(chatContext)) {
            try {
                const sealed = await encryptOfflineText(
                    chatContext.chatId,
                    messageRef.id,
                    authState.user.uid,
                    getConversationRecipientUids(chatContext),
                    sticker
                );
                text = sealed.payload;
                encrypted = true;
                cryptoVersion = 'SEDA_OFFLINE_1';
            } catch (offlineError) {
                if (!chatContext.currentChat) throw offlineError;
                // Existing 1:1 chats without a published recipient prekey may still use
                // the legacy SEDA handshake until the recipient registers this device.
                let key = uiState.currentChatKey || await DB.getChatKey(chatContext.chatId).catch(() => null);
                if (!key?.startsWith('SEDAKEY:') || !await DB.isChatKeyShared(chatContext.chatId).catch(() => false)) throw offlineError;
                text = await sedaUltraEncryptWithKey(sticker, key);
                encrypted = true;
                cryptoVersion = 'SEDA_ULTRA_1';
            }
        }

        const stickerMessage = {
            id: messageRef.id,
            text,
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: new Date(),
            read: false,
            encrypted,
            cryptoVersion,
            type: 'sticker',
            replyTo: uiState.replyTo || null,
            reactions: {},
            pending: true
        };
        await DB.appendCachedMessage(chatContext.chatId, stickerMessage);
        const stickerSync = setDoc(messageRef, {
            text,
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: serverTimestamp(),
            read: false,
            encrypted,
            cryptoVersion,
            type: 'sticker',
            replyTo: uiState.replyTo || null,
            reactions: {}
        });
        stickerSync.then(() => {
            DB.updateCachedMessage(chatContext.chatId, messageRef.id, { pending: false }).catch(() => {});
        }).catch(error => {
            console.error('[Sticker] Сервер отклонил отложенную отправку:', error?.code || error);
            DB.removeCachedMessage(chatContext.chatId, messageRef.id).catch(() => {});
            showToast('Стикер не доставлен: ' + (error?.message || error?.code || 'ошибка синхронизации'), 'error', 6000);
        });
        cancelReply();

        const preview = isEncryptedConversation(chatContext) ? 'Стикер' : sticker;
        void updateChatLastMessage(preview, chatContext);
        if (!navigator.onLine) {
            showToast('Нет сети — стикер сохранён в очередь', 'info', 4000);
        }
    } catch (error) {
        console.error('[Sticker] Не удалось сохранить стикер:', error);
        showToast(error?.message || 'Не удалось отправить стикер. Проверьте ключи устройств и Firestore Rules.', 'error', 6000);
    }
}

async function dataUrlToBlob(data){return await(await fetch(data)).blob();}
async function readFirestoreAttachmentBytes(chatId, messageId, attachment) {
    // Reuse encrypted bytes from IndexedDB before requesting Firestore chunks.
    const cached = await DB.getCachedAttachment(chatId, messageId).catch(() => null);
    if (cached) return cached;
    const chunksRef = collection(db, 'messages', chatId, 'msgs', messageId, 'attachmentChunks');
    const snapshot = await getDocs(query(chunksRef, orderBy('index')));
    const bytes = await assembleSedaAttachmentChunks(
        snapshot.docs.map(item => item.data()),
        attachment
    );
    DB.setCachedAttachment(chatId, messageId, bytes).catch(error =>
        console.debug('[SEDA Attachments Lite] Local encrypted media cache unavailable:', error?.message || error)
    );
    return bytes;
}

async function deleteFirestoreAttachmentChunks(chatId, messageId) {
    const chunksRef = collection(db, 'messages', chatId, 'msgs', messageId, 'attachmentChunks');
    const snapshot = await getDocs(chunksRef);
    const docs = snapshot.docs;
    for (let offset = 0; offset < docs.length; offset += 400) {
        const batch = writeBatch(db);
        for (const item of docs.slice(offset, offset + 400)) batch.delete(item.ref);
        await batch.commit();
    }
    return docs.length;
}

async function uploadEncryptedDirectAttachment(ctx, blob, type, name, preview, onProgress = null) {
    const messageRef = doc(collection(db, 'messages', ctx.chatId, 'msgs'));
    const messageId = messageRef.id;
    let key = null;
    let keyEnvelope = null;
    let cryptoVersion = 'SEDA_ULTRA_1';

    try {
        const offline = await createOfflineMessageKey(
            ctx.chatId, messageId, authState.user.uid, getConversationRecipientUids(ctx)
        );
        key = offline.messageKey;
        keyEnvelope = await encodeOfflineKeyEnvelope(offline.envelopes);
        cryptoVersion = 'SEDA_OFFLINE_1';
    } catch (offlineError) {
        // Compatibility fallback for older direct chats with an already-shared SEDA key.
        if (!ctx.currentChat) throw offlineError;
        console.warn('[SEDA Attachments Lite] Offline recipient-key envelope unavailable:', offlineError);
        key = ctx.sedaKey || await DB.getChatKey(ctx.chatId).catch(() => null);
        if (!key?.startsWith('SEDAKEY:') || !await DB.isChatKeyShared(ctx.chatId).catch(() => false)) {
            throw offlineError;
        }
    }

    const encryptedFile = await encryptSedaAttachment(blob, key, name);
    const chunksRef = collection(db, 'messages', ctx.chatId, 'msgs', messageId, 'attachmentChunks');
    let parentCreated = false;

    try {
        await setDoc(messageRef, {
            text: '',
            ...(keyEnvelope ? { keyEnvelope } : {}),
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: serverTimestamp(),
            read: false,
            encrypted: !!keyEnvelope,
            cryptoVersion,
            mediaEncrypted: true,
            type,
            attachmentPending: true,
            replyTo: uiState.currentChatId === ctx.chatId ? (uiState.replyTo || null) : null,
            reactions: {},
            ...(ctx.forwardedFrom ? { forwarded: true, forwardedFrom: ctx.forwardedFrom } : {})
        });
        parentCreated = true;

        // C2A + SEDA ciphertext is split into Base64 text chunks. No Firebase Storage
        // request is made; each Firestore document stays comfortably below 1 MiB.
        const total = encryptedFile.chunks.length;
        const BATCH_SIZE = 20;
        for (let offset = 0; offset < total; offset += BATCH_SIZE) {
            const batch = writeBatch(db);
            const current = encryptedFile.chunks.slice(offset, offset + BATCH_SIZE);
            for (const chunk of current) {
                const chunkId = String(chunk.index).padStart(6, '0');
                batch.set(doc(chunksRef, chunkId), {
                    index: chunk.index,
                    data: chunk.data,
                    crc32: chunk.crc32
                });
            }
            await batch.commit();
            if (typeof onProgress === 'function') {
                onProgress(Math.min(offset + current.length, total), total);
            }
        }

        await updateDoc(messageRef, {
            attachment: {
                transport: encryptedFile.transport,
                version: encryptedFile.version,
                algorithm: encryptedFile.algorithm,
                iv: encryptedFile.iv,
                byteLength: encryptedFile.byteLength,
                chunkSize: encryptedFile.chunkSize,
                chunkCount: encryptedFile.chunkCount
            },
            attachmentPending: false
        });
    } catch (error) {
        await deleteFirestoreAttachmentChunks(ctx.chatId, messageId).catch(cleanupError => {
            console.warn('[SEDA Attachments Lite] Failed to clean up incomplete Firestore chunks:', cleanupError);
        });
        if (parentCreated) await deleteDoc(messageRef).catch(() => {});
        throw error;
    }

    if (uiState.currentChatId === ctx.chatId) cancelReply();
    void updateChatLastMessage(preview || 'Вложение', ctx);
    if (uiState.currentChatId === ctx.chatId && cryptoVersion === 'SEDA_ULTRA_1') {
        uiState.currentChatKey = key;
    }
}
export async function sendMediaFile(input) {
    const file = input.files && input.files[0];
    input.value = '';
    if (!file || !uiState.currentChatId) return;

    const chatContext = {
        chatId: uiState.currentChatId,
        currentChat: uiState.currentChat,
        currentGroup: uiState.currentGroup,
        currentChannel: uiState.currentChannel,
        sedaEnabled: uiState.sedaSessionReady,
        sedaKey: uiState.currentChatKey
    };

    if (chatContext.currentChannel && !chatContext.currentChannel.isAdmin) {
        showToast('❌ Только администраторы', 'error');
        return;
    }

    const mediaType = file.type.startsWith('image/') ? 'photo'
        : file.type.startsWith('video/') ? 'video'
        : file.type.startsWith('audio/') ? 'audio' : 'file';

    if (file.size > MAX_MEDIA_SIZE) {
        showToast(`Файл слишком большой (макс ${formatBytes(MAX_MEDIA_SIZE)})`, 'error');
        return;
    }
    if (!checkRateLimit(uiState.mediaTimes, RATE_LIMIT.media.count, RATE_LIMIT.media.windowMs)) return;

    const preview = mediaType === 'photo' ? '📷 Фото'
        : mediaType === 'video' ? '🎥 Видео'
        : mediaType === 'audio' ? '🎵 Аудио' : '📄 ' + file.name;
    const indicator = showOperationIndicator(
        chatContext.chatId,
        mediaType === 'video' ? 'Подготовка видео…' : 'Подготовка медиа…'
    );

    let stage = 'чтение файла';
    try {
        if (isEncryptedConversation(chatContext)) {
            stage = 'подготовка фотографии для SEDA';
            let attachmentBlob = file;
            let attachmentName = file.name || 'photo';
            if (mediaType === 'photo') {
                updateOperationIndicator(indicator, 'Сжимаем фотографию…', formatBytes(file.size));
                attachmentBlob = await compressImageBlob(file, 3 * 1024 * 1024);
                attachmentName = attachmentName.replace(/\.(heic|heif|png|webp|jpe?g)$/i, '') + '.jpg';
            }
            stage = 'упаковка C2A и шифрование SEDA';
            updateOperationIndicator(indicator, 'Упаковка C2A и шифрование SEDA…', formatBytes(attachmentBlob.size));
            await uploadEncryptedDirectAttachment(chatContext, attachmentBlob, mediaType, attachmentName, preview, (done, total) => {
                updateOperationIndicator(indicator, 'Передача фрагментов Firestore…', done + ' / ' + total);
            });
            removeOperationIndicator(indicator);
            showToast('Вложение отправлено через SEDA Attachments Lite', 'success');
            return;
        }

        let dataUrl;
        if (mediaType === 'photo') {
            dataUrl = await compressImage(file, MAX_MEDIA_SIZE);
        } else {
            dataUrl = await new Promise((resolve, reject) => {
                const reader = new FileReader();
                reader.onload = event => resolve(event.target.result);
                reader.onerror = () => reject(reader.error || new Error('Не удалось прочитать файл'));
                reader.onabort = () => reject(new Error('Чтение файла отменено'));
                reader.readAsDataURL(file);
            });
        }

        const pendingSyncId = queueDirectChatSync(chatContext, preview);
        const writePromise = addDoc(collection(db, 'messages', chatContext.chatId, 'msgs'), {
            text: '',
            senderId: authState.user.uid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: serverTimestamp(),
            read: false,
            encrypted: false,
            mediaEncrypted: false,
            type: mediaType,
            media: dataUrl,
            fileName: file.name,
            fileSize: file.size,
            replyTo: uiState.replyTo || null,
            reactions: {}
        });

        cancelReply();
        updateOperationIndicator(indicator, 'Файл добавлен в очередь',
            navigator.onLine ? 'Ожидание подтверждения…' : 'Ожидание сети…');
        if (!navigator.onLine) {
            updateOperationIndicator(indicator, 'Ожидает подключения', 'Отправится при появлении сети');
        }
        writePromise.then(async () => {
            const ok = await updateChatLastMessage(preview, chatContext);
            if (ok) removePendingChatSync(pendingSyncId);
            removeOperationIndicator(indicator);
        }).catch(error => {
            removePendingChatSync(pendingSyncId);
            console.error('[Media] Не удалось сохранить сообщение:', error);
            updateOperationIndicator(indicator, 'Файл не отправлен', 'Проверьте соединение и права доступа');
            showToast('Не удалось отправить файл. Проверьте подключение и права Firestore.', 'error', 5000);
            setTimeout(() => removeOperationIndicator(indicator), 3500);
        });
    } catch (error) {
        console.error('[Media] Ошибка отправки вложения на этапе "' + stage + '":', error);
        const storageInfo = error?.icebergStorageDiagnostic;
        const detail = storageInfo
            ? [
                storageInfo.code || 'Storage error',
                storageInfo.httpStatus ? 'HTTP ' + storageInfo.httpStatus : '',
                storageInfo.serverResponse ? String(storageInfo.serverResponse).slice(0, 220) : ''
            ].filter(Boolean).join(' · ')
            : String(error?.message || error || 'Неизвестная ошибка').slice(0, 220);
        updateOperationIndicator(indicator, 'Не удалось отправить файл', detail);
        showToast('Ошибка отправки: ' + detail, 'error', 9000);
        setTimeout(() => removeOperationIndicator(indicator), 6000);
    }
}

export async function toggleVoiceRecording() {
    const chatContext = {
        chatId: uiState.currentChatId,
        currentChat: uiState.currentChat,
        currentGroup: uiState.currentGroup,
        currentChannel: uiState.currentChannel,
        sedaEnabled: uiState.sedaSessionReady,
        sedaKey: uiState.currentChatKey
    };
    if (!chatContext.chatId) return;

    if (chatContext.currentChannel && !chatContext.currentChannel.isAdmin) {
        showToast('❌ Только администраторы', 'error');
        return;
    }

    const btn = document.getElementById('voiceBtn');
    if (uiState.recording) {
        try {
            if (uiState.mediaRecorder && uiState.mediaRecorder.state !== 'inactive') {
                uiState.mediaRecorder.stop();
            }
        } catch (error) {
            console.warn('[Voice] Не удалось остановить запись:', error);
        }
        uiState.recording = false;
        btn?.classList.remove('recording');
        btn?.replaceChildren(icebergIcon('mic', 21));
        return;
    }

    if (!checkRateLimit(uiState.mediaTimes, RATE_LIMIT.media.count, RATE_LIMIT.media.windowMs)) return;
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
        showToast('Запись голосовых не поддерживается этим браузером.', 'error', 5000);
        return;
    }

    let stream = null;
    try {
        stream = await navigator.mediaDevices.getUserMedia({ audio: true });

        // Chromium commonly records WebM/Opus; Safari and iOS commonly use MP4/AAC.
        // Never relabel one container as another: the actual MIME type is stored
        // inside the C2A metadata and is used again when the recipient plays it.
        const preferredMimeTypes = [
            'audio/webm;codecs=opus',
            'audio/webm',
            'audio/mp4;codecs=mp4a.40.2',
            'audio/mp4',
            'audio/ogg;codecs=opus',
            'audio/ogg'
        ];
        let recorderOptions = {};
        if (typeof MediaRecorder.isTypeSupported === 'function') {
            const supportedMimeType = preferredMimeTypes.find(type => {
                try { return MediaRecorder.isTypeSupported(type); }
                catch { return false; }
            });
            if (supportedMimeType) recorderOptions = { mimeType: supportedMimeType };
        }

        const recorder = new MediaRecorder(stream, recorderOptions);
        const recordedChunks = [];
        uiState.recordedChunks = recordedChunks;
        uiState.mediaRecorder = recorder;

        recorder.ondataavailable = event => {
            if (event.data?.size > 0) recordedChunks.push(event.data);
        };

        recorder.onerror = event => {
            console.error('[Voice] Ошибка MediaRecorder:', event?.error || event);
            uiState.recording = false;
            btn?.classList.remove('recording');
            btn?.replaceChildren(icebergIcon('mic', 21));
            stream?.getTracks().forEach(track => track.stop());
            showToast('Ошибка записи голосового сообщения.', 'error', 5000);
        };

        recorder.onstop = async () => {
            stream?.getTracks().forEach(track => track.stop());
            if (uiState.mediaRecorder === recorder) uiState.mediaRecorder = null;
            uiState.recording = false;
            btn?.classList.remove('recording');
            btn?.replaceChildren(icebergIcon('mic', 21));

            const chunks = recordedChunks.filter(chunk => chunk?.size > 0);
            if (!chunks.length) {
                showToast('Запись пустая. Попробуйте ещё раз.', 'error');
                return;
            }

            const reportedMimeType = recorder.mimeType || chunks.find(chunk => chunk.type)?.type || 'audio/webm';
            const audioMimeType = String(reportedMimeType).split(';')[0].trim().toLowerCase();
            const extensionByMime = {
                'audio/webm': 'webm',
                'audio/mp4': 'm4a',
                'audio/aac': 'aac',
                'audio/ogg': 'ogg',
                'audio/mpeg': 'mp3',
                'audio/wav': 'wav',
                'audio/x-wav': 'wav',
                'audio/3gpp': '3gp'
            };
            const extension = extensionByMime[audioMimeType] || 'audio';
            const blob = new Blob(chunks, { type: audioMimeType });

            if (!blob.size) {
                showToast('Браузер не вернул данные голосовой записи.', 'error');
                return;
            }
            if (blob.size > 2 * 1024 * 1024) {
                showToast('Голосовое слишком длинное (максимум 2 МиБ).', 'error');
                return;
            }

            const preview = '🎤 Голосовое';
            if (isEncryptedConversation(chatContext)) {
                const indicator = showOperationIndicator(chatContext.chatId, 'Подготовка голосового для SEDA…');
                try {
                    updateOperationIndicator(indicator, 'Шифрование голосового SEDA…', formatBytes(blob.size));
                    await uploadEncryptedDirectAttachment(
                        chatContext,
                        blob,
                        'audio',
                        'voice.' + extension,
                        preview,
                        (done, total) => {
                            updateOperationIndicator(
                                indicator,
                                'Передача частей SEDA Attachments…',
                                done + ' / ' + total
                            );
                        }
                    );
                    removeOperationIndicator(indicator);
                    showToast('🎤 Голосовое отправлено через SEDA Attachments Lite', 'success', 4500);
                } catch (error) {
                    console.error('[Voice][SEDA Attachments Lite] Не удалось отправить голосовое:', error);
                    const detail = String(error?.message || error || 'Неизвестная ошибка').slice(0, 220);
                    updateOperationIndicator(indicator, 'Не удалось отправить голосовое', detail);
                    showToast('Не удалось отправить голосовое через SEDA: ' + detail, 'error', 8000);
                    setTimeout(() => removeOperationIndicator(indicator), 5000);
                }
                return;
            }

            // Legacy non-SEDA fallback for messages outside an encrypted conversation.
            try {
                const dataUrl = await new Promise((resolve, reject) => {
                    const reader = new FileReader();
                    reader.onload = () => resolve(reader.result);
                    reader.onerror = () => reject(reader.error || new Error('Не удалось прочитать голосовую запись'));
                    reader.onabort = () => reject(new Error('Чтение голосовой записи отменено'));
                    reader.readAsDataURL(blob);
                });

                const pendingSyncId = queueDirectChatSync(chatContext, preview);
                const writePromise = addDoc(collection(db, 'messages', chatContext.chatId, 'msgs'), {
                    text: '',
                    senderId: authState.user.uid,
                    senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
                    timestamp: serverTimestamp(),
                    read: false,
                    encrypted: false,
                    mediaEncrypted: false,
                    type: 'audio',
                    media: dataUrl,
                    fileName: 'voice.' + extension,
                    fileSize: blob.size,
                    replyTo: uiState.currentChatId === chatContext.chatId ? (uiState.replyTo || null) : null,
                    reactions: {}
                });

                if (uiState.currentChatId === chatContext.chatId) cancelReply();
                if (!navigator.onLine) showToast('Нет сети — голосовое ожидает отправки', 'info', 3500);

                writePromise.then(async () => {
                    const synced = await updateChatLastMessage(preview, chatContext);
                    if (synced) removePendingChatSync(pendingSyncId);
                }).catch(error => {
                    removePendingChatSync(pendingSyncId);
                    console.error('[Voice] Не удалось сохранить сообщение:', error);
                    showToast('Не удалось отправить голосовое. Проверьте подключение и права Firestore.', 'error', 5000);
                });
            } catch (error) {
                console.error('[Voice] Ошибка подготовки голосового:', error);
                showToast('Не удалось подготовить голосовое: ' + (error?.message || 'ошибка чтения'), 'error', 6000);
            }
        };

        recorder.start();
        uiState.recording = true;
        btn?.classList.add('recording');
        if (btn) btn.textContent = '⏹';
        showToast('🎤 Запись...');
    } catch (error) {
        stream?.getTracks().forEach(track => track.stop());
        uiState.recording = false;
        if (uiState.mediaRecorder?.state === 'inactive') uiState.mediaRecorder = null;
        btn?.classList.remove('recording');
        btn?.replaceChildren(icebergIcon('mic', 21));
        console.error('[Voice] Не удалось начать запись:', error);
        showToast(error?.name === 'NotAllowedError' || error?.name === 'PermissionDeniedError'
            ? 'Нет доступа к микрофону'
            : 'Не удалось начать запись голосового сообщения.', 'error', 5000);
    }
}

export async function toggleReaction(msgId, emoji, evt) {
    const chatId = uiState.currentChatId;
    const uid = authState.user?.uid;
    if (!chatId || !uid || !emoji) return;
    if (!checkRateLimit(uiState.reactionTimes, RATE_LIMIT.reactions.count, RATE_LIMIT.reactions.windowMs)) return;

    try {
        const ref = doc(db, 'messages', chatId, 'msgs', msgId);
        const snapshot = await getDoc(ref);
        if (!snapshot.exists() || chatId !== uiState.currentChatId) return;
        const value = snapshot.data().reactions || {};
        const users = Array.isArray(value[emoji]) ? value[emoji] : [];
        const wasAdding = !users.includes(uid);
        await updateDoc(ref, {
            ['reactions.' + emoji]: wasAdding ? arrayUnion(uid) : arrayRemove(uid)
        });
        if (wasAdding && uiState.currentChatId === chatId) {
            spawnReactionBurst(evt?.currentTarget || document.getElementById('msg-' + msgId), emoji);
        }
    } catch (error) {
        console.error('[Reactions] Не удалось изменить реакцию:', error);
        showToast('Не удалось поставить реакцию' + (error?.code ? ' (' + error.code + ')' : ''), 'error', 4000);
    }
}

function spawnReactionBurst(targetEl, emoji) {
    let rect;
    if (targetEl && targetEl.getBoundingClientRect) rect = targetEl.getBoundingClientRect();
    else rect = { left: innerWidth / 2, top: innerHeight / 2, width: 0, height: 0 };

    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;

    for (let i = 0; i < 8; i++) {
        const el = document.createElement('span');
        el.className = 'reaction-burst';
        el.textContent = emoji;
        el.style.left = cx + 'px';
        el.style.top = cy + 'px';
        const angle = (Math.PI * 2 * i) / 8 + Math.random() * 0.5;
        const dist = 40 + Math.random() * 50;
        el.style.setProperty('--dx', (Math.cos(angle) * dist).toFixed(1) + 'px');
        el.style.setProperty('--dy', (Math.sin(angle) * dist).toFixed(1) + 'px');
        el.style.setProperty('--rot', (Math.random() * 720 - 360).toFixed(0) + 'deg');
        el.style.animationDelay = (i * 0.02) + 's';
        document.body.appendChild(el);
        setTimeout(() => el.remove(), 1300);
    }
}

export function bindChatLongPress() {
    const area = document.getElementById('messagesArea');
    if (!area) return;
    area.querySelectorAll('.message-bubble').forEach(el => {
        if (el.dataset.bound) return;
        el.dataset.bound = '1';

        let pressTimer = null;
        let longPressed = false;
        let startX = 0, startY = 0;

        const start = (e) => {
            longPressed = false;
            if (e.touches) { startX = e.touches[0].clientX; startY = e.touches[0].clientY; }
            el.classList.add('pressing');
            pressTimer = setTimeout(() => {
                longPressed = true;
                el.classList.remove('pressing');
                const id = el.dataset.id;
                if (id) openMessageActionBar(id, el);
            }, 500);
        };
        const cancel = () => {
            el.classList.remove('pressing');
            if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; }
        };
        const move = (e) => {
            if (e.touches && pressTimer) {
                const dx = Math.abs(e.touches[0].clientX - startX);
                const dy = Math.abs(e.touches[0].clientY - startY);
                if (dx > 8 || dy > 8) cancel();
            }
        };

        el.addEventListener('touchstart', start, { passive: true });
        el.addEventListener('touchend', cancel);
        el.addEventListener('touchmove', move, { passive: true });
        el.addEventListener('touchcancel', cancel);
        el.addEventListener('mousedown', start);
        el.addEventListener('mouseup', cancel);
        el.addEventListener('mouseleave', cancel);
        el.addEventListener('click', (e) => {
            if (longPressed) { e.preventDefault(); e.stopPropagation(); longPressed = false; }
        });
    });
}

let actionBarOutsideHandler = null;
let actionBarAttachTimer = null;

function closeActionBar() {
    if (actionBarAttachTimer) {
        clearTimeout(actionBarAttachTimer);
        actionBarAttachTimer = null;
    }
    if (actionBarOutsideHandler) {
        document.removeEventListener('mousedown', actionBarOutsideHandler, true);
        document.removeEventListener('touchstart', actionBarOutsideHandler, true);
        window.removeEventListener('scroll', actionBarOutsideHandler, true);
        window.removeEventListener('resize', actionBarOutsideHandler);
        actionBarOutsideHandler = null;
    }
    if (uiState.activeActionBar) {
        const closingBar = uiState.activeActionBar;
        uiState.activeActionBar = null;
        closingBar.classList.add('is-closing');
        setTimeout(() => closingBar.remove(), 220);
    }
}

async function openMessageActionBar(id, msgEl) {
    closeActionBar();
    const chatId = uiState.currentChatId;
    const uid = authState.user?.uid;
    if (!chatId || !uid || !msgEl?.isConnected) return;

    try {
        const d = await getDoc(doc(db, 'messages', chatId, 'msgs', id));
        if (!d.exists() || chatId !== uiState.currentChatId || !msgEl.isConnected) return;
        const m = d.data();
        const isOwn = m.senderId === uid;
        const canDelete = true; // Any conversation participant may remove a message for everyone.
        const canEdit = isOwn && m.type === 'text' && !m.deleted;

        const bar = document.createElement('div');
        bar.className = 'msg-action-bar';

        const reactionStrip = document.createElement('div');
        reactionStrip.className = 'reaction-strip';
        for (const emoji of REACTION_EMOJIS) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'reaction-btn';
            btn.textContent = emoji;
            btn.setAttribute('aria-label', 'Реакция ' + emoji);
            btn.onclick = (e) => { e.stopPropagation(); toggleReaction(id, emoji, e); closeActionBar(); };
            reactionStrip.appendChild(btn);
        }
        bar.appendChild(reactionStrip);

        const sep = document.createElement('div');
        sep.className = 'bar-sep';
        bar.appendChild(sep);

        const replyBtn = document.createElement('button');
        replyBtn.type = 'button';
        replyBtn.className = 'bar-btn';
        replyBtn.textContent = '↩ Ответ';
        replyBtn.onclick = (e) => { e.stopPropagation(); startReply(id, m); closeActionBar(); };
        bar.appendChild(replyBtn);

        const forwardBtn = document.createElement('button');
        forwardBtn.type = 'button';
        forwardBtn.className = 'bar-btn';
        forwardBtn.textContent = '↪ Переслать';
        forwardBtn.onclick = (e) => { e.stopPropagation(); forwardMessage(id, m); closeActionBar(); };
        bar.appendChild(forwardBtn);

        if (canEdit) {
            const editBtn = document.createElement('button');
            editBtn.type = 'button';
            editBtn.className = 'bar-btn';
            editBtn.textContent = '✏️';
            editBtn.onclick = (e) => { e.stopPropagation(); startEdit(id, m); closeActionBar(); };
            bar.appendChild(editBtn);
        }
        if (canDelete) {
            const delMineBtn = document.createElement('button');
            delMineBtn.type = 'button';
            delMineBtn.className = 'bar-btn danger';
            delMineBtn.textContent = 'Удалить у меня';
            delMineBtn.onclick = (e) => { e.stopPropagation(); closeActionBar(); deleteMessage(id, 'me'); };
            bar.appendChild(delMineBtn);

            const delAllBtn = document.createElement('button');
            delAllBtn.type = 'button';
            delAllBtn.className = 'bar-btn danger';
            delAllBtn.textContent = 'Удалить у всех';
            delAllBtn.onclick = (e) => { e.stopPropagation(); closeActionBar(); deleteMessage(id, 'everyone'); };
            bar.appendChild(delAllBtn);
        }

        bar.style.position = 'fixed';
        bar.style.left = '8px';
        bar.style.top = '8px';
        bar.style.maxWidth = 'calc(100vw - 16px)';
        bar.style.boxSizing = 'border-box';
        bar.style.flexWrap = 'nowrap';
        document.body.appendChild(bar);

        const mr = msgEl.getBoundingClientRect();
        const br = bar.getBoundingClientRect();
        const viewportWidth = document.documentElement.clientWidth || innerWidth;
        const viewportHeight = document.documentElement.clientHeight || innerHeight;
        const maxLeft = Math.max(8, viewportWidth - br.width - 8);
        const left = Math.min(maxLeft, Math.max(8, mr.left + mr.width / 2 - br.width / 2));
        const above = mr.top - br.height - 6;
        const below = mr.bottom + 6;
        const top = above >= 8
            ? Math.min(above, Math.max(8, viewportHeight - br.height - 8))
            : Math.max(8, Math.min(below, Math.max(8, viewportHeight - br.height - 8)));

        bar.style.top = top + 'px';
        bar.style.left = left + 'px';
        uiState.activeActionBar = bar;

        const outside = (event) => {
            if (uiState.activeActionBar === bar && !bar.contains(event.target)) closeActionBar();
        };
        actionBarOutsideHandler = outside;
        actionBarAttachTimer = setTimeout(() => {
            actionBarAttachTimer = null;
            if (uiState.activeActionBar !== bar) return;
            document.addEventListener('mousedown', outside, true);
            document.addEventListener('touchstart', outside, { passive: true, capture: true });
            window.addEventListener('scroll', outside, true);
            window.addEventListener('resize', outside);
        }, 0);
    } catch (error) {
        console.error('[Message actions] Не удалось открыть меню:', error);
    }
}

export function startReply(id, msgData) {
    uiState.replyTo = id;
    const rp = document.getElementById('replyPreview');
    const rt = document.getElementById('replyPreviewText');
    if (!rp || !rt) return;
    const sender = msgData.senderId === authState.user.uid ? 'Вы' : (msgData.senderName || 'Собеседник');
    let preview = '';
    if (msgData.type === 'sticker') preview = msgData.text;
    else if (msgData.type === 'photo') preview = '📷 Фото';
    else if (msgData.type === 'video') preview = '🎥 Видео';
    else if (msgData.type === 'audio') preview = '🎤 Голосовое';
    else if (msgData.type === 'file') preview = '📄 ' + msgData.fileName;
    else preview = (msgData.text || '').substring(0, 40);

    rt.textContent = `↩ ${sender}: ${preview}`;
    rp.classList.remove('hidden');
    document.getElementById('messageInput')?.focus();
}

export async function startEdit(id, msgData) {
    const chatId = uiState.currentChatId;
    const input = document.getElementById('messageInput');
    if (!input || !chatId || msgData?.deleted) return;

    let displayText = msgData.text || '';
    if (msgData.cryptoVersion === 'SEDA_OFFLINE_1' || isOfflineTextPayload(msgData.text) || isOfflineKeyEnvelope(msgData.keyEnvelope)) {
        try {
            const payload = isOfflineTextPayload(msgData.text) ? msgData.text : msgData.keyEnvelope;
            const opened = await decryptOfflineMessage(chatId, id, payload, authState.user.uid);
            if (!opened || typeof opened.text !== 'string') {
                showToast('Не удалось открыть сообщение', 'error', 4000);
                return;
            }
            displayText = opened.text;
        } catch (error) {
            console.error('[SEDA edit decrypt]', error);
            showToast('Не удалось открыть сообщение для редактирования', 'error', 4000);
            return;
        }
    } else if (msgData.encrypted) {
        if (!uiState.currentChatKey || !isSedaUltraPayload(msgData.text)) {
            showToast('Ключ сообщения пока недоступен для редактирования', 'error', 4000);
            return;
        }
        displayText = await sedaUltraDecrypt(msgData.text, uiState.currentChatKey);
        if (displayText === null) {
            showToast('Не удалось расшифровать сообщение для редактирования', 'error', 4000);
            return;
        }
    }

    if (uiState.currentChatId !== chatId) return;
    uiState.editingMessage = id;
    input.value = displayText;
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 90) + 'px';
    input.focus();

    const rp = document.getElementById('replyPreview');
    const rt = document.getElementById('replyPreviewText');
    if (rp && rt) {
        rt.textContent = '✏️ Редактирование';
        rp.classList.remove('hidden');
    }
}

export async function forwardMessage(id, msgData) {
    const sourceChatId = uiState.currentChatId;
    const senderUid = authState.user?.uid;
    if (!sourceChatId || !senderUid) return;

    const target = prompt('Введите Global ID получателя:')?.trim();
    if (!target) return;

    try {
        const globalIdSnap = await getDoc(doc(db, 'global_ids', target));
        if (!globalIdSnap.exists()) {
            showToast('Получатель не найден', 'error');
            return;
        }

        const targetUid = globalIdSnap.data()?.uid;
        if (typeof targetUid !== 'string' || !targetUid) {
            showToast('У получателя некорректный Global ID', 'error');
            return;
        }
        if (targetUid === senderUid) {
            showToast('Нельзя переслать сообщение самому себе', 'error');
            return;
        }

        const sourceRef = doc(db, 'messages', sourceChatId, 'msgs', id);
        const sourceSnap = await getDoc(sourceRef);
        if (!sourceSnap.exists()) {
            showToast('Сообщение больше недоступно', 'error');
            return;
        }

        const message = sourceSnap.data();
        if (message.deleted) {
            showToast('Удалённое сообщение нельзя переслать', 'error');
            return;
        }
        if (message.attachmentPending) {
            showToast('Дождитесь завершения загрузки вложения', 'error');
            return;
        }

        const targetChatId = 'sedaultra_' + [senderUid, targetUid].sort().join('_');
        let targetProfile = {};
        try {
            const profileSnap = await getDoc(doc(db, 'public_profiles', targetUid));
            if (profileSnap.exists()) targetProfile = profileSnap.data();
        } catch (profileError) {
            console.debug('[Forward] Public profile unavailable:', profileError?.code || '');
        }

        const targetChat = {
            uid: targetUid,
            globalId: targetProfile.globalId || target,
            nickname: targetProfile.nickname || '@' + target,
            avatar: targetProfile.avatar || null,
            mood: targetProfile.mood || '',
            isGroup: false,
            unread: false,
            lastMessage: '',
            lastMessageTime: null
        };
        const targetContext = {
            chatId: targetChatId,
            currentChat: targetChat,
            currentGroup: null,
            currentChannel: null,
            sedaEnabled: true,
            sedaKey: null,
            forwardedFrom: message.forwardedFrom || message.senderName || 'Пользователь'
        };

        const isMediaMessage = ['photo', 'video', 'audio', 'file'].includes(message.type)
            || !!message.attachment
            || (typeof message.media === 'string' && message.media.length > 0);

        if (isMediaMessage) {
            let blob;
            let fileName = message.fileName || 'file';

            if (message.attachment?.transport === 'firestore-c2a-lite-v1' || message.attachment?.path) {
                let attachmentKey = null;
                if (message.cryptoVersion === 'SEDA_OFFLINE_1' || isOfflineTextPayload(message.text) || isOfflineKeyEnvelope(message.keyEnvelope)) {
                    const payload = message.keyEnvelope || message.text;
                    const opened = await decryptOfflineMessage(sourceChatId, id, payload, senderUid);
                    attachmentKey = opened?.messageKey || null;
                } else {
                    attachmentKey = uiState.currentChatId === sourceChatId
                        ? uiState.currentChatKey
                        : null;
                    attachmentKey ||= await DB.getChatKey(sourceChatId).catch(() => null);
                }

                if (!attachmentKey?.startsWith('SEDAKEY:')) {
                    throw new Error('Не найден ключ для расшифровки исходного вложения');
                }

                const encryptedBytes = message.attachment.transport === 'firestore-c2a-lite-v1'
                    ? await readFirestoreAttachmentBytes(sourceChatId, id, message.attachment)
                    : await getBytes(storageRef(storage, message.attachment.path));
                const openedAttachment = await decryptSedaAttachment(
                    encryptedBytes,
                    message.attachment,
                    attachmentKey
                );
                blob = openedAttachment.blob;
                fileName = openedAttachment.fileName || fileName;
            } else if (!message.mediaEncrypted && message.media) {
                blob = await dataUrlToBlob(message.media);
            } else {
                throw new Error('Не удалось получить исходное вложение');
            }

            await ensureMessageThread(targetChatId, {
                kind: 'direct',
                participants: [targetUid]
            });
            await uploadEncryptedDirectAttachment(
                targetContext,
                blob,
                ['photo', 'video', 'audio', 'file'].includes(message.type) ? message.type : 'file',
                fileName,
                'Пересланное вложение'
            );
            showToast('✅ Вложение переслано', 'success');
            return;
        }

        let plaintext = typeof message.text === 'string' ? message.text : '';
        if (message.cryptoVersion === 'SEDA_OFFLINE_1') {
            const payload = isOfflineTextPayload(message.text) ? message.text : message.keyEnvelope;
            const opened = await decryptOfflineMessage(sourceChatId, id, payload, senderUid);
            if (!opened || typeof opened.text !== 'string') {
                throw new Error('Не удалось расшифровать исходное сообщение на этом устройстве');
            }
            plaintext = opened.text;
        } else if (message.encrypted) {
            const sourceKey = uiState.currentChatId === sourceChatId
                ? uiState.currentChatKey
                : null;
            const key = sourceKey || await DB.getChatKey(sourceChatId).catch(() => null);
            if (!key?.startsWith('SEDAKEY:')) {
                throw new Error('Ключ исходного сообщения недоступен');
            }
            plaintext = await sedaUltraDecrypt(plaintext, key);
            if (plaintext === null) throw new Error('Не удалось расшифровать исходное сообщение');
        }

        if (!plaintext && message.type !== 'sticker') {
            throw new Error('В сообщении нет текста для пересылки');
        }

        const targetMessageRef = doc(collection(db, 'messages', targetChatId, 'msgs'));
        const sealed = await encryptOfflineText(
            targetChatId,
            targetMessageRef.id,
            senderUid,
            [targetUid],
            plaintext
        );
        await ensureMessageThread(targetChatId, {
            kind: 'direct',
            participants: [targetUid]
        });
        await setDoc(targetMessageRef, {
            text: sealed.payload,
            senderId: senderUid,
            senderName: authState.userData?.nickname || authState.userData?.globalId || 'Пользователь',
            timestamp: serverTimestamp(),
            read: false,
            encrypted: true,
            cryptoVersion: 'SEDA_OFFLINE_1',
            type: message.type === 'sticker' ? 'sticker' : 'text',
            replyTo: null,
            reactions: {},
            forwarded: true,
            forwardedFrom: targetContext.forwardedFrom
        });

        const metadataSynced = await updateChatLastMessage('Пересланное сообщение', targetContext);
        showToast(
            metadataSynced
                ? '✅ Сообщение переслано'
                : 'Сообщение отправлено. Список чатов обновится после синхронизации.',
            metadataSynced ? 'success' : 'info',
            4500
        );
    } catch (error) {
        console.error('[Forward] Не удалось переслать сообщение:', error?.code || error);
        showToast('Не удалось переслать: ' + (error?.message || 'проверьте доступ Firestore и ключи устройств'), 'error', 6000);
    }
}

export function cancelReply() {
    uiState.replyTo = null;
    uiState.editingMessage = null;
    const rp = document.getElementById('replyPreview');
    if (rp) rp.classList.add('hidden');
    const input = document.getElementById('messageInput');
    if (input) input.value = '';
}

export async function deleteMessage(id, scope = 'everyone') {
    const chatId = uiState.currentChatId;
    const uid = authState.user?.uid;
    if (!chatId || !uid || !id) return;
    const question = scope === 'everyone'
        ? 'Удалить сообщение у всех участников? Восстановить его будет нельзя.'
        : 'Удалить сообщение только у вас?';
    if (!confirm(question)) return;
    try {
        const ref = doc(db, 'messages', chatId, 'msgs', id);
        const snap = await getDoc(ref);
        if (!snap.exists()) return;
        const message = snap.data();

        if (scope === 'me') {
            await updateDoc(ref, { hiddenFor: arrayUnion(uid) });
            await DB.clearCachedAttachment(chatId, id).catch(() => {});
            const area = document.getElementById('messagesArea');
            const node = area?.querySelector('[data-id="' + CSS.escape(id) + '"]');
            if (node) { revokeMessageObjectUrls(node); node.remove(); }
            const cached = await DB.getCachedMessages(chatId).catch(() => []);
            await DB.setCachedMessages(chatId, (Array.isArray(cached) ? cached : []).filter(item => item.id !== id)).catch(() => {});
            showToast('Сообщение скрыто только у вас', 'success');
            return;
        }

        // Remove nested attachment chunks before deleting the parent message:
        // Firestore does not cascade-delete subcollections.
        await deleteFirestoreAttachmentChunks(chatId, id);
        const attachmentPath = typeof message.attachment?.path === 'string' ? message.attachment.path : null;
        if (attachmentPath) {
            try { await deleteObject(storageRef(storage, attachmentPath)); }
            catch (storageError) {
                if (storageError?.code !== 'storage/object-not-found') throw storageError;
            }
        }
        await deleteDoc(ref);
        await DB.clearCachedAttachment(chatId, id).catch(() => {});
        const cached = await DB.getCachedMessages(chatId).catch(() => []);
        await DB.setCachedMessages(chatId, (Array.isArray(cached) ? cached : []).filter(item => item.id !== id)).catch(() => {});
        showToast('Сообщение полностью удалено у всех', 'success', 4500);
    } catch (error) {
        console.error('[Messages] Не удалось удалить сообщение:', error);
        showToast('Не удалось удалить сообщение' + (error?.code ? ' (' + error.code + ')' : ''), 'error', 4500);
    }
}

export function scrollToMessage(id) {
    const el = document.getElementById('msg-' + id);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el.style.boxShadow = '0 0 0 3px var(--accent)';
    setTimeout(() => { el.style.boxShadow = ''; }, 1200);
}

const sedaInitiatorListeners = new Map();
const sedaPeerListeners = new Map();
const sedaKeyWaiters = new Map();
function stopSedaWatchersForChat(chatId) {
    for (const listeners of [sedaInitiatorListeners, sedaPeerListeners]) {
        const unsubscribe = listeners.get(chatId);
        if (unsubscribe) { try { unsubscribe(); } catch {} listeners.delete(chatId); }
    }
    resolveSedaKeyWaiters(chatId, null);
}

function resolveSedaKeyWaiters(chatId, key) {
    const waiters = sedaKeyWaiters.get(chatId);
    if (!waiters) return;
    for (const finish of [...waiters]) finish(key);
}

async function waitForSedaKey(chatId, timeoutMs = 15000) {
    const readSharedKey = async () => {
        const key = await DB.getChatKey(chatId).catch(() => null);
        if (key?.startsWith('SEDAKEY:') && await DB.isChatKeyShared(chatId).catch(() => false)) return key;
        return null;
    };

    const alreadyReady = await readSharedKey();
    if (alreadyReady) return alreadyReady;

    return await new Promise(resolve => {
        let timer = null;
        let settled = false;
        const waiters = sedaKeyWaiters.get(chatId) || new Set();
        const finish = key => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            waiters.delete(finish);
            if (!waiters.size) sedaKeyWaiters.delete(chatId);
            resolve(key?.startsWith('SEDAKEY:') ? key : null);
        };
        waiters.add(finish);
        sedaKeyWaiters.set(chatId, waiters);
        timer = setTimeout(() => finish(null), timeoutMs);

        // Recheck after registering to avoid a race with a just-completed handshake.
        readSharedKey().then(key => { if (key) finish(key); }).catch(() => {});
    });
}

function stopSedaHandshakeWatchers() {
    for (const listeners of [sedaInitiatorListeners, sedaPeerListeners]) {
        for (const [chatId, unsubscribe] of listeners) {
            try { unsubscribe(); } catch {}
            listeners.delete(chatId);
        }
    }
    for (const chatId of [...sedaKeyWaiters.keys()]) resolveSedaKeyWaiters(chatId, null);
}

function setDirectChatStatus(value = '') {
    const status = document.getElementById('chatStatus');
    if (status) status.textContent = value;
}

function watchSedaInitiatorHandshake(chatId) {
    if (!chatId || sedaInitiatorListeners.has(chatId)) return;
    const ref = doc(db, 'seda_handshakes', chatId);
    let unsubscribe = () => {};
    let busy = false;

    unsubscribe = onSnapshot(ref, async snapshot => {
        if (!snapshot.exists()) {
            unsubscribe();
            sedaInitiatorListeners.delete(chatId);
            resolveSedaKeyWaiters(chatId, null);
            return;
        }
        const data = snapshot.data();
        if (data.initiator !== authState.user?.uid
            || !data.peerPublicKey || !data.encryptedSedaKey || busy) return;

        busy = true;
        try {
            const saved = await DB.getECDHKeys(chatId);
            if (!saved?.privateKey) throw new Error('Не найден локальный ключ SEDA на этом устройстве');
            const privateKey = await crypto.subtle.importKey(
                'jwk',
                saved.privateKey,
                { name: 'ECDH', namedCurve: 'P-256' },
                true,
                ['deriveKey', 'deriveBits']
            );
            const shared = await deriveSharedKey(privateKey, await importPublicKey(data.peerPublicKey));
            const key = await aesDecrypt(data.encryptedSedaKey, shared);
            if (!key?.startsWith('SEDAKEY:')) throw new Error('Не удалось расшифровать ключ SEDA');

            await DB.saveChatKey(chatId, key, false, false, authState.user?.uid || null);
            await DB.markChatKeyShared(chatId);
            updateSedaRecoveryBackupIfConfigured(authState.user?.uid).catch(error =>
                console.warn('[SEDA recovery] Не удалось обновить резервную копию:', error?.message || error)
            );
            resolveSedaKeyWaiters(chatId, key);

            if (uiState.currentChatId === chatId) {
                uiState.currentChatKey = key;
                uiState.sedaSessionReady = true;
                setDirectChatStatus(document.getElementById('chatStatus')?.dataset.presence || '');
                await loadMessages();
            }

            await updateDoc(ref, {
                initiatorAck: true,
                initiatorAckAt: Date.now(),
                completed: true,
                expiresAt: null
            });
            
            unsubscribe();
            sedaInitiatorListeners.delete(chatId);
        } catch (error) {
            console.error('[SEDA initiator]', error);
            const code = error?.code ? ' (' + error.code + ')' : '';
            showToast('Не удалось установить соединение. Попробуйте ещё раз.', 'error', 5000);
        } finally {
            busy = false;
        }
    }, error => {
        console.error('[SEDA initiator listener]', error);
        const code = error?.code ? ' (' + error.code + ')' : '';
        showToast('Ошибка чтения SEDA handshake: ' + (error?.message || 'проверьте доступ Firestore') + code, 'error', 6000);
        unsubscribe();
        sedaInitiatorListeners.delete(chatId);
        resolveSedaKeyWaiters(chatId, null);
    });

    sedaInitiatorListeners.set(chatId, unsubscribe);
}

function watchSedaPeerHandshake(chatId) {
    if (!chatId || sedaPeerListeners.has(chatId)) return;
    const ref = doc(db, 'seda_handshakes', chatId);
    let unsubscribe = () => {};
    let busy = false;

    unsubscribe = onSnapshot(ref, async snapshot => {
        // Keep the listener on a missing deterministic document: the sender may create
        // the handshake after the chat thread itself appears in the recipient's list.
        if (!snapshot.exists()) return;
        const data = snapshot.data();
        if (data.peer !== authState.user?.uid) return;

        if (data.initiatorAck === true) {
            await deleteDoc(ref).catch(error => console.warn('[SEDA] cleanup:', error?.code || error));
            unsubscribe();
            sedaPeerListeners.delete(chatId);
            return;
        }

        const expired = Number(data.expiresAt) > 0 && Number(data.expiresAt) <= Date.now();
        if (expired || data.completed === true || data.peerPublicKey
            || !data.initiatorPublicKey || busy) return;

        busy = true;
        try {
            const pair = await generateECDHKeyPair();
            const publicKey = await exportPublicKey(pair);
            const privateKey = await exportPrivateKey(pair);
            const shared = await deriveSharedKey(
                pair.privateKey,
                await importPublicKey(data.initiatorPublicKey)
            );
            const key = serializeKey(generateSedaKey());
            const wrapped = await aesEncrypt(key, shared);

            await DB.saveECDHKeys(chatId, publicKey, privateKey);
            await DB.saveChatKey(chatId, key, false, false, authState.user?.uid || null);
            await DB.markChatKeyShared(chatId);
            updateSedaRecoveryBackupIfConfigured(authState.user?.uid).catch(error =>
                console.warn('[SEDA recovery] Не удалось обновить резервную копию:', error?.message || error)
            );

            await updateDoc(ref, {
                peerPublicKey: publicKey,
                encryptedSedaKey: wrapped,
                peerKeyStored: true
            });

            resolveSedaKeyWaiters(chatId, key);
            if (uiState.currentChatId === chatId) {
                uiState.currentChatKey = key;
                uiState.sedaSessionReady = true;
                setDirectChatStatus(document.getElementById('chatStatus')?.dataset.presence || '');
                await loadMessages();
            }
        } catch (error) {
            console.error('[SEDA responder]', error);
            const code = error?.code ? ' (' + error.code + ')' : '';
            showToast('Не удалось обработать ответ. Попробуйте ещё раз.', 'error', 5000);
        } finally {
            busy = false;
        }
    }, error => {
        console.error('[SEDA peer listener]', error);
        const code = error?.code ? ' (' + error.code + ')' : '';
        showToast('Ошибка чтения SEDA handshake: ' + (error?.message || 'проверьте доступ Firestore') + code, 'error', 6000);
        unsubscribe();
        sedaPeerListeners.delete(chatId);
        resolveSedaKeyWaiters(chatId, null);
    });

    sedaPeerListeners.set(chatId, unsubscribe);
}

export async function startSedaSessionListener() {
    if (uiState.sedaHandshakeUnsub) {
        try { uiState.sedaHandshakeUnsub(); } catch {}
        uiState.sedaHandshakeUnsub = null;
    }
    const uid = authState.user?.uid;
    if (!uid) return;

    try {
        const threads = await getDocs(query(
            collection(db, 'messages'),
            where('kind', '==', 'direct'),
            where('participants', 'array-contains', uid),
            limit(100)
        ));
        if (authState.user?.uid !== uid) return;
        for (const thread of threads.docs) {
            if (thread.id.startsWith('sedaultra_')) watchSedaPeerHandshake(thread.id);
        }
    } catch (error) {
        console.warn('[SEDA] Could not restore pending legacy handshakes:', error?.code || error);
    }
}
function startChatMetaListener(chat) {
    if (uiState.chatMetaUnsub) {
        try { uiState.chatMetaUnsub(); } catch {}
        uiState.chatMetaUnsub = null;
    }
    const status = document.getElementById('chatStatus');
    if (status) {
        status.textContent = 'не в сети';
        status.dataset.presence = 'offline';
    }
    const peerUid = chat?.uid;
    if (!peerUid) return;

    let peerActiveAt = 0;
    let peerOnlineFlag = false;
    const renderPeerPresence = () => {
        if (uiState.currentChat?.uid !== peerUid) return;
        const online = peerOnlineFlag && peerActiveAt > 0 &&
            Date.now() - peerActiveAt >= 0 &&
            Date.now() - peerActiveAt < 60000;
        const currentStatus = document.getElementById('chatStatus');
        if (currentStatus) currentStatus.dataset.presence = online ? 'online' : 'offline';
        setDirectChatStatus(online ? 'в сети' : 'не в сети');
    };
    const presenceTimer = setInterval(renderPeerPresence, 10000);
    const stopSnapshot = onSnapshot(doc(db, 'presence', peerUid), snapshot => {
        if (uiState.currentChat?.uid !== peerUid) return;
        const data = snapshot.exists() ? snapshot.data() : {};
        peerActiveAt = Number(data.activeAt || 0);
        peerOnlineFlag = data.online === true;
        renderPeerPresence();
    }, error => {
        console.debug('[Presence] Peer status listener failed:', error?.code || error);
        if (uiState.currentChat?.uid === peerUid) {
            const currentStatus = document.getElementById('chatStatus');
            if (currentStatus) currentStatus.dataset.presence = 'unknown';
            setDirectChatStatus('');
        }
    });
    uiState.chatMetaUnsub = () => {
        clearInterval(presenceTimer);
        stopSnapshot();
    };
}

let typingLastSentAt = 0;
let typingLastChatId = null;

export async function notifyTyping() {
    const uid = authState.user?.uid;
    const chatId = uiState.currentChatId;
    if (!uid || !uiState.currentChat?.uid || !chatId) return;

    if (uiState.typingTimeout) clearTimeout(uiState.typingTimeout);
    if (typingLastChatId !== chatId) {
        typingLastChatId = chatId;
        typingLastSentAt = 0;
    }

    const now = Date.now();
    // Input fires for every keystroke. Publish at most once per 1.2 seconds,
    // while extending the idle timeout on every keystroke.
    if (now - typingLastSentAt >= 1200) {
        typingLastSentAt = now;
        const typingUntil = now + 2000;
        Promise.all([
            updateDoc(doc(db, 'users', uid), { typing: true, typingUntil }).catch(() => {}),
            setDoc(doc(db, 'presence', uid), {
                uid, typing: true, typingUntil, updatedAt: serverTimestamp()
            }, { merge: true }).catch(() => {})
        ]).catch(() => {});
    }

    uiState.typingTimeout = setTimeout(() => {
        uiState.typingTimeout = null;
        updateDoc(doc(db, 'users', uid), {
            typing: false,
            typingUntil: 0
        }).catch(() => {});
        setDoc(doc(db, 'presence', uid), {
            uid,
            typing: false,
            typingUntil: 0,
            updatedAt: serverTimestamp()
        }, { merge: true }).catch(() => {});
        if (typingLastChatId === chatId) {
            typingLastChatId = null;
            typingLastSentAt = 0;
        }
    }, 2000);
}

async function purgeThreadMessages(chatId) {
    const messagesRef = collection(db, 'messages', chatId, 'msgs');
    let removed = 0;
    while (true) {
        const snapshot = await getDocs(query(messagesRef, limit(400)));
        if (snapshot.empty) break;
        // Clean nested SEDA chunks and legacy Storage objects before removing message docs.
        for (const messageDoc of snapshot.docs) {
            const message = messageDoc.data();
            await deleteFirestoreAttachmentChunks(chatId, messageDoc.id);
            const path = typeof message.attachment?.path === 'string' ? message.attachment.path : null;
            if (path) {
                try { await deleteObject(storageRef(storage, path)); }
                catch (error) {
                    if (error?.code !== 'storage/object-not-found') throw error;
                }
            }
        }
        const batch = writeBatch(db);
        snapshot.docs.forEach(messageDoc => batch.delete(messageDoc.ref));
        await batch.commit();
        removed += snapshot.size;
    }
    await DB.clearCachedAttachmentsForChat(chatId).catch(() => {});
    return removed;
}

export async function clearChatById(uid, _unused = '', explicitChatId = '', kind = 'chat') {
    const chatId = explicitChatId || 'sedaultra_' + [authState.user.uid, uid].sort().join('_');
    if (!authState.user?.uid || !chatId) return false;
    if (!confirm('Полностью очистить историю у всех участников? Сообщения и вложения будут удалены без возможности восстановления.')) return false;
    try {
        const removed = await purgeThreadMessages(chatId);
        await DB.clearCachedMessages(chatId);
        if (uiState.currentChatId === chatId) await loadMessages();
        showToast('История очищена у всех. Удалено сообщений: ' + removed, 'success', 4500);
        return true;
    } catch (error) {
        console.error('[Chat clear for everyone]', error);
        showToast('Не удалось полностью очистить историю. Проверьте Firestore / Storage Rules.', 'error', 5000);
        return false;
    }
}

export async function deleteChatById(peerUid) {
    const currentUid = authState.user?.uid;
    if (!currentUid || !peerUid) return false;
    const chatId = 'sedaultra_' + [currentUid, peerUid].sort().join('_');
    if (!confirm('Удалить чат у всех участников вместе со всей историей? Это действие нельзя отменить.')) return false;
    try {
        // Remove the handshake before its parent thread so the peer listener
        // receives a normal missing-document snapshot instead of permission-denied.
        stopSedaWatchersForChat(chatId);
        const handshakeRef = doc(db, 'seda_handshakes', chatId);
        const handshakeSnap = await getDoc(handshakeRef);
        if (handshakeSnap.exists()) await deleteDoc(handshakeRef);
        await DB.deleteECDHKeys(chatId).catch(() => {});
        await DB.deleteChatKey(chatId).catch(() => {});
        await purgeThreadMessages(chatId);
        const threadRef = doc(db, 'messages', chatId);
        await deleteDoc(threadRef);
        await DB.clearCachedMessages(chatId);

        // Remove the conversation entry from both participant profiles where rules permit it.
        const participants = [currentUid, peerUid];
        let peerListUpdated = true;
        for (const ownerUid of participants) {
            try {
                const userRef = doc(db, 'users', ownerUid);
                const userSnap = ownerUid === currentUid
                    ? null
                    : await getDoc(userRef);
                const source = ownerUid === currentUid
                    ? authState.userData
                    : (userSnap?.exists() ? userSnap.data() : null);
                if (!source) continue;
                const chats = ensureArray(source.chats).filter(chat => chat.uid !== (ownerUid === currentUid ? peerUid : currentUid));
                await updateDoc(userRef, { chats });
                if (ownerUid === currentUid) {
                    authState.userData.chats = chats;
                    await DB.Lists.setChats(currentUid, chats);
                }
            } catch (error) {
                if (ownerUid !== currentUid) peerListUpdated = false;
                else throw error;
            }
        }
        chatVisibilityMarkerCache.delete(currentUid + ':' + chatId);
        if (uiState.currentChatId === chatId) closeChat();
        await loadChats();
        showToast(peerListUpdated
            ? 'Чат и история удалены у всех участников'
            : 'История и чат удалены. Список второго участника обновится после синхронизации.',
            peerListUpdated ? 'success' : 'warning', 5000);
        return true;
    } catch (error) {
        console.error('[Chat delete for everyone]', error);
        showToast('Не удалось удалить чат полностью. Проверьте Firestore / Storage Rules.', 'error', 5000);
        return false;
    }
}
export async function clearCurrentChat(){if(!uiState.currentChatId||!authState.user?.uid)return;const kind=uiState.currentChannel?'channel':uiState.currentGroup?'group':'chat';await clearChatById(uiState.currentChat?.uid||'','',uiState.currentChatId,kind);}
export async function deleteCurrentChat() {
    if (!uiState.currentChat) return;
    const deleted = await deleteChatById(uiState.currentChat.uid);
    if (deleted) closeChat();
}

export async function openChatWithContact(contact) {
    if (!contact?.uid || !authState.user?.uid) return;
    const uid = authState.user.uid;
    let chats = ensureArray(authState.userData?.chats);
    let chat = chats.find(item => item.uid === contact.uid && !item.isGroup);

    if (!chat) {
        chat = {
            uid: contact.uid,
            globalId: contact.globalId || '',
            nickname: contact.nickname || '',
            firstName: contact.firstName || '',
            lastName: contact.lastName || '',
            displayName: contact.displayName || '',
            email: contact.email || '',
            avatar: contact.avatar || null,
            mood: contact.mood || null,
            isGroup: false,
            unread: false,
            lastMessage: '',
            lastMessageTime: null
        };
        chats = [...chats, chat];
        authState.userData.chats = chats;
        DB.Lists.setChats(uid, chats).catch(error =>
            console.warn('[Chat open] Local list cache unavailable:', error?.message || error)
        );
        updateDoc(doc(db, 'users', uid), { chats }).catch(error =>
            console.warn('[Chat open] Could not sync contact chat list:', error?.code || error)
        );
    }

    // Removing a local hide marker is best-effort. It must not delay opening
    // the chat when the marker read/write is slow or temporarily unavailable.
    (async () => {
        try {
            const chatId = chat.threadId || ('sedaultra_' + [uid, contact.uid].sort().join('_'));
            const hideRef = doc(db, 'chat_clears', uid, 'items', chatId);
            const hideSnap = await getDoc(hideRef);
            if (hideSnap.exists() && hideSnap.data().hidden === true) {
                await updateDoc(hideRef, { hidden: false, updatedAt: serverTimestamp() });
                chatVisibilityMarkerCache.delete(uid + ':' + chatId);
            }
        } catch (error) {
            console.debug('[Chat open] Could not clear local hide marker:', error?.code || '');
        }
    })();

    await selectChat(chat);
    loadChats();
    switchTab('chats');
}
let tabTransitionSequence = 0;
const tabMotionHandlers = new WeakMap();

export function switchTab(tab) {
    const tabs = document.querySelectorAll('.bottom-navigation .tab');
    const panes = document.querySelectorAll('.tab-pane');
    const map = { chats: 0, channels: 1, contacts: 3 };
    const idx = map[tab];
    const pane = document.getElementById(tab + 'Pane');
    if (!pane) return;

    const sequence = ++tabTransitionSequence;
    const outgoing = document.querySelector('.tab-pane.active:not(.ice-tab-exit)') ||
        document.querySelector('.tab-pane.active');
    panes.forEach(item => {
        const previousHandler = tabMotionHandlers.get(item);
        if (previousHandler) {
            item.removeEventListener('animationend', previousHandler);
            tabMotionHandlers.delete(item);
        }
    });

    tabs.forEach((item, index) => {
        item.classList.toggle('active', index === idx);
        item.setAttribute('aria-selected', String(index === idx));
    });

    panes.forEach(item => {
        if (item !== outgoing && item !== pane) {
            item.classList.remove('active', 'ice-tab-enter', 'ice-tab-exit');
            item.setAttribute('aria-hidden', 'true');
        }
    });

    if (outgoing && outgoing !== pane) {
        outgoing.classList.remove('ice-tab-enter', 'ice-tab-exit');
        outgoing.setAttribute('aria-hidden', 'true');
        void outgoing.offsetWidth;
        outgoing.classList.add('ice-tab-exit');
        const finishOutgoing = event => {
            if (event.target !== outgoing) return;
            outgoing.classList.remove('active', 'ice-tab-exit');
            outgoing.removeEventListener('animationend', finishOutgoing);
            tabMotionHandlers.delete(outgoing);
        };
        tabMotionHandlers.set(outgoing, finishOutgoing);
        outgoing.addEventListener('animationend', finishOutgoing);
        setTimeout(() => {
            if (sequence === tabTransitionSequence) outgoing.classList.remove('active', 'ice-tab-exit');
        }, 470);
    }

    pane.classList.remove('ice-tab-exit', 'ice-tab-enter');
    pane.classList.add('active');
    pane.setAttribute('aria-hidden', 'false');
    void pane.offsetWidth;
    pane.classList.add('ice-tab-enter');
    const finishIncoming = event => {
        if (event.target !== pane) return;
        pane.classList.remove('ice-tab-enter');
        pane.removeEventListener('animationend', finishIncoming);
        tabMotionHandlers.delete(pane);
    };
    tabMotionHandlers.set(pane, finishIncoming);
    pane.addEventListener('animationend', finishIncoming);
    setTimeout(() => {
        if (sequence === tabTransitionSequence) pane.classList.remove('ice-tab-enter');
    }, 470);

    if (tab === 'chats') loadChats(true);
    else if (tab === 'channels') loadChannels();
    else if (tab === 'contacts') loadContacts(true);
}

// One horizontal gesture system for the tab rail and the full-screen chat.
(() => {
    if (window.__icebergSwipeNavigationReady) return;
    window.__icebergSwipeNavigationReady = true;
    let start = null;

    document.addEventListener('touchstart', event => {
        const touch = event.changedTouches?.[0];
        if (!touch) return;
        const target = event.target;
        const tabArea = target.closest?.('.tab-content');
        const chatScreen = target.closest?.('#chatScreen.chat-screen.show-on-mobile');
        if (tabArea) {
            start = { x: touch.clientX, y: touch.clientY, mode: 'tabs' };
        } else if (chatScreen && !target.closest?.('.chat-input-area, input, textarea, button, [contenteditable="true"], .ice-incoming-island')) {
            start = { x: touch.clientX, y: touch.clientY, mode: 'chat' };
        } else {
            start = null;
        }
    }, { passive: true });

    document.addEventListener('touchend', event => {
        const touch = event.changedTouches?.[0];
        if (!touch || !start) return;
        const dx = touch.clientX - start.x;
        const dy = touch.clientY - start.y;
        const mode = start.mode;
        start = null;
        if (Math.abs(dy) > 76 || Math.abs(dx) < (mode === 'tabs' ? 58 : 96)) return;

        if (mode === 'chat' && dx > 0) {
            closeChat();
            return;
        }
        if (mode === 'tabs') {
            const order = ['chats', 'channels', 'contacts'];
            const activeId = document.querySelector('.tab-pane.active')?.id;
            const current = order.indexOf((activeId || '').replace('Pane', ''));
            if (current < 0) return;
            const next = dx < 0 ? Math.min(order.length - 1, current + 1) : Math.max(0, current - 1);
            if (next !== current) switchTab(order[next]);
        }
    }, { passive: true });

    document.addEventListener('touchcancel', () => { start = null; }, { passive: true });
})();

// Remember the tapped rounded row so the chat can expand from that exact point.
let lastChatLaunchOrigin = null;
let chatCloseSequence = 0;
let activeChatRevealAnimation = null;
let activeChatRevealEdge = null;
let activeChatRevealEdgeAnimation = null;
document.addEventListener('pointerdown', event => {
    const row = event.target.closest?.('.chat-item, .group-item, .channel-item');
    if (!row) return;
    const rect = row.getBoundingClientRect();
    lastChatLaunchOrigin = { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
}, true);

function setChatLaunchOriginFromElement(element) {
    if (!element?.getBoundingClientRect) return;
    const rect = element.getBoundingClientRect();
    lastChatLaunchOrigin = { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
}

let autoDeleteInterval = null;

export async function setAutoDelete(hours) {
    uiState.autoDeleteHours = hours;
    await updateDoc(doc(db, 'users', authState.user.uid), { autoDeleteHours: hours });
    if (authState.userData) authState.userData.autoDeleteHours = hours;
    closeAutoDelete();
    applyAutoDelete();
    showToast('✅ Автоудаление: ' + (hours === 0 ? 'выкл' : hours + 'ч'), 'success');
}

export function applyAutoDelete() {
    if (autoDeleteInterval) clearInterval(autoDeleteInterval);
    if (uiState.autoDeleteHours > 0) {
        autoDeleteInterval = setInterval(async () => {
            const chatId = uiState.currentChatId;
            const uid = authState.user?.uid;
            if (!chatId || !uid) return;
            try {
                // Auto-delete is a per-user history window. Never attempt to erase
                // messages authored by other participants or fail an entire batch.
                const cutoffMs = Date.now() - uiState.autoDeleteHours * 3600000;
                const previousCutoff = await getHistoryClearedAt(chatId);
                if (cutoffMs <= previousCutoff) return;
                await setDoc(doc(db, 'chat_clears', uid, 'items', chatId), {
                    clearedAt: Timestamp.fromMillis(cutoffMs),
                    updatedAt: serverTimestamp()
                }, { merge: true });
                await DB.clearCachedMessages(chatId);
                if (uiState.currentChatId === chatId) await loadMessages();
            } catch (err) {
                console.warn('[Auto-delete] Не удалось обновить окно истории:', err);
            }
        }, 60000);
    }
}

export function openAutoDelete() {
    for (const opt of AUTO_DELETE_OPTIONS) {
        const el = document.getElementById('ad-' + opt.hours);
        if (el) el.textContent = uiState.autoDeleteHours === opt.hours ? '✓' : '';
    }
    const main = document.getElementById('settingsMainContent');
    const pane = document.getElementById('autoDeletePane');
    const title = document.getElementById('settingsModalTitle');
    if (main) main.hidden = true;
    if (pane) pane.hidden = false;
    if (title) title.textContent = 'Автоудаление';
}

export function closeAutoDelete() {
    const main = document.getElementById('settingsMainContent');
    const pane = document.getElementById('autoDeletePane');
    const title = document.getElementById('settingsModalTitle');
    if (main) main.hidden = false;
    if (pane) pane.hidden = true;
    if (title) title.textContent = 'Настройки';
}

export {
    escapeHtml, formatTime, formatBytes, closeActionBar,
    loadMessages as reloadMessages
};
