// ==================================================================
// js/config.js — Конфигурация, Firebase, константы
// ==================================================================

import { initializeApp } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-app.js";
import { getAuth, browserLocalPersistence, setPersistence } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-auth.js";
import {
    initializeFirestore,
    getFirestore,
    persistentLocalCache,
    persistentMultipleTabManager,
    memoryLocalCache
} from "https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js";
import { getMessaging, isSupported as fcmIsSupported } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-messaging.js";
import { getStorage } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-storage.js";

// ---- Firebase config ----
export const firebaseConfig = {
    apiKey: "AIzaSyA6GGJxAiao77U7_9mBUEjftmS_FnSWbIw",
    authDomain: "glob-data.firebaseapp.com",
    projectId: "glob-data",
    storageBucket: "glob-data.firebasestorage.app",
    messagingSenderId: "122757049174",
    appId: "1:122757049174:web:ebb425edd0e1a8ea9a44f7"
};

// ---- VAPID-ключ (Web Push) ----
export const VAPID_KEY = "BEnmpa3bvi8ihRD7Vbaame6WVnbApKK-r8Yldae15gv_G5onvwaZo5Z-u0Sjd-COfyp_kvjPel77D_OL77I1SMg";

// ---- Инициализация ----
export const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
setPersistence(auth, browserLocalPersistence).catch(console.error);

// iOS Safari and every iOS browser shell use WebKit. Firestore 10.8.0 has
// a known Safari IndexedDB-cache stall that can leave the initial profile read
// pending forever. Iceberg keeps its own IndexedDB cache for chats, messages and
// SEDA keys, so use Firestore's memory cache on iOS to keep network reads alive.
// Other browsers retain persistent multi-tab caching, with a safe memory fallback
// when IndexedDB persistence is unavailable (private mode, quota or browser policy).
function isIOSWebKit() {
    if (typeof navigator === 'undefined') return false;
    return /iPhone|iPad|iPod/i.test(navigator.userAgent)
        || (navigator.platform === 'MacIntel' && Number(navigator.maxTouchPoints || 0) > 1);
}

function createFirestoreInstance() {
    if (isIOSWebKit()) {
        console.info('[Firebase] iOS/WebKit: Firestore memory cache enabled; Iceberg local cache remains active');
        return initializeFirestore(app, { localCache: memoryLocalCache() });
    }

    try {
        return initializeFirestore(app, {
            localCache: persistentLocalCache({
                tabManager: persistentMultipleTabManager()
            })
        });
    } catch (error) {
        console.warn('[Firebase] Persistent Firestore cache unavailable; using memory cache:', error?.code || error);
        try {
            return initializeFirestore(app, { localCache: memoryLocalCache() });
        } catch (fallbackError) {
            // If initialization already created the default instance before failing,
            // retrieve it instead of preventing every app module from importing.
            console.error('[Firebase] Firestore fallback initialization failed:', fallbackError);
            return getFirestore(app);
        }
    }
}

export const db = createFirestoreInstance();

export const storage = getStorage(app);


// ---- Messaging (инициализируется лениво, чтобы не падать в Safari) ----
let _messaging = null;
export async function getMessagingInstance() {
    if (_messaging) return _messaging;
    try {
        if (await fcmIsSupported()) {
            _messaging = getMessaging(app);
            return _messaging;
        }
    } catch (e) {
        console.warn("[FCM] Messaging не поддерживается:", e);
    }
    return null;
}

// ===================================================================
// КОНСТАНТЫ
// ===================================================================
export const APP_VERSION = "2.1.0";
export const APP_NAME = "Айсберг";
export const APP_LOGO = "https://i.ibb.co/8JY0bXs/IMG-0335.jpg";

export const STICKERS = [
    '🐱','🐶','🐼','🦊','🐻','🐨','🐸','🐷','🐵','🦁','🐯','🐮','🐰','🐹','🐭','🐿️','🦔','🦇','🐺','🦝',
    '🍕','🍔','🍟','🌮','🍿','🍩','🍪','🍰','🍫','🍭',
    '⚽','🏀','🎮','🎯','🎲','🎸','🎧','📚','✏️','💡',
    '❤️','💚','💙','💜','🧡','💛','⭐','✨','🔥','💧',
    '😀','😂','🤣','😍','😎','🤔','😴','🥳','😭','😡',
    '👍','👎','👏','🙏','💪','🤝','✌️','🤞','👋','🫡'
];

export const REACTION_EMOJIS = ['👍','❤️','😂','🔥','😮','😢','🙏','🎉'];

export const MAX_MEDIA_SIZE = 25 * 1024 * 1024; // 25 MiB; direct chat attachments are stored encrypted in Firebase Storage
export const MAX_PHOTO_DIMENSION = 1600;
export const MAX_STORIES = 5;
export const STORY_LIFETIME = 24 * 60 * 60 * 1000; // 24 часа

export const RATE_LIMIT = {
    messages: { count: 8, windowMs: 3000 },   // 8 сообщений за 3 сек
    media:    { count: 3, windowMs: 3000 },   // 3 медиа за 3 сек
    reactions:{ count: 15, windowMs: 5000 }
};

export const CACHE_TTL = {
    profile:  30 * 60 * 1000,     // профиль — 30 минут
    contacts: 10 * 60 * 1000,     // контакты — 10 минут
    chats:    2  * 60 * 1000,     // список чатов — 2 минуты
    messages: 5  * 60 * 1000      // сообщения чата — 5 минут
};

export const THEMES = ['dark','light','rose','blue'];
export const AUTO_DELETE_OPTIONS = [
    { hours: 0,   label: 'Выключено' },
    { hours: 24,  label: '24 часа' },
    { hours: 168, label: '7 дней' },
    { hours: 720, label: '30 дней' }
];
