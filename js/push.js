

import { db, auth, getMessagingInstance, VAPID_KEY } from './config.js';
import { doc, updateDoc, arrayUnion, arrayRemove, getDoc } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js";
import { onMessage } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-messaging.js";

// ===================================================================
// СОСТОЯНИЕ
// ===================================================================
let foregroundUnsub = null;
let currentToken = null;
let currentTokenUid = null;

async function getFcmServiceWorkerRegistration() {
    let registration = await navigator.serviceWorker.getRegistration('./fcm/');
    if (!registration) {
        registration = await navigator.serviceWorker.register('./firebase-messaging-sw.js', { scope: './fcm/' });
    }

    if (!registration.active) {
        const worker = registration.installing || registration.waiting;
        if (!worker) throw new Error('FCM service worker is not active');

        await new Promise((resolve, reject) => {
            const timeout = setTimeout(() => {
                cleanup();
                reject(new Error('FCM service worker activation timed out'));
            }, 15000);
            const checkState = () => {
                if (registration.active) {
                    cleanup();
                    resolve();
                } else if (worker.state === 'redundant') {
                    cleanup();
                    reject(new Error('FCM service worker became redundant'));
                }
            };
            const cleanup = () => {
                clearTimeout(timeout);
                worker.removeEventListener('statechange', checkState);
            };
            worker.addEventListener('statechange', checkState);
            checkState();
        });
    }

    if (!registration.active) throw new Error('FCM service worker is not active');
    return registration;
}

// ===================================================================
// РЕГИСТРАЦИЯ ОСНОВНОГО PWA SW И ОТДЕЛЬНОГО FCM SW
// Одинаковый scope у двух скриптов приводит к замене одного service worker другим.
// ===================================================================
export async function registerServiceWorkers() {
    if (!('serviceWorker' in navigator)) {
        console.warn('[SW] Service Worker не поддерживается');
        return { main: null, fcm: null };
    }

    let mainReg = null;
    let fcmReg = null;

    // Регистрируем независимо: отсутствие необязательного sw.js не должно блокировать FCM SW.
    try {
        mainReg = await navigator.serviceWorker.register('./sw.js', { scope: './' });
        console.log('[SW] Основной зарегистрирован:', mainReg.scope);
    } catch (e) {
        console.warn('[SW] Основной SW не зарегистрирован (sw.js отсутствует или недоступен):', e);
    }

    try {
        fcmReg = await navigator.serviceWorker.register('./firebase-messaging-sw.js', { scope: './fcm/' });
        console.log('[SW] FCM зарегистрирован:', fcmReg.scope);
    } catch (e) {
        console.warn('[SW] FCM SW не зарегистрирован:', e);
    }

    return { main: mainReg, fcm: fcmReg };
}

// ===================================================================
// ЗАПРОС РАЗРЕШЕНИЯ + ПОЛУЧЕНИЕ ТОКЕНА
// ===================================================================
export async function initPushNotifications() {
    if (!('Notification' in window)) {
        console.warn('[Push] Notification API не поддерживается');
        return { success: false, error: 'not_supported' };
    }

    // Call requestPermission before any await so iOS Safari can associate it
    // with the user's tap on the Settings button.
    let permission = Notification.permission;
    if (permission === 'default') {
        permission = await Notification.requestPermission();
    }
    if (permission !== 'granted') {
        console.log('[Push] Разрешение не выдано:', permission);
        return { success: false, error: 'permission_denied' };
    }

    const messaging = await getMessagingInstance();
    if (!messaging) {
        console.warn('[Push] Messaging недоступен');
        return { success: false, error: 'messaging_unavailable' };
    }

    // Дайте браузеру время активировать SW: ранний getToken часто падает в PWA/iOS.
    try {
        if (!('serviceWorker' in navigator)) {
            return { success: false, error: 'service_worker_unavailable' };
        }
        await new Promise(resolve => setTimeout(resolve, 3000));
        const registration = await getFcmServiceWorkerRegistration();

        const { getToken } = await import("https://www.gstatic.com/firebasejs/10.8.0/firebase-messaging.js");
        let token = null;
        let lastError = null;
        for (let attempt = 0; attempt < 2; attempt++) {
            try {
                token = await getToken(messaging, {
                    vapidKey: VAPID_KEY,
                    ...(registration ? { serviceWorkerRegistration: registration } : {})
                });
                if (token) break;
            } catch (e) {
                lastError = e;
                if (attempt === 0) await new Promise(resolve => setTimeout(resolve, 2000));
            }
        }
        if (!token && lastError) throw lastError;

        if (!token) {
            return { success: false, error: 'no_token' };
        }

        currentToken = token;
        console.log('[Push] Токен получен:', token.substring(0, 20) + '...');

        // Сохраняем токен в Firestore
        if (auth.currentUser) {
            currentTokenUid = auth.currentUser.uid;
            await saveTokenToFirestore(auth.currentUser.uid, token);
        }

        // Слушаем foreground-сообщения
        subscribeForegroundMessages(messaging);

        return { success: true, token };
    } catch (e) {
        console.error('[Push] Ошибка получения токена:', e);
        return { success: false, error: e.message };
    }
}

// ===================================================================
// СОХРАНЕНИЕ ТОКЕНА В FIRESTORE
// ===================================================================
async function saveTokenToFirestore(uid, token) {
    if (auth.currentUser?.uid === uid) currentTokenUid = uid;
    const ref = doc(db, 'users', uid);
    // arrayUnion avoids a read-modify-write race between the user's devices.
    // Do not swallow permission errors: the UI must report a token that was
    // obtained locally but never registered on the server.
    await updateDoc(ref, {
        fcmTokens: arrayUnion(token),
        fcmTokenUpdatedAt: new Date()
    });
    console.log('[Push] Токен сохранён в Firestore');
    return true;
}

export async function removeTokenFromFirestore(uid, token) {
    try {
        await updateDoc(doc(db, 'users', uid), {
            fcmTokens: arrayRemove(token)
        });
        return true;
    } catch (e) {
        console.error('[Push] Ошибка удаления токена:', e);
        return false;
    }
}

// ===================================================================
// FOREGROUND-СООБЩЕНИЯ
// Показываем уведомление ТОЛЬКО если вкладка свёрнута (Вариант A)
// ===================================================================
function subscribeForegroundMessages(messaging) {
    if (foregroundUnsub) foregroundUnsub();

    foregroundUnsub = onMessage(messaging, (payload) => {
        console.log('[Push] Foreground-сообщение:', payload);

        // Suppress only when the recipient is already reading this exact chat.
        // Other chats should still produce a system notification while Iceberg is open.
        const activeChatId = window.__iceberg?.uiState?.currentChatId;
        if (document.visibilityState === 'visible' && activeChatId === payload.data?.chatId) {
            console.log('[Push] Пользователь уже находится в этом чате — уведомление пропущено');
            return;
        }

        const title = payload.notification?.title
            || payload.data?.title
            || 'Айсберг';
        const body = payload.notification?.body
            || payload.data?.body
            || 'Новое сообщение';

        showNotification({
            title,
            body,
            chatId: payload.data?.chatId,
            senderId: payload.data?.senderId,
            url: payload.data?.url || './'
        });
    });
}

// ===================================================================
// ПОКАЗ УВЕДОМЛЕНИЯ
// ===================================================================
export async function showNotification({ title, body, chatId, senderId, url }) {
    if (Notification.permission !== 'granted') return;

    const icon = 'https://i.ibb.co/8JY0bXs/IMG-0335.jpg';
    const options = {
        body,
        icon,
        badge: icon,
        tag: chatId || 'iceberg_message',
        renotify: true,
        vibrate: [200, 100, 200],
        data: { chatId, senderId, url: url || './' }
    };

    // Через SW (если доступен) — работает надёжнее
    if ('serviceWorker' in navigator) {
        const reg = await navigator.serviceWorker.getRegistration('./');
        if (reg && reg.showNotification) {
            await reg.showNotification(title, options);
            return;
        }
    }

    // Fallback — напрямую
    const n = new Notification(title, options);
    n.onclick = () => {
        window.focus();
        if (url) window.location.href = url;
        n.close();
    };
}

// ===================================================================
// ОТПИСКА
// ===================================================================
export async function cleanupPush() {
    if (foregroundUnsub) {
        foregroundUnsub();
        foregroundUnsub = null;
    }

    const uid = currentTokenUid;
    const token = currentToken;
    currentToken = null;
    currentTokenUid = null;

    // Token removal is optional cleanup; do not let a blocked Firestore write
    // prevent Firebase Auth sign-out or local session reset.
    if (uid && token && auth.currentUser?.uid === uid) {
        removeTokenFromFirestore(uid, token).catch(error =>
            console.warn('[Push] Не удалось удалить токен:', error?.code || error)
        );
    }
}

// ===================================================================
// ОБНОВЛЕНИЕ ТОКЕНА ПРИ СМЕНЕ ПОЛЬЗОВАТЕЛЯ
// ===================================================================
export async function refreshTokenForUser(uid) {
    // Do not prompt on page load. Only refresh a previously authorized subscription.
    if (!('Notification' in window) || Notification.permission !== 'granted') return;
    const messaging = await getMessagingInstance();
    if (!messaging) return;

    try {
        if (!('serviceWorker' in navigator)) return;
        const { getToken } = await import("https://www.gstatic.com/firebasejs/10.8.0/firebase-messaging.js");
        const registration = await getFcmServiceWorkerRegistration();
        const token = await getToken(messaging, {
            vapidKey: VAPID_KEY,
            serviceWorkerRegistration: registration
        });
        if (token) {
            subscribeForegroundMessages(messaging);
            currentToken = token;
            if (auth.currentUser?.uid === uid) {
                currentTokenUid = uid;
                await saveTokenToFirestore(uid, token);
            }
        }
    } catch (e) {
        console.warn('[Push] refreshToken error:', e);
    }
}

// ===================================================================
// ПОДПИСКА НА КЛИК ПО УВЕДОМЛЕНИЮ (внутри приложения)
// ===================================================================
if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (event) => {
        const data = event.data || {};
        if (data.type === 'NOTIFICATION_CLICK' && data.chatId) {
            // Навигация — обработаем в app.js
            window.dispatchEvent(new CustomEvent('iceberg:notification-click', { detail: data }));
        }
    });
}
