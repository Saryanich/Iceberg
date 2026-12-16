const { initializeApp } = require('firebase-admin/app');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const { getMessaging } = require('firebase-admin/messaging');
const { onDocumentWritten } = require('firebase-functions/v2/firestore');
const logger = require('firebase-functions/logger');

initializeApp();
const db = getFirestore();
const messaging = getMessaging();

const INVALID_TOKEN_CODES = new Set([
  'messaging/invalid-registration-token',
  'messaging/registration-token-not-registered'
]);
const DISPATCH_LEASE_MS = 120000;

function memberUids(data, fields, senderUid) {
  const found = new Set();
  for (const field of fields) {
    const values = Array.isArray(data?.[field]) ? data[field] : [];
    for (const value of values) {
      const uid = typeof value === 'string' ? value : value?.uid;
      if (typeof uid === 'string' && uid && uid !== senderUid) found.add(uid);
    }
  }
  if (typeof data?.createdBy === 'string' && data.createdBy !== senderUid) {
    found.add(data.createdBy);
  }
  return [...found];
}

async function getRecipientUids(thread, senderUid, chatId) {
  // Current direct-chat IDs contain both Firebase UIDs. Use this as a safe
  // compatibility fallback for older thread documents with incomplete metadata.
  const isDirectChat = String(chatId || '').startsWith('sedaultra_')
    || thread.kind === 'direct'
    || thread.kind === 'seda';
  if (isDirectChat) {
    const participants = Array.isArray(thread.participants)
      ? thread.participants.filter(uid => typeof uid === 'string' && uid)
      : [];
    if (participants.length === 2 && participants.includes(senderUid)) {
      return participants.filter(uid => uid !== senderUid);
    }

    const idParts = String(chatId || '').startsWith('sedaultra_')
      ? String(chatId).slice('sedaultra_'.length).split('_')
      : [];
    if (idParts.length === 2 && idParts.includes(senderUid)) {
      return idParts.filter(uid => uid !== senderUid);
    }
    return [];
  }

  if (thread.kind === 'group' && thread.resourceId) {
    const groupSnap = await db.doc('groups/' + thread.resourceId).get();
    if (!groupSnap.exists) return [];
    return memberUids(groupSnap.data(), ['memberIds', 'members', 'adminIds'], senderUid);
  }

  if (thread.kind === 'channel' && thread.resourceId) {
    const channelSnap = await db.doc('channels/' + thread.resourceId).get();
    if (!channelSnap.exists) return [];
    return memberUids(channelSnap.data(), ['memberIds', 'members', 'admins'], senderUid);
  }

  return [];
}

async function claimDispatch(messageId, recipientUid) {
  const id = messageId + '_' + recipientUid;
  const ref = db.doc('push_dispatches/' + id);
  const now = Date.now();
  return await db.runTransaction(async transaction => {
    const snapshot = await transaction.get(ref);
    const previous = snapshot.exists ? snapshot.data() : null;
    if (previous?.status === 'sent' || previous?.status === 'no-tokens') return null;
    const leaseUntil = Number(previous?.leaseUntilMillis || 0);
    if (previous?.status === 'sending' && leaseUntil > now) return null;

    transaction.set(ref, {
      messageId,
      recipientUid,
      status: 'sending',
      attempts: Number(previous?.attempts || 0) + 1,
      leaseUntilMillis: now + DISPATCH_LEASE_MS,
      updatedAt: FieldValue.serverTimestamp()
    });
    return ref;
  });
}

async function sendRecipientNotification(messageId, chatId, senderUid, recipientUid, message) {
  const dispatchRef = await claimDispatch(messageId, recipientUid);
  if (!dispatchRef) return;

  try {
    const userSnap = await db.doc('users/' + recipientUid).get();
    if (!userSnap.exists) {
      await dispatchRef.update({
        status: 'no-tokens',
        leaseUntilMillis: 0,
        updatedAt: FieldValue.serverTimestamp()
      });
      return;
    }

    const tokens = [...new Set(
      Array.isArray(userSnap.data()?.fcmTokens)
        ? userSnap.data().fcmTokens.filter(token => typeof token === 'string' && token.length > 20)
        : []
    )].slice(0, 100);

    if (!tokens.length) {
      await dispatchRef.update({
        status: 'no-tokens',
        leaseUntilMillis: 0,
        updatedAt: FieldValue.serverTimestamp()
      });
      return;
    }

    const isAttachment = message.mediaEncrypted === true || !!message.attachment
      || ['photo', 'video', 'audio', 'file'].includes(message.type);
    // Data-only on purpose. With a `notification` block the Firebase Web SDK
    // displays its own notification AND runs onBackgroundMessage, which showed
    // every push twice and swallowed the click (the SDK stops propagation, so
    // the chat was never selected). The service worker renders one notification.
    const response = await messaging.sendEachForMulticast({
      tokens,
      data: {
        type: 'ICEBERG_NEW_MESSAGE',
        title: 'Айсберг',
        body: isAttachment ? 'Новое зашифрованное вложение' : 'Новое зашифрованное сообщение',
        chatId: String(chatId),
        messageId: String(messageId),
        senderId: String(senderUid),
        url: 'https://saryanich.github.io/Iceberg/'
      },
      webpush: {
        headers: { Urgency: 'high', TTL: '86400' }
      }
    });

    const invalidTokens = [];
    response.responses.forEach((result, index) => {
      if (!result.success && INVALID_TOKEN_CODES.has(result.error?.code)) {
        invalidTokens.push(tokens[index]);
      }
    });

    if (invalidTokens.length) {
      await db.doc('users/' + recipientUid).update({
        fcmTokens: FieldValue.arrayRemove(...invalidTokens)
      }).catch(error => logger.warn('Could not prune invalid FCM tokens', {
        recipientUid,
        error: error.message
      }));
    }

    if (response.successCount === 0 && response.failureCount > 0
        && invalidTokens.length !== response.failureCount) {
      throw new Error('All FCM deliveries failed for recipient ' + recipientUid);
    }

    await dispatchRef.update({
      status: 'sent',
      successCount: response.successCount,
      failureCount: response.failureCount,
      leaseUntilMillis: 0,
      sentAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp()
    });
  } catch (error) {
    await dispatchRef.update({
      status: 'pending',
      leaseUntilMillis: 0,
      lastError: String(error?.message || error).slice(0, 500),
      updatedAt: FieldValue.serverTimestamp()
    }).catch(updateError => logger.error('Could not release FCM dispatch lease', updateError));
    throw error;
  }
}

exports.notifyIcebergMessage = onDocumentWritten(
  {
    document: 'messages/{chatId}/msgs/{messageId}',
    retry: true
  },
  async event => {
    const before = event.data?.before;
    const after = event.data?.after;
    if (!after?.exists) return;

    const message = after.data();
    const { chatId, messageId } = event.params;
    // Attachment messages are created as pending first, then updated after Storage
    // upload. Notify only on creation of a complete message or pending -> complete.
    if (message?.attachmentPending === true) return;
    if (before?.exists && before.data()?.attachmentPending !== true) return;

    const senderUid = message?.senderId;
    if (!senderUid || message?.type === 'system') return;

    const threadSnap = await db.doc('messages/' + chatId).get();
    const isDirectById = String(chatId).startsWith('sedaultra_');
    if (!threadSnap.exists && !isDirectById) {
      logger.warn('Message has no parent thread', { chatId, messageId });
      return;
    }

    // Direct chat IDs carry both UIDs, so a missing or late thread document
    // (created after the first message, or failed offline) must not lose the push.
    const recipients = await getRecipientUids(threadSnap.exists ? (threadSnap.data() || {}) : {}, senderUid, chatId);
    if (!recipients.length) {
      logger.warn('No valid recipients for message', { chatId, messageId });
      return;
    }

    for (const recipientUid of recipients) {
      await sendRecipientNotification(messageId, chatId, senderUid, recipientUid, message);
    }

    logger.info('Encrypted message notifications processed', {
      chatId,
      messageId,
      recipientCount: recipients.length,
      cryptoVersion: message.cryptoVersion || 'legacy'
    });
  }
);
