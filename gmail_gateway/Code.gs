/**
 * Anonymous HTTPS relay for AuthNexus. Deploy as a web app that executes as
 * the owner and is accessible to anyone. A shared HMAC key authenticates every
 * request; do not add logging for request bodies or signatures.
 */
function doPost(event) {
  try {
    if (!event || !event.postData || !event.postData.contents || event.postData.contents.length > 20000) {
      return reply({ ok: false, error: 'invalid_request' });
    }

    const message = JSON.parse(event.postData.contents);
    const secret = PropertiesService.getScriptProperties().getProperty('GMAIL_GATEWAY_SECRET');
    if (!secret) return reply({ ok: false, error: 'gateway_not_configured' });

    const timestamp = String(message.timestamp || '');
    const nonce = String(message.nonce || '');
    const to = String(message.to || '');
    const subject = String(message.subject || '');
    const body = String(message.body || '');
    const senderName = String(message.sender_name || 'AuthNexus');
    const requestTime = Number(timestamp);
    if (!Number.isInteger(requestTime) || Math.abs(Math.floor(Date.now() / 1000) - requestTime) > 300 ||
        !/^[A-Za-z0-9_-]{16,64}$/.test(nonce) || !to || to.length > 320 ||
        !subject || subject.length > 200 || body.length > 12000 || senderName.length > 80) {
      return reply({ ok: false, error: 'invalid_request' });
    }

    const content = [to, subject, body, senderName].join('\0');
    const contentHash = toHex(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, content, Utilities.Charset.UTF_8));
    const signed = timestamp + '\n' + nonce + '\n' + contentHash;
    const expected = toHex(Utilities.computeHmacSha256Signature(signed, secret, Utilities.Charset.UTF_8));
    if (!constantTimeEqual(expected, String(message.signature || ''))) {
      return reply({ ok: false, error: 'unauthorized' });
    }

    const cache = CacheService.getScriptCache();
    const replayKey = 'mail:' + nonce;
    if (cache.get(replayKey)) return reply({ ok: false, error: 'replayed_request' });
    cache.put(replayKey, '1', 300);

    if (MailApp.getRemainingDailyQuota() < 1) return reply({ ok: false, error: 'daily_quota_exhausted' });
    MailApp.sendEmail({ to: to, subject: subject, body: body, name: senderName });
    return reply({ ok: true });
  } catch (_error) {
    // Never log request payloads, signatures, tokens, or provider exceptions.
    return reply({ ok: false, error: 'delivery_failed' });
  }
}

function reply(value) {
  return ContentService.createTextOutput(JSON.stringify(value))
    .setMimeType(ContentService.MimeType.JSON);
}

function toHex(bytes) {
  return bytes.map(function (value) {
    const unsigned = (value + 256) % 256;
    return ('0' + unsigned.toString(16)).slice(-2);
  }).join('');
}

function constantTimeEqual(left, right) {
  if (left.length !== 64 || right.length !== 64) return false;
  let mismatch = 0;
  for (let i = 0; i < 64; i++) mismatch |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return mismatch === 0;
}
