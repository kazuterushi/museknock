// LINE Messaging API 中継サーバー v3（KV inbox ポーリング方式）
// Cloudflare Workers 想定・依存なし単一ファイル。
//
// 背景: MuseKnock のブラウザ認証が追加本人確認で通らないため、
// MuseKnock 経由をやめ、Muse 側が取りに来る方式に変更した。
//
// 構成:
//   LINE Webhook
//     → POST /webhook（署名検証・許可リスト）
//     → 許可ユーザーのテキストを KV（PUSH_COUNTER バインディング流用）
//       キー inbox:<timestamp>-<messageId> に保存（TTL 1日）
//     → LINE へ 200。定型 Reply は返さない（replyToken 温存）
//   Muse 側（1分間隔ポーリング）
//     → GET /inbox（Bearer MCP_REPLY_TOKEN）
//       保存済みメッセージ一覧を JSON で返し、返した分は KV から削除
//       （取り出し＝消費）
//     → POST /reply（Bearer MCP_REPLY_TOKEN）
//       JSON {text, replyToken?, userId}
//       replyToken があれば Reply API 試行、失敗時は Push API
//       （月200通カウンタ、許可リスト内のみ）
//
// 注意:
//   - ポーリング間隔（約1分）の分だけ replyToken は期限切れの
//     可能性が高く、返信は Push 中心になる想定。Push は月200通枠
//     （コミュニケーションプラン無料枠）を消費する。上限到達時は
//     返信できない。
//   - KV 未バインド時は inbox 保存ができない（メッセージは失われる）。
//     本番では PUSH_COUNTER バインディング必須。
//   - /inbox は取り出した分を削除するため、取り出し後に Muse 側で
//     処理に失敗するとそのメッセージは失われる。
//
// シークレットはコードに書かない。すべて環境変数で渡す（README参照）。
//   LINE_CHANNEL_SECRET / LINE_CHANNEL_ACCESS_TOKEN /
//   ALLOWED_USER_IDS / MCP_REPLY_TOKEN
// ログ方針: 最小限。本文・ユーザーID・replyToken・トークンは残さない。

const LINE_API = "https://api.line.me/v2/bot";
const INBOX_PREFIX = "inbox:";
const INBOX_TTL_SECONDS = 24 * 60 * 60; // 1日

// ---- 署名検証 ------------------------------------------------------------
// x-line-signature = base64(HMAC-SHA256(channelSecret, rawBody))
export async function verifySignature(channelSecret, rawBody, signature) {
  if (!channelSecret || !signature) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(channelSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(rawBody),
  );
  const expected = btoa(String.fromCharCode(...new Uint8Array(mac)));
  return timingSafeEqual(expected, signature);
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---- 許可リスト ----------------------------------------------------------
// env.ALLOWED_USER_IDS: カンマ区切りのユーザーID。空なら全員破棄（安全側）。
export function isAllowed(env, userId) {
  if (!userId) return false;
  const list = (env.ALLOWED_USER_IDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return list.includes(userId);
}

// ---- Bearer 認証（/inbox, /reply 共通） ----------------------------------
function isAuthorized(request, env) {
  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  return Boolean(
    env.MCP_REPLY_TOKEN && timingSafeEqual(token, env.MCP_REPLY_TOKEN),
  );
}

// ---- inbox 保存・取り出し -------------------------------------------------
export function inboxKey(event) {
  const timestamp = event?.timestamp ?? Date.now();
  const messageId = event?.message?.id ?? "unknown";
  return `${INBOX_PREFIX}${timestamp}-${messageId}`;
}

export async function storeInboxMessage(env, event) {
  if (!env.PUSH_COUNTER) {
    console.log("inbox: KV binding missing, message dropped");
    return false;
  }
  const data = {
    text: event?.message?.text ?? "",
    userId: event?.source?.userId ?? null,
    replyToken: event?.replyToken ?? null,
    messageId: event?.message?.id ?? null,
    receivedAt: new Date().toISOString(),
  };
  await env.PUSH_COUNTER.put(inboxKey(event), JSON.stringify(data), {
    expirationTtl: INBOX_TTL_SECONDS,
  });
  return true;
}

// 保存済みメッセージを古い順に取り出し、返した分は KV から削除する。
export async function takeInboxMessages(env) {
  if (!env.PUSH_COUNTER) return [];
  const messages = [];
  let cursor;
  do {
    const page = await env.PUSH_COUNTER.list({
      prefix: INBOX_PREFIX,
      cursor,
    });
    for (const key of page.keys) {
      const raw = await env.PUSH_COUNTER.get(key.name);
      if (raw) {
        try {
          messages.push(JSON.parse(raw));
        } catch {
          console.log("inbox: skipped unparseable entry");
        }
      }
      await env.PUSH_COUNTER.delete(key.name);
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  messages.sort((a, b) =>
    String(a.receivedAt).localeCompare(String(b.receivedAt)),
  );
  return messages;
}

// ---- LINE API ------------------------------------------------------------
async function linePost(env, path, body, fetchFn = fetch) {
  return fetchFn(`${LINE_API}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}`,
    },
    body: JSON.stringify(body),
  });
}

export async function replyText(env, replyToken, text, fetchFn = fetch) {
  // Reply は無料通数にカウントされない。使える場合はこちら。
  return linePost(
    env,
    "/message/reply",
    {
      replyToken,
      messages: [{ type: "text", text: String(text).slice(0, 5000) }],
    },
    fetchFn,
  );
}

// ---- Push 件数カウンタ ---------------------------------------------------
// 無料枠: コミュニケーションプラン月200通（Push等が対象、Replyは対象外）。
// 永続化は KV バインディング PUSH_COUNTER（inbox と共用、キーで分離）。
// 未バインド時はメモリ内カウンタにフォールバックするが再起動で消える
// ため本番では必ずバインド。
const memoryCounter = { month: "", count: 0 };

function currentMonth() {
  return new Date().toISOString().slice(0, 7); // YYYY-MM (UTC)
}

export async function getPushCount(env) {
  const month = currentMonth();
  if (env.PUSH_COUNTER) {
    const v = await env.PUSH_COUNTER.get(`push:${month}`);
    return v ? parseInt(v, 10) || 0 : 0;
  }
  return memoryCounter.month === month ? memoryCounter.count : 0;
}

async function incrementPushCount(env) {
  const month = currentMonth();
  const next = (await getPushCount(env)) + 1;
  if (env.PUSH_COUNTER) {
    await env.PUSH_COUNTER.put(`push:${month}`, String(next), {
      expirationTtl: 62 * 24 * 60 * 60,
    });
  } else {
    memoryCounter.month = month;
    memoryCounter.count = next;
  }
  return next;
}

export async function sendPush(env, userId, text, fetchFn = fetch) {
  const limit = parseInt(env.PUSH_MONTHLY_LIMIT || "200", 10);
  if ((await getPushCount(env)) >= limit) return false;
  const res = await linePost(
    env,
    "/message/push",
    {
      to: userId,
      messages: [{ type: "text", text: String(text).slice(0, 5000) }],
    },
    fetchFn,
  );
  if (res.ok) await incrementPushCount(env);
  return res.ok;
}

// ---- 返信本体 ------------------------------------------------------------
// Reply 優先。replyToken が無い／Reply が失敗したら Push に落とす。
// 戻り値: { ok, via: "reply"|"push"|null, detail }
export async function replyToLine(env, args, fetchFn = fetch) {
  const text = String(args?.text ?? "");
  if (!text) return { ok: false, via: null, detail: "text is required" };
  const replyToken = args?.replyToken || null;
  const userId = args?.userId || null;

  if (replyToken) {
    try {
      const res = await replyText(env, replyToken, text, fetchFn);
      if (res.ok) return { ok: true, via: "reply", detail: "reply sent" };
      console.log(`reply: reply api returned ${res.status}`);
    } catch {
      console.log("reply: reply api request failed");
    }
  }

  if (!userId) {
    return {
      ok: false,
      via: null,
      detail: "reply failed or no replyToken, and no userId for push fallback",
    };
  }
  if (!isAllowed(env, userId)) {
    return { ok: false, via: null, detail: "userId is not in allowlist" };
  }
  const pushed = await sendPush(env, userId, text, fetchFn);
  return pushed
    ? { ok: true, via: "push", detail: "push sent (reply unavailable)" }
    : {
        ok: false,
        via: null,
        detail: "push failed or monthly push limit reached",
      };
}

// ---- ハンドラ ------------------------------------------------------------
async function handleWebhook(request, env) {
  const rawBody = await request.text();
  const signature = request.headers.get("x-line-signature");

  if (!(await verifySignature(env.LINE_CHANNEL_SECRET, rawBody, signature))) {
    console.log("webhook: signature verification failed");
    return new Response("invalid signature", { status: 401 });
  }

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return new Response("bad json", { status: 400 });
  }

  for (const event of payload.events || []) {
    const userId = event?.source?.userId;
    if (!isAllowed(env, userId)) continue;
    if (event.type === "message" && event.message?.type === "text") {
      // 定型Replyは返さない（replyToken温存）。保存失敗でも LINE へは
      // 下で常に200（再送ループ回避）。その場合メッセージは失われる。
      try {
        await storeInboxMessage(env, event);
      } catch {
        console.log("webhook: inbox store failed");
      }
    }
    // follow / unfollow / 非テキストは現状無応答。
  }

  return new Response("ok", { status: 200 });
}

async function handleInbox(request, env) {
  if (!isAuthorized(request, env)) {
    return new Response("unauthorized", { status: 401 });
  }
  const messages = await takeInboxMessages(env);
  return Response.json({ messages });
}

async function handleReply(request, env) {
  if (!isAuthorized(request, env)) {
    return new Response("unauthorized", { status: 401 });
  }
  let args;
  try {
    args = await request.json();
  } catch {
    return Response.json(
      { ok: false, via: null, detail: "bad json" },
      { status: 400 },
    );
  }
  const result = await replyToLine(env, args);
  return Response.json(result, { status: result.ok ? 200 : 400 });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return new Response("ok", { status: 200 });
    }
    if (url.pathname === "/webhook" && request.method === "POST") {
      return handleWebhook(request, env);
    }
    if (url.pathname === "/inbox" && request.method === "GET") {
      return handleInbox(request, env);
    }
    if (url.pathname === "/reply" && request.method === "POST") {
      return handleReply(request, env);
    }
    return new Response("not found", { status: 404 });
  },
};
