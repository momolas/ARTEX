// ARTEX Traffic Capture — background service worker.
//
// Captures the network activity of one tab through the chrome.debugger API
// (Network domain) and pushes text request/response pairs to the ARTEX
// ingest endpoint in batches. State lives in chrome.storage.session so the
// popup and the (short-lived) service worker share one view; the queue is
// deliberately in-memory — a browser restart drops unsent entries, which is
// the acceptable failure mode for a manual capture session.

const FLUSH_AT = 10; // entries per batch
// JavaScript string length, in UTF-16 code units, not bytes. The server
// ingest cap is 256 KiB of bytes and remains the backstop.
const MAX_BODY = 256 * 1024;
const MAX_TRACKED = 500; // unfinished requests kept in memory
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];

let session = {
  capturing: false,
  tabId: null,
  queue: [], // pending ExternalExchange objects
  requests: new Map(), // debugger requestId -> partial request info
  ingested: 0,
  failed: 0,
  lastError: "",
};

let stateLoadPromise = null;
let flushingPromise = null;

async function ensureStateLoaded() {
  if (!stateLoadPromise) {
    stateLoadPromise = (async () => {
      const saved = await chrome.storage.session.get([
        "capturing",
        "tabId",
        "ingested",
        "failed",
        "lastError",
      ]);
      session.capturing = Boolean(saved.capturing);
      session.tabId = saved.tabId ?? null;
      session.ingested = Number(saved.ingested || 0);
      session.failed = Number(saved.failed || 0);
      session.lastError = String(saved.lastError || "");
    })();
  }
  await stateLoadPromise;
}

async function saveState() {
  await chrome.storage.session.set({
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    lastError: session.lastError,
    queued: session.queue.length,
  });
}

function isLoopbackHost(hostname) {
  const h = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function validateServerUrl(rawUrl, allowInsecureHttp) {
  const trimmed = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (!trimmed) return { ok: false, error: "Set the ARTEX URL and token first." };
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid ARTEX URL." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "ARTEX URL must use https:// or http://." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "ARTEX URL must not embed credentials." };
  }
  if (parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname) && !allowInsecureHttp) {
    return { ok: false, error: "Plain http:// is disallowed off localhost unless lab opt-in is enabled." };
  }
  return { ok: true, serverUrl: trimmed, origin: parsed.origin };
}

async function getConfig() {
  const localCfg = await chrome.storage.local.get(["serverUrl", "allowInsecureHttp", "token"]);
  const sessCfg = await chrome.storage.session.get(["token"]);
  let token = String(sessCfg.token || "").trim();
  if (!token && localCfg.token) {
    token = String(localCfg.token).trim();
    await chrome.storage.session.set({ token });
    await chrome.storage.local.remove(["token"]);
  }
  const serverUrl = String(localCfg.serverUrl || "").trim().replace(/\/+$/, "");
  return {
    serverUrl,
    allowInsecureHttp: Boolean(localCfg.allowInsecureHttp),
    token,
  };
}

async function isSelfCaptureUrl(targetUrl) {
  try {
    const { serverUrl } = await getConfig();
    if (!serverUrl) return false;
    return new URL(targetUrl).origin === new URL(serverUrl).origin;
  } catch {
    return false;
  }
}

async function getActiveTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab ? tab.id : null;
}

async function start() {
  await ensureStateLoaded();
  if (session.capturing) return { ok: true };
  const { serverUrl, allowInsecureHttp, token } = await getConfig();
  if (!serverUrl || !token) {
    return { ok: false, error: "Set the ARTEX URL and token first." };
  }
  const urlCheck = validateServerUrl(serverUrl, allowInsecureHttp);
  if (!urlCheck.ok) {
    return { ok: false, error: urlCheck.error };
  }
  if (chrome.permissions?.contains) {
    const hasPerm = await chrome.permissions.contains({ origins: [`${urlCheck.origin}/*`] });
    if (!hasPerm) {
      return { ok: false, error: `Click Save settings to grant permission for ${urlCheck.origin}.` };
    }
  }
  const tabId = await getActiveTabId();
  if (tabId == null) return { ok: false, error: "No active tab." };
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  session = { ...session, capturing: true, tabId, queue: [], requests: new Map(), ingested: 0, failed: 0, lastError: "" };
  chrome.action.setBadgeText({ text: "REC" });
  chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  await saveState();
  return { ok: true };
}

async function stop() {
  await ensureStateLoaded();
  if (session.capturing && session.tabId != null) {
    await flush();
    try {
      await chrome.debugger.sendCommand({ tabId: session.tabId }, "Network.disable", {});
      await chrome.debugger.detach({ tabId: session.tabId });
    } catch (_) {
      // tab may already be gone; nothing to do
    }
  }
  session.capturing = false;
  session.tabId = null;
  chrome.action.setBadgeText({ text: "" });
  await saveState();
  return { ok: true };
}

function skipBody(mimeType) {
  const mt = (mimeType || "").toLowerCase();
  return SKIP_MIME.some((p) => mt.startsWith(p));
}

function truncate(s) {
  if (s.length <= MAX_BODY) return s;
  return s.slice(0, MAX_BODY) + "\n... [truncated by extension]";
}

async function queueExchange(info, response) {
  await ensureStateLoaded();
  if (await isSelfCaptureUrl(info.url)) {
    return;
  }
  const respHeaders = {};
  // CDP hands back response.headers as a plain object (dict), not an array of
  // {name,value} records; iterating it with for...of throws "object is not
  // iterable" and no exchange is ever queued. Accept both shapes.
  const rawHeaders = response.headers || {};
  if (Array.isArray(rawHeaders)) {
    for (const h of rawHeaders) {
      if (h && h.name != null) respHeaders[String(h.name).toLowerCase()] = h.value;
    }
  } else {
    for (const [k, v] of Object.entries(rawHeaders)) respHeaders[String(k).toLowerCase()] = v;
  }
  const mime = respHeaders["content-type"] || "";

  let reqBody = info.postData || "";
  let respBody = "";
  if (!skipBody(mime)) {
    try {
      const body = await chrome.debugger.sendCommand(
        { tabId: session.tabId },
        "Network.getResponseBody",
        { requestId: info.requestId }
      );
      if (body && !body.base64Encoded) {
        respBody = truncate(body.body || "");
      }
    } catch (_) {
      // body already discarded by the browser; capture the pair without bodies
    }
  }

  session.queue.push({
    method: info.method,
    url: info.url,
    status: response.status || 0,
    requestHeaders: info.headers || {},
    requestBody: reqBody,
    responseHeaders: respHeaders,
    responseBody: respBody,
  });
  if (session.queue.length >= FLUSH_AT) await flush();
}

async function flush() {
  await ensureStateLoaded();
  if (flushingPromise) {
    return flushingPromise;
  }
  flushingPromise = doFlush().finally(() => {
    flushingPromise = null;
  });
  return flushingPromise;
}

async function doFlush() {
  if (session.queue.length === 0) return;
  const { serverUrl, allowInsecureHttp, token } = await getConfig();
  const urlCheck = validateServerUrl(serverUrl, allowInsecureHttp);
  if (!urlCheck.ok || !token) {
    session.lastError = urlCheck.ok ? "missing server URL or token" : urlCheck.error;
    await saveState();
    return;
  }
  const batch = session.queue.splice(0, FLUSH_AT);
  try {
    const res = await fetch(`${urlCheck.serverUrl}/api/traffic/ingest`, {
      method: "POST",
      redirect: "error",
      headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ exchanges: batch }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const out = await res.json();
    session.ingested += out.ingested || 0;
    session.failed += out.failed || 0;
    session.lastError = out.failed ? `${out.failed} entries rejected by the server` : "";
  } catch (e) {
    // put the batch back (oldest first) but cap the queue so a dead server
    // cannot grow memory unbounded
    session.queue = batch.concat(session.queue).slice(0, 200);
    session.lastError = e.message;
  }
  await saveState();
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  ensureStateLoaded()
    .then(() => {
      if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
      if (method === "Network.requestWillBeSent") {
        const postData = truncate(params.request.postData || "");
        if (!session.requests.has(params.requestId) && session.requests.size >= MAX_TRACKED) {
          const oldest = session.requests.keys().next().value;
          session.requests.delete(oldest);
        }
        session.requests.set(params.requestId, {
          requestId: params.requestId,
          method: params.request.method,
          url: params.request.url,
          headers: params.request.headers,
          postData,
        });
      } else if (method === "Network.responseReceived") {
        const info = session.requests.get(params.requestId);
        if (info) info.response = params.response;
      } else if (method === "Network.loadingFailed") {
        session.requests.delete(params.requestId);
      } else if (method === "Network.loadingFinished") {
        const info = session.requests.get(params.requestId);
        session.requests.delete(params.requestId);
        if (!info || !info.response) return;
        queueExchange(info, info.response).catch((e) => {
          session.lastError = e.message;
          saveState();
        });
      }
    })
    .catch(() => {});
});

chrome.debugger.onDetach.addListener((source) => {
  ensureStateLoaded()
    .then(() => {
      if (session.capturing && source.tabId === session.tabId) {
        // DevTools opened, or the tab navigated somewhere undebaggable: stop
        // cleanly instead of silently dropping events.
        session.capturing = false;
        session.tabId = null;
        session.lastError = "debugger detached (DevTools opened?)";
        chrome.action.setBadgeText({ text: "" });
        return saveState();
      }
    })
    .catch(() => {});
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender?.id && sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: "unauthorized sender" });
    return false;
  }
  (async () => {
    await ensureStateLoaded();
    switch (msg?.type) {
      case "getState": {
        sendResponse({
          capturing: session.capturing,
          tabId: session.tabId,
          ingested: session.ingested,
          failed: session.failed,
          queued: session.queue.length,
          lastError: session.lastError,
          configured: !!(await getConfig()).serverUrl,
        });
        return;
      }
      case "start":
        sendResponse(await start());
        return;
      case "stop":
        sendResponse(await stop());
        return;
      case "flushNow":
        await flush();
        sendResponse(await stateSnapshot());
        return;
      default:
        sendResponse({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async sendResponse
});

async function stateSnapshot() {
  return {
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    queued: session.queue.length,
    lastError: session.lastError,
  };
}
