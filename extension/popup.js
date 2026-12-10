const $ = (id) => document.getElementById(id);

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`);
  if (st.lastError) lines.push(st.lastError);
  $("status").textContent = lines.join("\n");
  $("error").textContent = st.capturing ? "" : (st.lastError || "");
}

function isLoopbackHostname(hostname) {
  const h = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function parseServerOrigin(rawUrl, allowInsecure) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return { error: "Invalid ARTEX URL." };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return { error: "ARTEX URL must use https:// or http://." };
  }
  if (u.username || u.password) {
    return { error: "ARTEX URL must not include embedded credentials." };
  }
  if (u.protocol === "http:" && !isLoopbackHostname(u.hostname) && !allowInsecure) {
    return { error: "Plain HTTP is only allowed for localhost unless lab opt-in is checked." };
  }
  return { origin: u.origin, cleanUrl: rawUrl.replace(/\/+$/, "") };
}

$("save").addEventListener("click", async () => {
  const rawUrl = $("serverUrl").value.trim();
  const token = $("token").value.trim();
  const allowInsecureHttp = $("allowInsecure").checked;
  const parsed = parseServerOrigin(rawUrl, allowInsecureHttp);
  if (parsed.error) {
    $("error").textContent = parsed.error;
    return;
  }
  if (chrome.permissions?.request) {
    const granted = await chrome.permissions.request({ origins: [`${parsed.origin}/*`] });
    if (!granted) {
      $("error").textContent = `Host permission denied for ${parsed.origin}`;
      return;
    }
  }
  $("error").textContent = "";
  await chrome.storage.local.set({ serverUrl: parsed.cleanUrl, allowInsecureHttp });
  await chrome.storage.local.remove(["token"]);
  await chrome.storage.session.set({ token });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) $("error").textContent = out.error || "failed to start";
  refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

(async () => {
  const localCfg = await chrome.storage.local.get(["serverUrl", "allowInsecureHttp", "token"]);
  const sessCfg = await chrome.storage.session.get(["token"]);
  let token = sessCfg.token || "";
  if (!token && localCfg.token) {
    token = localCfg.token;
    await chrome.storage.session.set({ token });
    await chrome.storage.local.remove(["token"]);
  }
  $("serverUrl").value = localCfg.serverUrl || "";
  $("allowInsecure").checked = Boolean(localCfg.allowInsecureHttp);
  $("token").value = token;
  refreshState();
  setInterval(refreshState, 1500);
})();
