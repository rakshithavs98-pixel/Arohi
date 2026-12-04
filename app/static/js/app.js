const localKeys = {}; // Stores DEV_MODE private keys in memory only for local demo convenience
let selectedDid = null;

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.display = "block";
  setTimeout(() => { el.style.display = "none"; }, 3500);
}

// Navigation
document.querySelectorAll(".nav-item").forEach(item => {
  item.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach(n => n.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    item.classList.add("active");
    const target = item.dataset.view;
    document.getElementById("view-" + target).classList.add("active");
    document.getElementById("page-title").textContent = item.textContent;
    if (target === "ledger") loadLedger();
    if (target === "developer") loadDeveloperPortal();
    if (target === "settings") loadSettings();
    if (target === "identities") loadTrustGraph();
  });
});

function badge(val) {
  const v = String(val || "").toUpperCase();
  if (["ACTIVE", "ALLOW", "RESOLVED", "LOW"].includes(v)) return `<span class="badge b-ok">${v}</span>`;
  if (["STEP_UP", "INVESTIGATING", "MEDIUM", "SUSPENDED"].includes(v)) return `<span class="badge b-warn">${v}</span>`;
  if (["DENY", "BLOCKED", "REVOKED", "CRITICAL", "HIGH", "OPEN"].includes(v)) return `<span class="badge b-danger">${v}</span>`;
  return `<span class="badge b-info">${v}</span>`;
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

async function refreshAll() {
  const { data } = await api("/api/admin/overview");
  if (!data || !data.metrics) return;
  const m = data.metrics;
  document.getElementById("m-total-id").textContent = m.total_identities;
  document.getElementById("m-trusted-id").textContent = m.trusted_identities;
  document.getElementById("m-active-sess").textContent = m.active_sessions;
  document.getElementById("m-revoked-sess").textContent = m.revoked_sessions;
  document.getElementById("m-auth-att").textContent = m.auth_attempts;
  document.getElementById("m-blocked").textContent = m.blocked_attacks;
  document.getElementById("m-avg-risk").textContent = m.average_login_risk;
  document.getElementById("m-ledger").textContent = data.ledger_integrity.valid
    ? `${data.ledger_integrity.blocks_checked} OK`
    : "TAMPERED";

  // Overview bars
  const total = Math.max(1, m.auth_attempts + m.blocked_attacks);
  const allowPct = Math.min(100, Math.round((m.auth_attempts / total) * 100));
  const blkPct = Math.min(100, Math.round((m.blocked_attacks / total) * 100));
  const riskPct = Math.min(100, Math.round(m.average_login_risk));
  document.getElementById("overview-bars").innerHTML = `
    <div class="bar-row"><span class="bar-label">Auth Attempts</span><div class="bar-track"><div class="bar-fill" style="width:${allowPct}%;background:#10b981;"></div></div><span>${m.auth_attempts}</span></div>
    <div class="bar-row"><span class="bar-label">Blocked Attacks</span><div class="bar-track"><div class="bar-fill" style="width:${blkPct}%;background:#ef4444;"></div></div><span>${m.blocked_attacks}</span></div>
    <div class="bar-row"><span class="bar-label">Avg Login Risk</span><div class="bar-track"><div class="bar-fill" style="width:${riskPct}%;background:#f59e0b;"></div></div><span>${m.average_login_risk}/100</span></div>
    <div class="bar-row"><span class="bar-label">Revocation Mode</span><span style="color:#06b6d4;font-size:12px;">${data.revocation.backend} (${data.revocation.revoked_tokens} revoked)</span></div>
  `;

  // Overview Events
  document.getElementById("overview-events").innerHTML = (data.recent_events || []).map(e => `
    <tr>
      <td>${e.timestamp.slice(11, 19)}</td>
      <td><code>${e.event_type}</code></td>
      <td><code>${e.did.slice(0, 24)}</code></td>
      <td>${e.ip_address}</td>
      <td>${e.risk_score}</td>
      <td>${badge(e.decision)}</td>
      <td>${e.details}</td>
    </tr>
  `).join("") || `<tr><td colspan="7" style="color:#8ea1c2;">No audit events recorded yet.</td></tr>`;

  // ZTNA Events
  const ztnaEvs = (data.recent_events || []).filter(e => ["LOGIN_ALLOW", "LOGIN_STEP_UP", "LOGIN_DENY"].includes(e.event_type));
  document.getElementById("ztna-events").innerHTML = ztnaEvs.map(e => `
    <tr><td><code>${e.event_type}</code></td><td><code>${e.did.slice(0,22)}</code></td><td>${e.ip_address}</td><td>${e.risk_score}</td><td>${badge(e.decision)}</td><td>${e.details}</td></tr>
  `).join("") || `<tr><td colspan="6" style="color:#8ea1c2;">Run a ZTNA login test above to see decisions.</td></tr>`;

  // Identities table
  document.getElementById("identities-table").innerHTML = (data.identities || []).map(id => `
    <tr>
      <td><code>${id.did}</code></td>
      <td>${id.username}</td>
      <td>v${id.key_version}</td>
      <td>${badge(id.status)}</td>
      <td><strong>${id.trust_score}</strong>/100</td>
      <td>
        <button class="btn btn-sm btn-ghost" onclick="selectDid('${id.did}')">Select</button>
        <button class="btn btn-sm btn-cyan" onclick="rotateKey('${id.did}')">Rotate Key</button>
        <button class="btn btn-sm btn-danger" onclick="setStatus('${id.did}', '${id.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE'}')">${id.status === 'ACTIVE' ? 'Suspend' : 'Restore'}</button>
      </td>
    </tr>
  `).join("") || `<tr><td colspan="6" style="color:#8ea1c2;">No identities registered yet.</td></tr>`;

  // Sessions table
  document.getElementById("sessions-table").innerHTML = (data.sessions || []).map(s => `
    <tr>
      <td><code>${s.session_id}</code></td>
      <td><code>${s.did.slice(0,22)}</code></td>
      <td>${s.client_id}</td>
      <td>${s.ip_address} · ${s.device_name}</td>
      <td>${s.risk_score}</td>
      <td>${badge(s.status)}</td>
      <td>${s.status === "ACTIVE" ? `<button class="btn btn-sm btn-danger" onclick="revokeSession('${s.jti}')">Revoke</button>` : "-"}</td>
    </tr>
  `).join("") || `<tr><td colspan="7" style="color:#8ea1c2;">No sessions created yet.</td></tr>`;

  // Incidents table
  document.getElementById("incidents-table").innerHTML = (data.incidents || []).map(i => `
    <tr>
      <td>#${i.id}</td>
      <td><code>${i.incident_type}</code></td>
      <td>${badge(i.severity)}</td>
      <td><code>${i.did.slice(0,22)}</code></td>
      <td>${badge(i.status)}</td>
      <td>${i.summary}</td>
      <td>
        ${i.status !== "RESOLVED" ? `
          <button class="btn btn-sm btn-ok" onclick="resolveIncident(${i.id}, 'NONE')">Resolve</button>
          <button class="btn btn-sm btn-danger" onclick="resolveIncident(${i.id}, 'SUSPEND_DID')">Suspend DID</button>
        ` : "Closed"}
      </td>
    </tr>
  `).join("") || `<tr><td colspan="7" style="color:#8ea1c2;">No security incidents detected.</td></tr>`;
}

function selectDid(did) {
  selectedDid = did;
  toast("Selected DID: " + did);
}

async function registerIdentity() {
  const username = document.getElementById("reg-username").value.trim() || ("user_" + Math.floor(Math.random() * 900 + 100));
  const display_name = document.getElementById("reg-display").value.trim() || username;
  const res = await api("/did/register", { method: "POST", body: JSON.stringify({ username, display_name }) });
  if (res.ok) {
    selectedDid = res.data.did;
    if (res.data.dev_private_key_b64) localKeys[res.data.did] = res.data.dev_private_key_b64;
    document.getElementById("reg-result").textContent = `Anchored ${res.data.did} at block #${res.data.ledger_block_index}`;
    toast("DID registered and anchored to ledger!");
    refreshAll();
    loadTrustGraph();
  } else {
    toast("Error: " + JSON.stringify(res.data));
  }
}

async function rotateKey(did) {
  const kg = await api("/dev/keygen", { method: "POST" });
  if (!kg.ok) return toast("Keygen failed");
  const res = await api(`/did/${did}/rotate`, {
    method: "POST",
    body: JSON.stringify({ new_public_key_b64: kg.data.public_key_b64, reason: "Dashboard key rotation" }),
  });
  if (res.ok) {
    localKeys[did] = kg.data.private_key_b64;
    toast(`Rotated ${did} to key v${res.data.identity.key_version}`);
    refreshAll();
  }
}

async function setStatus(did, status) {
  const res = await api(`/did/${did}/status`, {
    method: "POST",
    body: JSON.stringify({ status, reason: "Security officer action" }),
  });
  if (res.ok) {
    toast(`Updated ${did} to ${status}`);
    refreshAll();
  }
}

async function bindBrowserWebAuthn() {
  if (!selectedDid) return toast("Register or select a DID first.");
  const chal = await api("/webauthn/login/options", { method: "POST", body: JSON.stringify({ did: selectedDid }) });
  if (!chal.ok) return toast("Failed to get challenge.");
  let credId = "fido2-" + Math.random().toString(36).slice(2, 12);
  let authType = "Platform FIDO2 (Local Fallback)";

  if (window.PublicKeyCredential) {
    try {
      const pubCred = await navigator.credentials.create({
        publicKey: {
          challenge: new TextEncoder().encode(chal.data.nonce),
          rp: { name: "ZAALIMA Zero-Trust IdP", id: window.location.hostname },
          user: { id: new TextEncoder().encode(selectedDid), name: selectedDid, displayName: selectedDid },
          pubKeyCredParams: [{ alg: -7, type: "public-key" }],
          authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "preferred" },
          timeout: 60000,
        },
      });
      if (pubCred && pubCred.id) {
        credId = pubCred.id;
        authType = "MacBook TouchID / Browser WebAuthn";
      }
    } catch (err) {
      toast("Browser TouchID cancelled/unavailable; binding local dev credential.");
    }
  }

  let sig = null;
  if (localKeys[selectedDid]) {
    const s = await api("/dev/sign", {
      method: "POST",
      body: JSON.stringify({ private_key_b64: localKeys[selectedDid], nonce: chal.data.nonce }),
    });
    if (s.ok) sig = s.data.signature_b64;
  }
  const bind = await api("/webauthn/register/verify", {
    method: "POST",
    body: JSON.stringify({
      did: selectedDid,
      challenge_id: chal.data.challenge_id,
      credential_id: credId,
      authenticator_type: authType,
      signature_b64: sig,
    }),
  });
  if (bind.ok) {
    toast(`Bound ${authType} to ${selectedDid}`);
    refreshAll();
    loadTrustGraph();
  }
}

async function quickDemoFlow() {
  const reg = await api("/did/register", { method: "POST", body: JSON.stringify({ username: "demo_" + Math.floor(Math.random()*900+100) }) });
  if (!reg.ok) return;
  const did = reg.data.did;
  const priv = reg.data.dev_private_key_b64;
  selectedDid = did;
  localKeys[did] = priv;

  const chal = await api("/webauthn/login/options", { method: "POST", body: JSON.stringify({ did }) });
  const signed = await api("/dev/sign", { method: "POST", body: JSON.stringify({ private_key_b64: priv, nonce: chal.data.nonce }) });
  const tok = await api("/oauth/token", {
    method: "POST",
    body: JSON.stringify({ did, challenge_id: chal.data.challenge_id, signature_b64: signed.data.signature_b64, ip_address: "192.168.1.42", request_hour: 14 }),
  });
  const ui = await api("/oauth/userinfo", { headers: { Authorization: "Bearer " + tok.data.access_token } });
  document.getElementById("demo-output").textContent = JSON.stringify({
    step_1_did_registered: did,
    step_2_ztna_decision: tok.data.ztna,
    step_3_userinfo_verified: ui.data,
  }, null, 2);
  toast("End-to-End Passwordless Flow Succeeded!");
  refreshAll();
}

async function simulateZtnLogin() {
  if (!selectedDid || !localKeys[selectedDid]) {
    await quickDemoFlow();
  }
  const chal = await api("/webauthn/login/options", { method: "POST", body: JSON.stringify({ did: selectedDid }) });
  const signed = await api("/dev/sign", { method: "POST", body: JSON.stringify({ private_key_b64: localKeys[selectedDid], nonce: chal.data.nonce }) });
  const res = await api("/oauth/token", {
    method: "POST",
    body: JSON.stringify({
      did: selectedDid,
      challenge_id: chal.data.challenge_id,
      signature_b64: signed.data.signature_b64,
      ip_address: document.getElementById("ztna-ip").value.trim(),
      request_hour: parseInt(document.getElementById("ztna-hour").value, 10),
      device_posture: {
        disk_encrypted: document.getElementById("ztna-enc").checked,
        os_patched: document.getElementById("ztna-patch").checked,
        rooted_or_jailbroken: document.getElementById("ztna-root").checked,
      },
    }),
  });
  document.getElementById("ztna-output").textContent = JSON.stringify({ http_status: res.status, response: res.data }, null, 2);
  refreshAll();
}

async function revokeSession(jti) {
  const res = await api("/tokens/revoke", { method: "POST", body: JSON.stringify({ jti, reason: "Revoked from Session Management UI" }) });
  if (res.ok) {
    toast("Session revoked in Bloom Filter + SQLite!");
    refreshAll();
  }
}

async function loadLedger() {
  const blocks = await api("/ledger/blocks");
  document.getElementById("ledger-table").innerHTML = (blocks.data || []).map(b => `
    <tr>
      <td>#${b.block_index}</td>
      <td><code>${b.event_type}</code></td>
      <td><code>${b.did.slice(0,22)}</code></td>
      <td><code>${b.prev_hash.slice(0,14)}...</code></td>
      <td><code>${b.block_hash.slice(0,14)}...</code></td>
      <td>${b.timestamp.slice(0,19)}</td>
    </tr>
  `).join("");
  verifyLedgerNow();
}

async function verifyLedgerNow() {
  const res = await api("/ledger/verify");
  document.getElementById("ledger-status").textContent = JSON.stringify(res.data, null, 2);
}

async function loadAttackScenarios() {
  const res = await api("/api/attack-playground/scenarios");
  const grid = document.getElementById("attack-grid");
  grid.innerHTML = (res.data || []).map(s => `
    <div class="card" style="margin-bottom:0;">
      <div style="font-size:11px;color:#06b6d4;text-transform:uppercase;">${s.category}</div>
      <div style="font-weight:600;margin:6px 0 12px;">${s.name}</div>
      <button class="btn btn-sm btn-danger" onclick="runAttack('${s.id}')">Execute Attack</button>
    </div>
  `).join("");
}

async function runAttack(scenario) {
  const res = await api("/api/attack-playground/run", { method: "POST", body: JSON.stringify({ scenario }) });
  document.getElementById("attack-output").textContent = JSON.stringify(res.data, null, 2);
  toast(res.data.blocked ? `Blocked: ${scenario}` : `Check result: ${scenario}`);
  refreshAll();
}

async function runAllAttacks() {
  const sc = await api("/api/attack-playground/scenarios");
  const results = [];
  for (const s of sc.data || []) {
    const r = await api("/api/attack-playground/run", { method: "POST", body: JSON.stringify({ scenario: s.id }) });
    results.push(r.data);
  }
  document.getElementById("attack-output").textContent = JSON.stringify(results, null, 2);
  toast(`Executed ${results.length} live attack simulations.`);
  refreshAll();
}

async function resolveIncident(id, action) {
  const res = await api(`/api/incidents/${id}`, {
    method: "POST",
    body: JSON.stringify({ status: "RESOLVED", resolution_notes: "Handled via SOC dashboard", action }),
  });
  if (res.ok) {
    toast(`Incident #${id} resolved (${action})`);
    refreshAll();
  }
}

async function loadDeveloperPortal() {
  const [clients, disc, jwks] = await Promise.all([
    api("/api/clients"),
    api("/.well-known/openid-configuration"),
    api("/.well-known/jwks.json"),
  ]);
  document.getElementById("clients-table").innerHTML = (clients.data || []).map(c => `
    <tr><td><code>${c.client_id}</code></td><td>${c.client_name}</td><td>${c.redirect_uris.join(", ")}</td></tr>
  `).join("");
  document.getElementById("oidc-meta").textContent = JSON.stringify(disc.data, null, 2);
  document.getElementById("jwks-meta").textContent = JSON.stringify(jwks.data, null, 2);
}

async function registerClient() {
  const name = document.getElementById("client-name").value.trim() || "Demo Client";
  const uri = document.getElementById("client-uri").value.trim() || "http://localhost:3000/callback";
  const res = await api("/api/clients", { method: "POST", body: JSON.stringify({ client_name: name, redirect_uris: [uri] }) });
  if (res.ok) {
    toast("Registered OAuth Client: " + res.data.client_id);
    loadDeveloperPortal();
  }
}

async function loadSettings() {
  const res = await api("/api/settings");
  document.getElementById("settings-json").textContent = JSON.stringify(res.data, null, 2);
}

async function loadTrustGraph() {
  const res = await api("/api/trust-graph");
  const svg = document.getElementById("trust-graph-svg");
  const nodes = res.data.nodes || [];
  const edges = res.data.edges || [];
  if (!nodes.length) {
    svg.innerHTML = `<text x="450" y="150" fill="#8ea1c2" text-anchor="middle">Register a DID to populate the live Identity Trust Network.</text>`;
    return;
  }
  const pos = {};
  nodes.forEach((n, idx) => {
    const col = n.type === "DID" ? 180 : n.type === "DEVICE" ? 480 : 740;
    const row = 50 + ((idx % 5) * 52);
    pos[n.id] = { x: col, y: row };
  });
  let html = "";
  edges.forEach(e => {
    const a = pos[e.source], b = pos[e.target];
    if (a && b) {
      html += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#334155" stroke-width="1.5" />`;
    }
  });
  nodes.forEach(n => {
    const p = pos[n.id];
    const fill = n.type === "INCIDENT" ? "#ef4444" : n.type === "DEVICE" ? "#06b6d4" : (n.status === "ACTIVE" ? "#10b981" : "#f59e0b");
    html += `<g style="cursor:pointer;" onclick='document.getElementById("graph-detail").textContent=JSON.stringify(${JSON.stringify(n)},null,2)'>
      <circle cx="${p.x}" cy="${p.y}" r="14" fill="${fill}" opacity="0.9" />
      <text x="${p.x + 20}" y="${p.y + 4}" fill="#eef2ff" font-size="12">${n.label}</text>
    </g>`;
  });
  svg.innerHTML = html;
}

// Initial load
refreshAll();
loadAttackScenarios();
