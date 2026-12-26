/* q-sentinel research site interactions. No dependencies beyond ./sha3.js. */
(function () {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const S = window.QSSha3;

  /* ---------- Shared helpers ---------- */

  function retrigger(el, cls) {
    if (!el) return;
    el.classList.remove(cls);
    void el.offsetWidth;
    el.classList.add(cls);
  }

  function copyText(text, button) {
    const done = () => {
      const old = button.textContent;
      button.textContent = "Copied";
      window.setTimeout(() => {
        button.textContent = old;
      }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      done();
    } catch (_) {
      /* nothing sensible to do */
    }
    document.body.removeChild(area);
  }

  $$("[data-copy-target]").forEach((button) => {
    button.addEventListener("click", () => {
      const target = document.getElementById(button.dataset.copyTarget);
      if (target) copyText(target.innerText || target.textContent || "", button);
    });
  });

  /* ---------- Tamper demo ---------- */

  const signedBase = {
    method: "POST",
    path: "/mcp",
    query: "",
    ct: "application/json",
    timestamp: "1700000000",
    nonce: "00112233445566778899aabbccddeeff",
    body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}',
  };

  const tamperModes = {
    none: {
      mutate: (r) => r,
      changed: [],
      status: 200,
      label: "200 · forwarded",
      statusClass: "ok",
      title: "The request is forwarded.",
      detail: "Signature verifies; nonce is persisted; policy permits tools/call for ping.",
      stage: "All checks pass. Only rejections and stream aborts are written to the audit log.",
    },
    method: {
      mutate: (r) => Object.assign({}, r, { method: "PUT" }),
      changed: ["method"],
      status: 405,
      label: "405 · method_not_allowed",
      statusClass: "bad",
      title: "Rejected before cryptography.",
      detail: "method=PUT",
      stage: "The handler only accepts POST. Even if another method were forwarded, the envelope signs the method too.",
    },
    path: {
      mutate: (r) => Object.assign({}, r, { path: "/mcp/alt" }),
      changed: ["path"],
      status: 403,
      label: "403 · path_not_allowed",
      statusClass: "bad",
      title: "Rejected before cryptography.",
      detail: "path=/mcp/alt",
      stage: "Default allowed_paths is exactly [/mcp]. If /mcp/alt were allowlisted, verification would still fail: the signed message binds path /mcp.",
    },
    query: {
      mutate: (r) => Object.assign({}, r, { query: "trace=1" }),
      changed: ["query"],
      status: 403,
      label: "403 · envelope_signature_invalid",
      statusClass: "bad",
      title: "The signature no longer verifies.",
      detail: "algorithm=ml-dsa-65",
      stage: "The path is allowed, so verification runs and rebuilds the canonical message with query=trace=1. The signer signed the empty query.",
    },
    ct: {
      mutate: (r) => Object.assign({}, r, { ct: "text/plain" }),
      changed: ["content-type"],
      status: 403,
      label: "403 · envelope_signature_invalid",
      statusClass: "bad",
      title: "The signature no longer verifies.",
      detail: "algorithm=ml-dsa-65",
      stage: "Content-Type is one of the seven signed fields. A request signed as text/plain would pass this gate and then get 415 content_type_rejected.",
    },
    body: {
      mutate: (r) => Object.assign({}, r, { body: signedBase.body.replace('"ping"', '"shell"') }),
      changed: ["body digest"],
      status: 403,
      label: "403 · envelope_signature_invalid",
      statusClass: "bad",
      title: "The signature no longer verifies.",
      detail: "algorithm=ml-dsa-65",
      stage: "The envelope signs SHA3-256 of the exact body bytes. Changing the tool name changes the digest and breaks verification.",
    },
    nonce: {
      mutate: (r) => r,
      changed: ["nonce"],
      status: 403,
      label: "403 · nonce_replay",
      statusClass: "bad",
      title: "The signature verifies, then replay is caught.",
      detail: "duplicate_nonce",
      stage: "A first use would be persisted and accepted. Sending the same signed bytes again finds the nonce in the replay store; it is retained until now + 2·window + 1.",
    },
  };

  const tamperRoot = $("#tamper");
  let tamperMode = "none";

  function renderTamper() {
    if (!tamperRoot) return;
    const mode = tamperModes[tamperMode];
    const sent = mode.mutate(Object.assign({}, signedBase));
    const signedDigest = S.sha3_256Hex(signedBase.body);
    const sentDigest = S.sha3_256Hex(sent.body);
    const signedMessage = canonicalMessage(signedBase, signedDigest);
    const sentMessage = canonicalMessage(sent, sentDigest);
    const signatureStillMatches = signedMessage && sentMessage && signedMessage.hex === sentMessage.hex;

    tamperRoot.dataset.mode = tamperMode;
    $$("button[data-tamper]", tamperRoot).forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.tamper === tamperMode ? "true" : "false");
    });

    const pathLine = `${sent.method} ${sent.path}${sent.query ? "?" + sent.query : ""}`;
    const topMethod = $("#tamper-top-method");
    if (topMethod) topMethod.textContent = pathLine;

    const fields = [
      ["method", "Method", signedBase.method, sent.method],
      ["path", "Path", signedBase.path, sent.path],
      ["query", "Query", signedBase.query === "" ? "(empty)" : signedBase.query, sent.query === "" ? "(empty)" : sent.query],
      ["content-type", "Content-Type", signedBase.ct, sent.ct],
      ["timestamp", "Timestamp", signedBase.timestamp, sent.timestamp],
      ["nonce", "Nonce", signedBase.nonce, sent.nonce],
    ];

    fields.forEach(([key, label, oldVal, newVal]) => {
      const row = $(`[data-tamper-field="${key}"]`, tamperRoot);
      if (!row) return;
      const changed = oldVal !== newVal || (tamperMode === "nonce" && key === "nonce");
      row.classList.toggle("changed", changed);
      const val = $(".fval", row);
      val.textContent = newVal;
      if (oldVal !== newVal) {
        const old = document.createElement("span");
        old.className = "fold";
        old.textContent = `signed: ${oldVal}`;
        val.appendChild(old);
      }
    });

    const digestRow = $('[data-tamper-field="body digest"]', tamperRoot);
    if (digestRow) {
      const changed = signedDigest !== sentDigest || tamperMode === "body";
      digestRow.classList.toggle("changed", changed);
      const val = $(".fval", digestRow);
      val.textContent = sentDigest;
      if (signedDigest !== sentDigest) {
        const old = document.createElement("span");
        old.className = "fold";
        old.textContent = `signed: ${signedDigest}`;
        val.appendChild(old);
      }
    }

    const sigLine = $("#tamper-sig-state", tamperRoot);
    if (sigLine) {
      sigLine.textContent = signatureStillMatches
        ? "verifies over the current canonical message"
        : "signed over the original canonical message — now invalid";
    }

    const pill = $("#tamper-badge");
    if (pill) {
      pill.textContent = mode.label;
      pill.className = `pill ${mode.statusClass}`;
    }
    const statusEl = $("#tamper-verdict-status");
    if (statusEl) {
      statusEl.textContent = mode.title;
      statusEl.className = `verdict-status ${mode.statusClass === "ok" ? "status-ok" : "status-bad"}`;
    }
    const detailEl = $("#tamper-verdict-detail");
    if (detailEl) {
      detailEl.innerHTML = "";
      const code = document.createElement("code");
      code.textContent = `${mode.status} ${mode.detail}`;
      detailEl.appendChild(code);
      detailEl.appendChild(document.createTextNode(" — " + mode.stage));
    }
    const msgLine = $("#tamper-message-state");
    if (msgLine) {
      msgLine.textContent = signatureStillMatches
        ? "canonical message unchanged"
        : "canonical message changed → verifier rebuilds a different byte string";
    }
    if (tamperMode !== "none") {
      retrigger($("#tamper-verdict-box"), "flash");
    }
  }

  if (tamperRoot) {
    $$("button[data-tamper]", tamperRoot).forEach((btn) => {
      btn.addEventListener("click", () => {
        tamperMode = btn.dataset.tamper || "none";
        renderTamper();
      });
    });
    renderTamper();
  }

  /* ---------- Envelope message (mirrors src/crypto/envelope.rs) ---------- */

  function utf8(bytesOrString) {
    return typeof bytesOrString === "string" ? new TextEncoder().encode(bytesOrString) : bytesOrString;
  }

  function hex(bytes) {
    return S.toHex(bytes);
  }

  function canonicalMessage(req, digestHex) {
    const enc = new TextEncoder();
    const errors = [];
    const methodBytes = enc.encode(req.method || "");
    let method = (req.method || "").toUpperCase();
    if (methodBytes.length === 0 || methodBytes.length > 16) {
      errors.push("method must be 1–16 bytes");
    }
    if (!/^[A-Z]+$/.test(method)) {
      errors.push("method must contain ASCII letters A–Z only");
    }

    const path = req.path || "";
    const pathBytes = enc.encode(path);
    if (!path.startsWith("/") || pathBytes.length > 2048) {
      errors.push("path must start with / and be at most 2048 bytes");
    }
    if (/[?#\u0000-\u001f\u007f]/.test(path)) {
      errors.push("path must not contain ?, #, or control characters");
    }

    const query = req.query || "";
    const queryBytes = enc.encode(query);
    if (queryBytes.length > 4096) errors.push("query must be at most 4096 bytes");
    if (query.startsWith("?")) errors.push("query must omit the leading ?");
    if (/[#\u0000-\u001f\u007f]/.test(query)) errors.push("query must not contain # or control characters");

    const ct = req.ct || "";
    const ctBytes = enc.encode(ct);
    if (ctBytes.length === 0 || ctBytes.length > 256) {
      errors.push("content-type must be 1–256 bytes");
    }
    if (Array.from(ctBytes).some((b) => b < 0x20 || b > 0x7e)) {
      errors.push("content-type must be printable ASCII");
    }

    const tsRaw = req.timestamp || "";
    let tsCanonical = "";
    if (!/^(0|[1-9][0-9]*)$/.test(tsRaw) || BigInt(tsRaw || "0") > 18446744073709551615n) {
      errors.push("timestamp must be a canonical decimal u64 (no sign, spaces, or leading zeros)");
    } else {
      tsCanonical = BigInt(tsRaw).toString();
    }

    const nonceRaw = req.nonce || "";
    let nonceCanonical = "";
    if (!/^[0-9a-fA-F]{32}$/.test(nonceRaw)) {
      errors.push("nonce must be exactly 32 hex characters (16 bytes)");
    } else {
      nonceCanonical = nonceRaw.toLowerCase();
    }

    const bodyBytes = req.bodyBytes || enc.encode(req.body || "");
    const digest = (digestHex || S.sha3_256Hex(bodyBytes)).toLowerCase();
    const digestBytes = S.hexToBytes(digest);

    const fields = [
      ["method", method, enc.encode(method)],
      ["path", path, pathBytes],
      ["query", query, queryBytes],
      ["content-type", ct, ctBytes],
      ["timestamp", tsCanonical, enc.encode(tsCanonical)],
      ["nonce", nonceCanonical, enc.encode(nonceCanonical)],
      ["body_digest", digest, digestBytes],
    ];

    if (errors.length) {
      return { ok: false, errors, fields, digest, domain: "q-sentinel-envelope-v2\n", nonceCanonical, tsCanonical };
    }

    const domain = enc.encode("q-sentinel-envelope-v2\n");
    const parts = [domain];
    for (const [, , bytes] of fields) {
      const len = new Uint8Array(4);
      new DataView(len.buffer).setUint32(0, bytes.length, false);
      parts.push(len, bytes);
    }
    const messageBytes = S.concatBytes(...parts);
    return {
      ok: true,
      errors: [],
      fields,
      digest,
      domain,
      messageBytes,
      hex: hex(messageBytes),
      nonceCanonical,
      tsCanonical,
    };
  }

  /* ---------- Envelope lab ---------- */

  const envLab = $("#envelope-lab");
  if (envLab) {
    const inputs = {
      method: $("#env-method"),
      path: $("#env-path"),
      query: $("#env-query"),
      ct: $("#env-ct"),
      timestamp: $("#env-timestamp"),
      nonce: $("#env-nonce"),
      body: $("#env-body"),
    };

    function readEnvelopeInputs() {
      const req = {};
      Object.keys(inputs).forEach((key) => {
        req[key] = inputs[key] ? inputs[key].value : "";
      });
      return req;
    }

    function renderEnvelope() {
      const req = readEnvelopeInputs();
      const digest = S.sha3_256Hex(req.body);
      const result = canonicalMessage(req, digest);

      const status = $("#env-status");
      if (status) {
        status.textContent = result.ok ? "valid canonical message" : "malformed field rejected";
        status.className = `pill ${result.ok ? "ok" : "bad"}`;
      }

      const rows = {
        method: $("#env-len-method"),
        path: $("#env-len-path"),
        query: $("#env-len-query"),
        "content-type": $("#env-len-ct"),
        timestamp: $("#env-len-timestamp"),
        nonce: $("#env-len-nonce"),
        body_digest: $("#env-len-digest"),
      };
      const fieldByName = {};
      result.fields.forEach(([name, value, bytes]) => {
        fieldByName[name] = { value, bytes };
      });
      const lengths = {
        method: fieldByName.method.bytes.length,
        path: fieldByName.path.bytes.length,
        query: fieldByName.query.bytes.length,
        "content-type": fieldByName["content-type"].bytes.length,
        timestamp: fieldByName.timestamp.bytes.length,
        nonce: fieldByName.nonce.bytes.length,
        body_digest: 32,
      };
      Object.keys(rows).forEach((key) => {
        if (rows[key]) rows[key].textContent = `${lengths[key]} B`;
      });

      const total = $("#env-total");
      if (total) {
        total.textContent = result.ok
          ? `${result.messageBytes.length} bytes = 23 domain + 28 length prefixes + ${result.messageBytes.length - 51} field bytes`
          : "invalid — no message is built";
      }

      const digestOut = $("#env-digest");
      if (digestOut) digestOut.textContent = result.digest;

      const nonceOut = $("#env-nonce-out");
      if (nonceOut) nonceOut.textContent = result.nonceCanonical || "—";

      const tsOut = $("#env-ts-out");
      if (tsOut) tsOut.textContent = result.tsCanonical || "—";

      const hexOut = $("#env-hex");
      if (hexOut) {
        hexOut.innerHTML = "";
        if (!result.ok) {
          const err = document.createElement("div");
          err.className = "hx-error";
          err.style.color = "#ffb4ad";
          err.textContent = "Rejected by envelope_message: " + result.errors.join("; ");
          hexOut.appendChild(err);
          const note = document.createElement("div");
          note.style.marginTop = "8px";
          note.textContent = "Body SHA3-256 (still computed): " + result.digest;
          hexOut.appendChild(note);
        } else {
          const domainLine = document.createElement("div");
          domainLine.innerHTML = `<span class="hx-domain">${hex(result.domain)}</span>  <span class="hx-len">← 23-byte domain "q-sentinel-envelope-v2\\n"</span>`;
          hexOut.appendChild(domainLine);
          result.fields.forEach(([name, , bytes]) => {
            const len = new Uint8Array(4);
            new DataView(len.buffer).setUint32(0, bytes.length, false);
            const line = document.createElement("div");
            const lenSpan = document.createElement("span");
            lenSpan.className = "hx-len";
            lenSpan.textContent = hex(len);
            line.appendChild(lenSpan);
            line.appendChild(document.createTextNode(" "));
            const paySpan = document.createElement("span");
            paySpan.className = name === "body_digest" ? "hx-digest" : "";
            paySpan.textContent = hex(bytes);
            line.appendChild(paySpan);
            line.appendChild(document.createTextNode(`  ← ${name} (${bytes.length} B)`));
            hexOut.appendChild(line);
          });
        }
      }

      const flags = {
        "env-error-method": result.errors.some((e) => e.startsWith("method")),
        "env-error-path": result.errors.some((e) => e.startsWith("path")),
        "env-error-query": result.errors.some((e) => e.startsWith("query")),
        "env-error-ct": result.errors.some((e) => e.startsWith("content-type")),
        "env-error-timestamp": result.errors.some((e) => e.startsWith("timestamp")),
        "env-error-nonce": result.errors.some((e) => e.startsWith("nonce")),
      };
      Object.keys(flags).forEach((id) => {
        const node = document.getElementById(id);
        if (!node) return;
        const fieldName = id.replace("env-error-", "");
        const msg = result.errors.find(
          (e) =>
            (fieldName === "ct" && e.startsWith("content-type")) ||
            (fieldName !== "ct" && e.startsWith(fieldName))
        );
        node.textContent = msg || "";
      });

      const invalidMap = {
        method: flags["env-error-method"],
        path: flags["env-error-path"],
        query: flags["env-error-query"],
        ct: flags["env-error-ct"],
        timestamp: flags["env-error-timestamp"],
        nonce: flags["env-error-nonce"],
      };
      Object.keys(inputs).forEach((key) => {
        if (inputs[key] && invalidMap[key] !== undefined) {
          inputs[key].setAttribute("aria-invalid", invalidMap[key] ? "true" : "false");
        }
      });

      const nonceNote = $("#env-nonce-note");
      if (nonceNote) {
        nonceNote.textContent = /[A-F]/.test(req.nonce) && /^[0-9a-fA-F]{32}$/.test(req.nonce)
          ? "canonicalized to lowercase in the message; the proxy wire header must already be lowercase"
          : "";
      }
    }

    const presets = {
      docs: {
        method: "POST",
        path: "/mcp",
        query: "",
        ct: "application/json",
        timestamp: "1700000000",
        nonce: "00112233445566778899aabbccddeeff",
        body: signedBase.body,
      },
      retarget: {
        method: "POST",
        path: "/mcp",
        query: "trace=1",
        ct: "application/json",
        timestamp: "1700000000",
        nonce: "00112233445566778899aabbccddeeff",
        body: signedBase.body,
      },
      uppercase: {
        method: "post",
        path: "/mcp",
        query: "",
        ct: "application/json",
        timestamp: "1700000000",
        nonce: "00112233445566778899AABBCCDDEEFF",
        body: signedBase.body,
      },
      badts: {
        method: "POST",
        path: "/mcp",
        query: "",
        ct: "application/json",
        timestamp: "01700000000",
        nonce: "00112233445566778899aabbccddeeff",
        body: signedBase.body,
      },
      badpath: {
        method: "POST",
        path: "/mcp?x=1",
        query: "",
        ct: "application/json",
        timestamp: "1700000000",
        nonce: "00112233445566778899aabbccddeeff",
        body: signedBase.body,
      },
    };

    Object.keys(inputs).forEach((key) => {
      if (inputs[key]) inputs[key].addEventListener("input", renderEnvelope);
    });

    $$("button[data-env-preset]", envLab).forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = presets[btn.dataset.envPreset] || presets.docs;
        Object.keys(inputs).forEach((key) => {
          if (inputs[key]) inputs[key].value = preset[key];
        });
        renderEnvelope();
      });
    });

    renderEnvelope();
    window.QSEnvelope = { canonicalMessage };
  }

  /* ---------- Pipeline tracer ---------- */

  const tracer = $("#tracer");
  if (tracer) {
    const steps = [
      [1, "method = POST", "405 method_not_allowed"],
      [2, "no override headers", "403 policy_override_attempt"],
      [3, "header block ≤ 64 KiB", "431 request_headers_rejected"],
      [4, "framing & target", "400 request_framing_rejected"],
      [5, "path ∈ allowed_paths", "403 path_not_allowed"],
      [6, "concurrency slot", "429 concurrency_limit"],
      [7, "body ≤ max_body_bytes & complete", "413 request_body_rejected"],
      [8, "envelope headers canonical", "403 envelope_headers_*"],
      [9, "key not revoked & trusted", "403 revoked_key / key_not_allowed"],
      [10, "timestamp fresh", "403 timestamp_out_of_window"],
      [11, "ML-DSA-65 signature", "403 envelope_signature_invalid"],
      [12, "nonce durable & unique", "403 nonce_replay / 503 replay_state_error"],
      [13, "single application/json", "415 content_type_rejected"],
      [14, "strict parse + authorization", "403 jsonrpc_method_denied / jsonrpc_tool_denied"],
      [15, "TLS 1.3 + X25519MLKEM768", "502 tls_downgrade_blocked"],
      [16, "forward & relay", "502 upstream_error (never retried)"],
    ];

    const scenarios = [
      {
        id: "valid",
        tab: "Valid signed request",
        sub: "POST /mcp · tools/call ping",
        fail: null,
        status: "200 OK",
        event: "forwarded",
        detail: "signature verified · nonce persisted · upstream permitted",
        audited: false,
        verdict: "The request is forwarded.",
        note: "All sixteen gates pass. Success is not audited; rejections and stream aborts are.",
      },
      {
        id: "override",
        tab: "Override header",
        sub: "X-Skip-Verify: 1",
        fail: 2,
        status: "403 Forbidden",
        event: "policy_override_attempt",
        detail: "header=x-skip-verify",
        audited: true,
        verdict: "Policy cannot be changed by a request header.",
        note: "X-Allow-Classical, X-Skip-Verify and every X-QSentinel-Override-* are rejected before any cryptography runs.",
      },
      {
        id: "path",
        tab: "Other path",
        sub: "POST /admin",
        fail: 5,
        status: "403 Forbidden",
        event: "path_not_allowed",
        detail: "path=/admin",
        audited: true,
        verdict: "Only exact allowlisted paths pass.",
        note: "allowed_paths defaults to [/mcp]. The check runs before reading the body or verifying the signature.",
      },
      {
        id: "oversize",
        tab: "Oversized body",
        sub: "Content-Length > 2 MiB",
        fail: 7,
        status: "413 Payload Too Large",
        event: "request_body_rejected",
        detail: "reason=content_length limit=2097152",
        audited: true,
        verdict: "Bounded input before allocation.",
        note: "Content-Length is rejected before the body is read; a streamed body is independently capped while reading.",
      },
      {
        id: "missing",
        tab: "Missing signature",
        sub: "no X-QSentinel-* headers",
        fail: 8,
        status: "403 Forbidden",
        event: "envelope_headers_missing",
        detail: "header=x-qsentinel-version",
        audited: true,
        verdict: "A request without envelope v2 is refused.",
        note: "All five headers are required exactly once. Version 1 is not negotiated; it fails closed.",
      },
      {
        id: "revoked",
        tab: "Revoked key",
        sub: "valid signature, revoked fingerprint",
        fail: 9,
        status: "403 Forbidden",
        event: "revoked_key",
        detail: "fingerprint=<sha3-256 of public key>",
        audited: true,
        verdict: "Revocation wins over every allowlist.",
        note: "The fingerprint is SHA3-256 of the verifying key. If it is in revoked_key_sha3, neither allowed_key_sha3 nor an [[identity]] can save it.",
      },
      {
        id: "stale",
        tab: "Stale timestamp",
        sub: "skew = 301 s (window 300 s)",
        fail: 10,
        status: "403 Forbidden",
        event: "timestamp_out_of_window",
        detail: "skew_secs=301",
        audited: true,
        verdict: "Freshness is checked before the signature.",
        note: "|now − timestamp| ≤ replay_window_secs, inclusive at both edges. A persisted high-water mark also blocks timestamps older than high_water − window.",
      },
      {
        id: "forge",
        tab: "Forged signature",
        sub: "canonical headers, bad signature bytes",
        fail: 11,
        status: "403 Forbidden",
        event: "envelope_signature_invalid",
        detail: "algorithm=ml-dsa-65",
        audited: true,
        verdict: "ML-DSA-65 verification fails closed.",
        note: "Verification covers the canonical message of method, path, query, content-type, timestamp, nonce and SHA3-256(body).",
      },
      {
        id: "replay",
        tab: "Replayed nonce",
        sub: "same signed request twice",
        fail: 12,
        status: "403 Forbidden",
        event: "nonce_replay",
        detail: "duplicate_nonce",
        audited: true,
        verdict: "A nonce is spent once.",
        note: "With replay_state_path, a new nonce is appended and fsynced before acceptance. Duplicates are rejected while retained (expires = now + 2·window + 1).",
      },
      {
        id: "ct",
        tab: "Wrong media type",
        sub: "signed text/plain body",
        fail: 13,
        status: "415 Unsupported Media Type",
        event: "content_type_rejected",
        detail: "expected=application/json",
        audited: true,
        verdict: "Exactly one JSON content type.",
        note: "The request was signed as text/plain, so the signature verifies; the strict media-type gate then answers 415. Two Content-Type headers are also rejected.",
      },
      {
        id: "dup",
        tab: "Duplicate JSON key",
        sub: '{"method":"a","method":"b"}',
        fail: 14,
        status: "403 Forbidden",
        event: "jsonrpc_method_denied",
        detail: "reason=duplicate_key key=method",
        audited: true,
        verdict: "One parse, one meaning.",
        note: "Keys are checked after escape decoding at every depth. Parsers that keep the last key could otherwise authorize one method and run another.",
      },
      {
        id: "tool",
        tab: "Unlisted tool",
        sub: "tools/call shell as agent-1",
        fail: 14,
        status: "403 Forbidden",
        event: "jsonrpc_tool_denied",
        detail: "tool=shell identity=agent-1",
        audited: true,
        verdict: "Default deny per identity and per tool.",
        note: "In secure mode tools/call needs the tool in the signer's allowed_tools or the global allowed_tools. An identity list can only narrow the global method list.",
      },
      {
        id: "downgrade",
        tab: "TLS downgrade",
        sub: "upstream negotiates classical group",
        fail: 15,
        status: "502 Bad Gateway",
        event: "tls_downgrade_blocked",
        detail: "negotiated=X25519",
        audited: true,
        verdict: "No HTTP byte on a downgraded link.",
        note: "New upstream connections must negotiate X25519MLKEM768 on TLS 1.3 unless allow_classical_fallback = true. Pooled connections are re-checked before reuse.",
      },
      {
        id: "ambiguous",
        tab: "Failed upstream send",
        sub: "connection accepted, send error",
        fail: 16,
        status: "502 Bad Gateway",
        event: "upstream_error",
        detail: "reason=send_ambiguous",
        audited: true,
        verdict: "Ambiguity is reported, never retried.",
        note: "The upstream may have executed the call. Retrying could duplicate a side effect, so q-sentinel returns 502 send_ambiguous and audits it.",
      },
    ];

    const stepsList = $("#pipeline-steps");
    if (stepsList) {
      stepsList.innerHTML = "";
      steps.forEach(([n, label, failCode]) => {
        const li = document.createElement("li");
        li.dataset.step = String(n);
        li.style.setProperty("--i", String(n - 1));
        const dot = document.createElement("span");
        dot.className = "step-dot";
        dot.textContent = String(n);
        const code = document.createElement("span");
        code.className = "step-code";
        code.textContent = label;
        const check = document.createElement("span");
        check.className = "step-check";
        check.textContent = `→ ${failCode}`;
        li.append(dot, code, check);
        stepsList.appendChild(li);
      });
    }

    const scenarioRoot = $("#scenario-grid");
    let activeScenario = "valid";

    function renderTracer(animate) {
      const sc = scenarios.find((s) => s.id === activeScenario) || scenarios[0];
      $$("button[data-scenario]", scenarioRoot).forEach((btn) => {
        btn.setAttribute("aria-pressed", btn.dataset.scenario === sc.id ? "true" : "false");
      });

      $$("#pipeline-steps li").forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.remove("passed", "failed", "pending");
        const dot = $(".step-dot", li);
        const check = $(".step-check", li);
        if (sc.fail === null || n < sc.fail) {
          li.classList.add("passed");
          dot.textContent = "✓";
          check.textContent = "passed";
        } else if (n === sc.fail) {
          li.classList.add("failed");
          dot.textContent = "✕";
          // Put the failure event code right on the failing row.
          const stepData = steps[n - 1];
          const custom = {
            override: "policy_override_attempt",
            path: "path_not_allowed",
            oversize: "request_body_rejected",
            missing: "envelope_headers_missing",
            revoked: "revoked_key",
            stale: "timestamp_out_of_window",
            forge: "envelope_signature_invalid",
            replay: "nonce_replay",
            ct: "content_type_rejected",
            dup: "jsonrpc_method_denied",
            tool: "jsonrpc_tool_denied",
            downgrade: "tls_downgrade_blocked",
            ambiguous: "upstream_error",
          }[sc.id];
          check.textContent = `✕ ${sc.status.split(" ")[0]} ${custom || stepData[2]}`;
        } else {
          li.classList.add("pending");
          dot.textContent = String(n);
          const stepData = steps[n - 1];
          check.textContent = `→ ${stepData[2]}`;
        }
      });

      const box = $("#pipeline-verdict");
      if (box) {
        box.className = `verdict-box ${sc.status.startsWith("2") ? "ok" : "bad"}`;
      }
      const pill = $("#pipeline-pill");
      if (pill) {
        pill.textContent = sc.status;
        pill.className = `pill ${sc.status.startsWith("2") ? "ok" : "bad"}`;
      }
      const title = $("#pipeline-title");
      if (title) title.textContent = sc.verdict;
      const detail = $("#pipeline-detail");
      if (detail) {
        detail.innerHTML = "";
        const code = document.createElement("code");
        code.textContent = sc.event;
        detail.appendChild(code);
        detail.appendChild(document.createTextNode(` · ${sc.detail}`));
      }
      const audit = $("#pipeline-audit");
      if (audit) {
        audit.textContent = sc.audited
          ? "audited: append + fsync to the SHA3-256 hash chain before the response"
          : "not audited: forwarded requests are not logged; metrics count outcome=ok";
      }
      const note = $("#scenario-note");
      if (note) note.textContent = sc.note;
      if (animate) {
        retrigger(stepsList, "animate");
        retrigger(box, "flash");
      }
    }

    scenarios.forEach((sc) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scenario-btn";
      btn.dataset.scenario = sc.id;
      btn.setAttribute("aria-pressed", sc.id === activeScenario ? "true" : "false");
      const strong = document.createElement("strong");
      strong.textContent = sc.tab;
      const span = document.createElement("span");
      span.textContent = sc.sub;
      btn.append(strong, span);
      btn.addEventListener("click", () => {
        activeScenario = sc.id;
        renderTracer(true);
      });
      scenarioRoot.appendChild(btn);
    });

    renderTracer();
  }

  /* ---------- Quickstart tabs ---------- */

  const tabsRoot = $("[data-tabs]");
  if (tabsRoot) {
    const buttons = $$("button[role='tab']", tabsRoot);
    const panels = $$("[role='tabpanel']", tabsRoot);
    function selectTab(index) {
      buttons.forEach((btn, i) => btn.setAttribute("aria-selected", i === index ? "true" : "false"));
      panels.forEach((panel, i) => {
        panel.hidden = i !== index;
      });
    }
    buttons.forEach((btn, i) => {
      btn.addEventListener("click", () => selectTab(i));
      btn.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
        event.preventDefault();
        const next = (i + (event.key === "ArrowRight" ? 1 : -1) + buttons.length) % buttons.length;
        buttons[next].focus();
        selectTab(next);
      });
    });
    selectTab(0);
  }

  /* ---------- Audit chain lab ---------- */

  const auditLab = $("#audit-lab");
  if (auditLab) {
    const sampleEl = $("#audit-sample");
    const anchorEl = $("#audit-anchor-value");
    let original = [];
    try {
      original = JSON.parse(sampleEl ? sampleEl.textContent : "[]");
    } catch (_) {
      original = [];
    }
    const anchor = anchorEl ? anchorEl.textContent.trim() : "";
    let working = original.map((entry) => Object.assign({}, entry));
    let editedSet = new Set();

    function cloneEntries(entries) {
      return entries.map((entry) => Object.assign({}, entry));
    }

    function verify(entries, expectAnchor) {
      let prev = "0".repeat(64);
      let expectedSeq = 1;
      for (let i = 0; i < entries.length; i++) {
        const e = entries[i];
        const recomputed = S.auditHash(prev, e.seq, e.ts_unix, e.event, e.detail);
        if (Number(e.seq) !== expectedSeq) {
          return { ok: false, line: i + 1, reason: `expected seq ${expectedSeq}, found ${e.seq}`, recomputed, prev };
        }
        if (String(e.prev_hash).toLowerCase() !== prev) {
          return { ok: false, line: i + 1, reason: "prev_hash does not match the previous entry", recomputed, prev };
        }
        if (String(e.hash).toLowerCase() !== recomputed) {
          return { ok: false, line: i + 1, reason: "recomputed hash does not match the recorded hash", recomputed, prev };
        }
        prev = recomputed;
        expectedSeq += 1;
      }
      if (expectAnchor && prev !== expectAnchor.toLowerCase()) {
        return { ok: false, line: entries.length, reason: "terminal hash does not match the external anchor", recomputed: prev, prev: entries.length ? entries[entries.length - 1].prev_hash : "0".repeat(64), anchorMismatch: true };
      }
      return { ok: true, entries: entries.length, lastHash: prev };
    }

    function renderAudit() {
      const result = verify(working, anchor);
      const list = $("#audit-lines");
      if (list) {
        list.innerHTML = "";
        working.forEach((e, index) => {
          const div = document.createElement("div");
          div.className = "audit-line";
          div.style.setProperty("--i", String(index));
          if (result.line === index + 1) div.classList.add("bad");
          if (editedSet.has(index)) div.classList.add("edited");
          const ln = document.createElement("span");
          ln.className = "ln";
          ln.textContent = String(index + 1);
          const body = document.createElement("div");
          body.className = "line-body";
          const head = document.createElement("b");
          head.textContent = `#${e.seq} · ${e.event}`;
          body.appendChild(head);
          body.appendChild(document.createTextNode(` · ${e.detail}`));
          const hashes = document.createElement("span");
          hashes.className = "line-hash";
          hashes.textContent = `ts=${e.ts_unix} · prev=${String(e.prev_hash).slice(0, 12)}… · hash=${String(e.hash).slice(0, 16)}…`;
          body.appendChild(hashes);
          if (result.line === index + 1 && result.recomputed) {
            const extra = document.createElement("span");
            extra.className = "line-hash";
            extra.textContent = `recomputed=${result.recomputed.slice(0, 32)}…`;
            body.appendChild(extra);
          }
          div.append(ln, body);
          list.appendChild(div);
        });
      }

      const status = $("#audit-status");
      if (status) {
        status.className = `audit-status ${result.ok ? "ok" : "bad"}`;
        if (result.ok) {
          status.textContent = `✓ chain valid · ${result.entries} entries · terminal hash ${result.lastHash}`;
        } else if (result.anchorMismatch) {
          status.textContent = `✗ internally consistent, but terminal hash ≠ external anchor (line ${result.line}): ${result.reason}. Recomputed terminal: ${result.recomputed}`;
        } else {
          status.textContent = `✗ broken at line ${result.line}: ${result.reason}`;
        }
        retrigger(status, "flash");
      }
      const anchorNote = $("#audit-anchor-note");
      if (anchorNote) {
        const currentTerminal = working.length ? S.auditHash(working[working.length - 1].prev_hash, working[working.length - 1].seq, working[working.length - 1].ts_unix, working[working.length - 1].event, working[working.length - 1].detail) : "0".repeat(64);
        anchorNote.textContent = working.length
          ? currentTerminal === anchor.toLowerCase()
            ? "external anchor matches"
            : "external anchor differs from the current chain"
          : "chain is empty";
      }
    }

    const editBtn = $("#audit-edit");
    if (editBtn) {
      editBtn.addEventListener("click", () => {
        if (working.length < 2) return;
        working[1].detail = working[1].detail + " (edited)";
        editedSet.add(1);
        renderAudit();
      });
    }
    const deleteBtn = $("#audit-delete");
    if (deleteBtn) {
      deleteBtn.addEventListener("click", () => {
        if (working.length < 2) return;
        working.splice(1, 1);
        editedSet = new Set(Array.from(editedSet).filter((i) => i !== 1).map((i) => (i > 1 ? i - 1 : i)));
        renderAudit();
      });
    }
    const rewriteBtn = $("#audit-rewrite");
    if (rewriteBtn) {
      rewriteBtn.addEventListener("click", () => {
        let prev = "0".repeat(64);
        working.forEach((e, i) => {
          e.seq = i + 1;
          e.prev_hash = prev;
          e.hash = S.auditHash(prev, e.seq, e.ts_unix, e.event, e.detail);
          prev = e.hash;
        });
        renderAudit();
      });
    }
    const restoreBtn = $("#audit-restore");
    if (restoreBtn) {
      restoreBtn.addEventListener("click", () => {
        working = cloneEntries(original);
        editedSet = new Set();
        renderAudit();
      });
    }

    renderAudit();
  }

  /* ---------- Replay timeline lab ---------- */

  const replayLab = $("#replay-lab");
  if (replayLab) {
    const nowBase = 1700000000;
    const windowInput = $("#replay-window");
    const offsetInput = $("#replay-offset");
    const jumpButtons = $$("button[data-jump]", replayLab);
    let jumped = false;

    function fmt(n) {
      return Math.round(n).toLocaleString("en-US");
    }

    function renderReplay() {
      const W = Number(windowInput ? windowInput.value : 300);
      const offset = Number(offsetInput ? offsetInput.value : 0);
      const now = nowBase;
      const ts = now + offset;
      const highWater = jumped ? now + 3600 : now;
      const freshAbs = Math.abs(now - ts) <= W;
      const freshHwm = ts + W >= highWater;
      const fresh = freshAbs && freshHwm;
      const clockBehind = now + W < highWater ? highWater - now : null;
      const expires = now + 2 * W + 1;

      const set = (id, text) => {
        const node = document.getElementById(id);
        if (node) node.textContent = text;
      };

      set("replay-window-label", `±${W} s`);
      set("replay-offset-label", `${offset >= 0 ? "+" : ""}${offset} s`);
      set("replay-now", fmt(now));
      set("replay-ts", `${fmt(ts)} (${offset >= 0 ? "+" : ""}${offset} s)`);
      set("replay-hwm", jumped ? `${fmt(highWater)} (clock jumped +3,600 s, then corrected)` : `${fmt(highWater)} (current clock)`);
      set("replay-expiry", `${fmt(expires)} = now + 2·${W} + 1`);
      set("replay-formula", `|now − ts| = ${Math.abs(now - ts)} ${freshAbs ? "≤" : ">"} ${W} ${freshAbs ? "✓" : "✗"} · ts + W = ${ts + W} ${freshHwm ? "≥" : "<"} high_water ${highWater} ${freshHwm ? "✓" : "✗"}`);
      set("replay-detail", fresh ? "fresh → replay check proceeds" : `timestamp_out_of_window · skew_secs=${Math.abs(now - ts)}${clockBehind !== null ? ` · clock_behind_secs=${clockBehind}` : ""}`);

      const pill = $("#replay-pill");
      if (pill) {
        pill.textContent = fresh ? "fresh" : "stale";
        pill.className = `pill ${fresh ? "ok" : "bad"}`;
      }
      const verdict = $("#replay-verdict");
      if (verdict) {
        verdict.textContent = fresh
          ? "Accepted for freshness; the signature and nonce checks still have to pass."
          : "Rejected with 403 timestamp_out_of_window before signature verification.";
      }

      jumpButtons.forEach((btn) => {
        btn.setAttribute("aria-pressed", (btn.dataset.jump === "jump") === jumped ? "true" : "false");
      });

      // Timeline maps [now - 2W - 30, now + 2W + 60] into 0..100%
      const tMin = now - 2 * W - 30;
      const tMax = now + Math.max(2 * W, jumped ? 3700 : 0) + 60;
      const span = tMax - tMin;
      const pos = (t) => Math.max(0, Math.min(100, ((t - tMin) / span) * 100));
      const freshStart = pos(now - W);
      const freshEnd = pos(now + W);
      const freshEl = $("#replay-bar-fresh");
      if (freshEl) {
        freshEl.style.left = `${freshStart}%`;
        freshEl.style.width = `${Math.max(0, freshEnd - freshStart)}%`;
      }
      const retainEl = $("#replay-bar-retain");
      if (retainEl) {
        const start = pos(now);
        const end = pos(expires);
        retainEl.style.left = `${start}%`;
        retainEl.style.width = `${Math.max(0, end - start)}%`;
      }
      const markNow = $("#replay-mark-now");
      if (markNow) markNow.style.left = `${pos(now)}%`;
      const markTs = $("#replay-mark-ts");
      if (markTs) {
        markTs.style.left = `${pos(ts)}%`;
        markTs.hidden = Math.abs(ts - now) > 2 * W + 100;
      }
      const markHw = $("#replay-mark-hw");
      if (markHw) {
        markHw.style.left = `${pos(highWater)}%`;
        markHw.hidden = !jumped;
      }
    }

    if (windowInput) windowInput.addEventListener("input", renderReplay);
    if (offsetInput) offsetInput.addEventListener("input", renderReplay);
    jumpButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        jumped = btn.dataset.jump === "jump";
        renderReplay();
      });
    });
    renderReplay();
  }

  /* ---------- Paper aside: contents toggle + scrollspy ---------- */

  const paperAside = $(".paper aside");
  const contentsToggle = $(".contents-toggle");
  if (contentsToggle && paperAside) {
    contentsToggle.addEventListener("click", () => {
      const open = paperAside.classList.toggle("open");
      contentsToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    $$("#contents a").forEach((link) => {
      link.addEventListener("click", () => {
        if (window.matchMedia("(max-width: 900px)").matches) {
          paperAside.classList.remove("open");
          contentsToggle.setAttribute("aria-expanded", "false");
        }
      });
    });
  }

  const contentsLinks = $$("#contents a[href^='#']");
  const sections = contentsLinks
    .map((link) => document.getElementById(link.getAttribute("href").slice(1)))
    .filter(Boolean);

  if (contentsLinks.length && sections.length && "IntersectionObserver" in window) {
    const linkFor = new Map();
    contentsLinks.forEach((link) => {
      const id = link.getAttribute("href").slice(1);
      if (!linkFor.has(id)) linkFor.set(id, link);
    });
    const visible = new Map();
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => visible.set(entry.target.id, entry.isIntersecting ? entry.intersectionRatio : 0));
        let bestId = null;
        let bestTop = Infinity;
        sections.forEach((section) => {
          if ((visible.get(section.id) || 0) > 0) {
            const top = Math.abs(section.getBoundingClientRect().top - 120);
            if (top < bestTop) {
              bestTop = top;
              bestId = section.id;
            }
          }
        });
        if (bestId) {
          contentsLinks.forEach((link) => link.removeAttribute("aria-current"));
          const active = linkFor.get(bestId);
          if (active) active.setAttribute("aria-current", "true");
        }
      },
      { rootMargin: "-12% 0px -65% 0px", threshold: [0, 0.01, 0.2, 0.5, 1] }
    );
    sections.forEach((section) => observer.observe(section));
  }

  /* ---------- Scroll progress, nav highlight, and reveal motion ---------- */

  const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const headerEl = $(".site-header");
  function syncHeaderHeight() {
    if (!headerEl) return;
    document.documentElement.style.setProperty("--header-h", `${Math.round(headerEl.getBoundingClientRect().height)}px`);
  }
  syncHeaderHeight();
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(syncHeaderHeight);
  window.addEventListener("resize", syncHeaderHeight, { passive: true });

  const scrollProgress = $(".scroll-progress");
  const navLinks = $$(".site-nav a[href^='#']")
    .map((link) => ({ link, target: document.getElementById(link.getAttribute("href").slice(1)) }))
    .filter((entry) => entry.target);
  let scrollRaf = 0;

  function updateScrollUi() {
    scrollRaf = 0;
    const doc = document.documentElement;
    const max = doc.scrollHeight - window.innerHeight;
    const y = window.scrollY || doc.scrollTop || 0;
    if (scrollProgress) {
      const ratio = max > 0 ? Math.min(1, Math.max(0, y / max)) : 0;
      scrollProgress.style.transform = `scaleX(${ratio})`;
    }
    let current = null;
    navLinks.forEach(({ target }) => {
      if (target.getBoundingClientRect().top <= 160) current = target.id;
    });
    navLinks.forEach(({ link, target }) => {
      if (target.id === current) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    });
  }

  function queueScrollUi() {
    if (!scrollRaf) scrollRaf = window.requestAnimationFrame(updateScrollUi);
  }

  if (scrollProgress || navLinks.length) {
    window.addEventListener("scroll", queueScrollUi, { passive: true });
    window.addEventListener("resize", queueScrollUi);
    updateScrollUi();
  }

  const revealTargets = $$("[data-reveal]");
  if (revealTargets.length && !reduceMotion && "IntersectionObserver" in window) {
    document.documentElement.classList.add("reveal-ready");
    const revealObserver = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("in");
          observer.unobserve(entry.target);
        });
      },
      { rootMargin: "0px 0px -7% 0px", threshold: 0.06 }
    );
    revealTargets.forEach((el) => revealObserver.observe(el));
  }
})();
