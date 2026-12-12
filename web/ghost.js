/*
 * Ghost Messages — browser demo (simulation).
 *
 * HONESTY LABEL: this is a simplified simulation for teaching the flow,
 * not the Python protocol and not production secure.
 *
 * What is real here: opening performs the chosen number of sequential
 * squarings x = x^2 mod p, one after another, and the plaintext is only
 * recoverable from the final value. The plaintext itself is not stored.
 *
 * What is simplified: the modulus is the prime 2^255 - 19, not an RSA-style
 * composite. With a prime modulus anyone can shortcut the puzzle via
 * Fermat exponent reduction — the sealer below uses exactly that shortcut
 * as its "trapdoor", which is why this demo must never protect anything.
 * The real protocol uses a composite modulus whose factorisation is the
 * trapdoor, X25519 one-time prekeys, and an encrypt-then-MAC research
 * composition (see SPEC.md). The keystream here is a small PRNG expansion,
 * not a cipher.
 *
 * Time-locking is not trusted deletion. Expiry here, as in the protocol,
 * relies on honest deletion and API checks.
 */
(function () {
  "use strict";

  var MODULUS = (1n << 255n) - 19n; /* demonstrative prime — see header */
  var BURN_SECONDS = 9;

  var els = {};
  [
    "loading-state", "seal-form", "message-input", "message-error",
    "delay-select", "ttl-select", "seal-button", "reset-button",
    "empty-state", "envelope-card", "meta-message-id", "meta-prekey-id",
    "meta-puzzle", "meta-ciphertext", "meta-state", "expiry-countdown",
    "progress-wrap", "progress-count", "solve-progress", "progress-fill",
    "revealed-wrap", "revealed-message", "burn-fill", "open-button",
    "second-open-button", "error-state", "error-title", "error-detail",
    "error-reset-button", "status-message"
  ].forEach(function (id) { els[id] = document.getElementById(id); });

  var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  /* Envelope state machine: empty -> sealed -> solving -> revealed -> burned
     sealed -> expired. Terminal states reject further opens. */
  var envelope = null;
  var expiryTimer = null;
  var burnTimer = null;
  var solveTimer = null;

  function setStatus(text) {
    els["status-message"].textContent = text;
  }

  function showError(title, detail) {
    els["error-title"].textContent = title;
    els["error-detail"].textContent = detail;
    els["error-state"].hidden = false;
  }

  function hideError() {
    els["error-state"].hidden = true;
  }

  function setMetaState(state) {
    els["meta-state"].textContent = state;
    els["meta-state"].setAttribute("data-state", state);
  }

  /* ---------- small helpers ---------- */

  function randomHex(bytes) {
    var buf = new Uint8Array(bytes);
    window.crypto.getRandomValues(buf);
    return Array.prototype.map.call(buf, function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  function randomBase() {
    var buf = new Uint8Array(32);
    window.crypto.getRandomValues(buf);
    var value = 0n;
    buf.forEach(function (b) { value = (value << 8n) | BigInt(b); });
    return (value % (MODULUS - 3n)) + 2n;
  }

  function powmod(base, exponent, modulus) {
    var result = 1n;
    var b = base % modulus;
    var e = exponent;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % modulus;
      b = (b * b) % modulus;
      e >>= 1n;
    }
    return result;
  }

  /* Sealer's shortcut ("trapdoor" in this simulation): with a prime modulus,
     a^(2^t) mod p = a^(2^t mod (p-1)) mod p by Fermat. In the real protocol
     the equivalent shortcut needs the secret factorisation of a composite. */
  function sealSolution(base, iterations) {
    var reduced = powmod(2n, BigInt(iterations), MODULUS - 1n);
    return powmod(base, reduced, MODULUS);
  }

  /* Simplified keystream expansion from the puzzle solution. Simulation
     only — this is not a cipher and not the protocol's construction. */
  function keystream(solution, length) {
    var seed = 2166136261 >>> 0;
    var hex = solution.toString(16);
    for (var i = 0; i < hex.length; i++) {
      seed ^= hex.charCodeAt(i);
      seed = Math.imul(seed, 16777619) >>> 0;
    }
    var out = new Uint8Array(length);
    var state = seed || 1;
    for (var j = 0; j < length; j++) {
      state ^= state << 13; state >>>= 0;
      state ^= state >> 17;
      state ^= state << 5; state >>>= 0;
      out[j] = state & 0xff;
    }
    return out;
  }

  function checksum(bytes) {
    var hash = 2166136261 >>> 0;
    bytes.forEach(function (b) {
      hash ^= b;
      hash = Math.imul(hash, 16777619) >>> 0;
    });
    return hash;
  }

  function xorBytes(data, stream) {
    var out = new Uint8Array(data.length);
    for (var i = 0; i < data.length; i++) out[i] = data[i] ^ stream[i];
    return out;
  }

  function hexPreview(bytes, max) {
    var shown = Array.prototype.slice.call(bytes, 0, max).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join(" ");
    return bytes.length > max ? shown + " …" : shown;
  }

  /* ---------- lifecycle ---------- */

  function clearTimers() {
    if (expiryTimer) { window.clearInterval(expiryTimer); expiryTimer = null; }
    if (burnTimer) { window.clearInterval(burnTimer); burnTimer = null; }
    if (solveTimer) { window.clearTimeout(solveTimer); solveTimer = null; }
  }

  function resetDemo(focusInput) {
    clearTimers();
    envelope = null;
    els["empty-state"].hidden = false;
    els["envelope-card"].hidden = true;
    els["progress-wrap"].hidden = true;
    els["revealed-wrap"].hidden = true;
    els["revealed-message"].textContent = "";
    els["revealed-message"].classList.remove("is-dissolving");
    els["open-button"].hidden = false;
    els["open-button"].disabled = false;
    els["second-open-button"].hidden = true;
    els["seal-button"].disabled = false;
    hideError();
    setStatus("");
    if (focusInput) els["message-input"].focus();
  }

  function expireEnvelope() {
    if (!envelope || envelope.state !== "sealed") return;
    var focusWasOnOpen = document.activeElement === els["open-button"];
    clearTimers();
    envelope.state = "expired";
    envelope.ciphertext = null; /* honest deletion of the demo copy */
    envelope.base = null;
    setMetaState("expired");
    els["expiry-countdown"].textContent = "expired";
    els["meta-ciphertext"].textContent = "(swept)";
    els["open-button"].disabled = true;
    showError(
      "This ghost expired unopened.",
      "The mailbox swept the envelope and the demo deleted its copy. " +
      "Expiry relies on honest deletion and API checks — a copy kept " +
      "elsewhere would still exist, which is exactly the protocol's " +
      "stated limitation. Seal a new ghost to try again."
    );
    setStatus("Envelope expired and was swept. It can no longer be opened here.");
    if (focusWasOnOpen) els["error-reset-button"].focus();
  }

  function startExpiryCountdown() {
    function tick() {
      if (!envelope || envelope.state !== "sealed") return;
      var remaining = Math.ceil((envelope.expiresAt - Date.now()) / 1000);
      if (remaining <= 0) {
        expireEnvelope();
        return;
      }
      els["expiry-countdown"].textContent = remaining + "s";
    }
    tick();
    expiryTimer = window.setInterval(tick, 250);
  }

  function seal(event) {
    event.preventDefault();
    var message = els["message-input"].value.trim();
    if (!message) {
      els["message-error"].textContent =
        "Write something first — an empty ghost has nothing to haunt.";
      els["message-error"].hidden = false;
      els["message-input"].setAttribute("aria-invalid", "true");
      els["message-input"].focus();
      return;
    }
    els["message-error"].hidden = true;
    els["message-input"].removeAttribute("aria-invalid");

    clearTimers();
    hideError();

    var iterations = parseInt(els["delay-select"].value, 10);
    var ttlSeconds = parseInt(els["ttl-select"].value, 10);
    var base = randomBase();
    var solution = sealSolution(base, iterations);

    var plainBytes = new TextEncoder().encode(message);
    var check = checksum(plainBytes);
    var payload = new Uint8Array(plainBytes.length + 4);
    payload.set(plainBytes, 0);
    payload[plainBytes.length] = (check >>> 24) & 0xff;
    payload[plainBytes.length + 1] = (check >>> 16) & 0xff;
    payload[plainBytes.length + 2] = (check >>> 8) & 0xff;
    payload[plainBytes.length + 3] = check & 0xff;
    var ciphertext = xorBytes(payload, keystream(solution, payload.length));

    envelope = {
      state: "sealed",
      messageId: "ghost-" + randomHex(4),
      prekeyId: "prekey-" + randomHex(4),
      base: base,
      iterations: iterations,
      ciphertext: ciphertext,
      expiresAt: Date.now() + ttlSeconds * 1000
    };
    /* The plaintext and the solution go out of scope here; only the
       ciphertext and puzzle parameters are kept, as in the protocol. */
    els["message-input"].value = "";

    els["empty-state"].hidden = true;
    els["envelope-card"].hidden = false;
    els["progress-wrap"].hidden = true;
    els["revealed-wrap"].hidden = true;
    els["revealed-message"].textContent = "";
    els["revealed-message"].classList.remove("is-dissolving");
    els["meta-message-id"].textContent = envelope.messageId;
    els["meta-prekey-id"].textContent = envelope.prekeyId + " (one-time, simulation)";
    els["meta-puzzle"].textContent =
      iterations.toLocaleString("en-US") + " squarings mod 2^255 − 19 (demonstrative)";
    els["meta-ciphertext"].textContent = hexPreview(ciphertext, 24);
    setMetaState("sealed — claimable once");
    els["open-button"].hidden = false;
    els["open-button"].disabled = false;
    els["second-open-button"].hidden = true;
    els["seal-button"].disabled = true;

    startExpiryCountdown();
    setStatus(
      "Ghost sealed. It can be claimed and opened exactly once, and it " +
      "expires in " + ttlSeconds + " seconds if nobody does."
    );
    els["open-button"].focus();
  }

  function burnRevealed() {
    if (!envelope || envelope.state !== "revealed") return;
    envelope.state = "burned";
    envelope.ciphertext = null;
    envelope.base = null;
    setMetaState("burned");
    els["expiry-countdown"].textContent = "—";

    var messageEl = els["revealed-message"];
    var chars = messageEl.querySelectorAll(".char");
    if (!reducedMotion.matches) {
      chars.forEach(function (span, index) {
        span.style.transitionDelay = Math.min(index * 28, 900) + "ms";
      });
      messageEl.classList.add("is-dissolving");
    }
    window.setTimeout(function () {
      messageEl.textContent = "";
      messageEl.classList.remove("is-dissolving");
      els["revealed-wrap"].hidden = true;
      els["second-open-button"].hidden = false;
      els["second-open-button"].focus();
    }, reducedMotion.matches ? 60 : 1400);

    showError(
      "The ghost has burned.",
      "The envelope was claimed once, the one-time key was consumed, and " +
      "the demo deleted its copies. Try opening it again — the state " +
      "machine will refuse. (A real recipient could still have copied " +
      "the words while they were visible; no protocol can prevent that.)"
    );
    setStatus("Message burned. A second open will fail.");
  }

  function reveal(plaintext) {
    envelope.state = "revealed";
    setMetaState("revealed — burning");
    els["progress-wrap"].hidden = true;
    els["open-button"].hidden = true;

    var messageEl = els["revealed-message"];
    messageEl.textContent = "";
    Array.prototype.forEach.call(plaintext, function (ch) {
      var span = document.createElement("span");
      span.className = "char";
      span.textContent = ch;
      messageEl.appendChild(span);
    });
    els["revealed-wrap"].hidden = false;
    messageEl.focus();
    setStatus("Opened once. The message burns in " + BURN_SECONDS + " seconds.");

    var started = Date.now();
    els["burn-fill"].style.width = "100%";
    burnTimer = window.setInterval(function () {
      var fraction = 1 - (Date.now() - started) / (BURN_SECONDS * 1000);
      els["burn-fill"].style.width = Math.max(fraction, 0) * 100 + "%";
      if (fraction <= 0) {
        window.clearInterval(burnTimer);
        burnTimer = null;
        burnRevealed();
      }
    }, 100);
  }

  function openOnce() {
    if (!envelope) return;
    if (envelope.state === "expired") { expireEnvelope(); return; }
    if (envelope.state !== "sealed") return;

    /* Claim: the mailbox copy is gone from this moment, expiry no longer
       applies to the claimed envelope, and a second claim must fail. */
    envelope.state = "solving";
    if (expiryTimer) { window.clearInterval(expiryTimer); expiryTimer = null; }
    els["expiry-countdown"].textContent = "claimed";
    setMetaState("claimed — solving");
    els["open-button"].disabled = true;
    hideError();
    setStatus("Envelope claimed (once) and one-time key consumed. " +
      "Now the sequential work: " +
      envelope.iterations.toLocaleString("en-US") + " squarings, in order.");

    var total = envelope.iterations;
    var done = 0;
    var x = envelope.base;
    var chunk = Math.max(150, Math.ceil(total / 70));

    els["progress-wrap"].hidden = false;
    els["solve-progress"].setAttribute("aria-valuemax", String(total));
    els["solve-progress"].setAttribute("aria-valuenow", "0");
    els["progress-fill"].style.width = "0%";
    els["progress-count"].textContent = "0 / " + total.toLocaleString("en-US");

    function step() {
      var end = Math.min(done + chunk, total);
      for (; done < end; done++) {
        x = (x * x) % MODULUS; /* the sequential work itself */
      }
      els["solve-progress"].setAttribute("aria-valuenow", String(done));
      els["progress-fill"].style.width = (done / total) * 100 + "%";
      els["progress-count"].textContent =
        done.toLocaleString("en-US") + " / " + total.toLocaleString("en-US");

      if (done < total) {
        /* Paced in chunks so progress can render; the squarings above are
           the real sequential work of this simulation. */
        solveTimer = window.setTimeout(step, reducedMotion.matches ? 8 : 34);
        return;
      }

      var payload = xorBytes(
        envelope.ciphertext,
        keystream(x, envelope.ciphertext.length)
      );
      var plainBytes = payload.slice(0, payload.length - 4);
      var storedCheck =
        ((payload[payload.length - 4] << 24) |
         (payload[payload.length - 3] << 16) |
         (payload[payload.length - 2] << 8) |
         payload[payload.length - 1]) >>> 0;
      if (checksum(plainBytes) !== storedCheck) {
        envelope.state = "burned";
        setMetaState("burned");
        showError(
          "Authentication failed.",
          "The opened payload did not verify, so no plaintext is shown. " +
          "In the real protocol, tampering with ciphertext, puzzle " +
          "parameters, timestamps, or associated data fails the same way."
        );
        setStatus("Opening failed authentication. No plaintext shown.");
        els["progress-wrap"].hidden = true;
        els["open-button"].hidden = true;
        els["second-open-button"].hidden = false;
        return;
      }
      reveal(new TextDecoder().decode(plainBytes));
    }
    step();
  }

  function secondOpen() {
    showError(
      "Second open refused.",
      "This envelope was already claimed and its one-time key already " +
      "consumed, so the honest state machine has nothing left to open " +
      "with. That is read-once as the protocol defines it: the honest " +
      "state permits one read. It never meant a copied envelope or key " +
      "could not be reused by someone who kept them."
    );
    setStatus("Second open refused: envelope already claimed and burned.");
  }

  /* ---------- wiring ---------- */

  els["seal-form"].addEventListener("submit", seal);
  els["open-button"].addEventListener("click", openOnce);
  els["second-open-button"].addEventListener("click", secondOpen);
  els["reset-button"].addEventListener("click", function () {
    resetDemo(true);
    setStatus("Demo reset. Seal a new ghost whenever you are ready.");
  });
  els["error-reset-button"].addEventListener("click", function () {
    resetDemo(true);
  });

  /* Loading state first; the page underneath is already rendered, so
     there is never a blank screen. */
  window.setTimeout(function () {
    var loading = els["loading-state"];
    loading.classList.add("is-done");
    window.setTimeout(function () {
      if (loading.parentNode) loading.parentNode.removeChild(loading);
    }, reducedMotion.matches ? 30 : 380);
  }, 420);
})();
