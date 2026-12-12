import { SANDBOX_URL } from "./config.js";

const dialog = document.querySelector("[data-welcome-dialog]");
const enterButton = document.querySelector("[data-enter]");
const acceptButton = document.querySelector("[data-accept-enter]");
const agreement = document.querySelector("[data-agree]");
const closeButton = document.querySelector("[data-close-dialog]");
const runSection = document.querySelector("#run-it-yourself");
const runHeading = document.querySelector("#run-title");
const sandboxNotice = document.querySelector("[data-sandbox-notice]");
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const storageKey = "secvanta-terms-accepted";
let accepted = false;
let returnFocusTarget = enterButton;

try {
  accepted = window.localStorage.getItem(storageKey) === "yes";
} catch {
  accepted = false;
}

function continueToApp() {
  if (SANDBOX_URL) {
    window.location.assign(SANDBOX_URL);
    return;
  }

  sandboxNotice.hidden = false;
  runSection.scrollIntoView({ behavior: reducedMotion.matches ? "auto" : "smooth", block: "start" });
  runHeading.focus({ preventScroll: true });
}

function openTerms(trigger = enterButton) {
  returnFocusTarget = trigger;
  if (!dialog.open) {
    dialog.showModal();
    agreement.focus();
  }
}

function storeAcceptance() {
  accepted = true;
  try {
    window.localStorage.setItem(storageKey, "yes");
  } catch {
    accepted = true;
  }
}

enterButton.addEventListener("click", event => {
  if (!accepted) {
    openTerms(event.currentTarget);
    return;
  }
  continueToApp();
});

agreement.addEventListener("change", () => {
  acceptButton.disabled = !agreement.checked;
});

acceptButton.addEventListener("click", () => {
  if (!agreement.checked) return;
  storeAcceptance();
  dialog.close("accepted");
  continueToApp();
});

closeButton.addEventListener("click", () => dialog.close("cancelled"));

dialog.addEventListener("close", () => {
  if (returnFocusTarget?.isConnected) {
    returnFocusTarget.focus({ preventScroll: true });
  }
});

if (!accepted) {
  openTerms();
}

const ticker = document.querySelector("[data-ticker-line]");
const samples = [
  "2026-12-12T00:00:00Z demo sshd[1000]: Failed password for admin from 192.0.2.42 port 41201 ssh2",
  "192.0.2.43 - - [12/Dec/2026:00:00:00 +0000] \"GET /missing-3 HTTP/1.1\" 404 123 \"-\" \"SecVanta-Simulator/1.0\"",
  "ML note · apache_access · 192.0.2.42 · activity differs from this entity's baseline"
];
let tickerTimer = null;
let tickerIndex = 0;
let tickerPosition = 0;
let tickerWaiting = false;

function stopTicker() {
  if (tickerTimer !== null) {
    window.clearTimeout(tickerTimer);
    tickerTimer = null;
  }
}

function tick() {
  if (document.hidden || reducedMotion.matches) return;

  const sample = samples[tickerIndex];
  if (tickerWaiting) {
    tickerIndex = (tickerIndex + 1) % samples.length;
    tickerPosition = 0;
    tickerWaiting = false;
    ticker.textContent = "";
  } else if (tickerPosition < sample.length) {
    tickerPosition += 1;
    ticker.textContent = sample.slice(0, tickerPosition);
  } else {
    tickerWaiting = true;
    tickerTimer = window.setTimeout(tick, 2300);
    return;
  }

  tickerTimer = window.setTimeout(tick, tickerWaiting ? 2300 : 19);
}

function syncTicker() {
  stopTicker();
  if (document.hidden || reducedMotion.matches) return;
  if (tickerPosition === 0 && !tickerWaiting) ticker.textContent = "";
  tickerTimer = window.setTimeout(tick, 180);
}

if (reducedMotion.matches) {
  ticker.textContent = samples[0];
} else {
  ticker.textContent = "";
  syncTicker();
}

document.addEventListener("visibilitychange", syncTicker);
reducedMotion.addEventListener("change", () => {
  stopTicker();
  if (reducedMotion.matches) {
    tickerPosition = 0;
    tickerWaiting = false;
    ticker.textContent = samples[0];
  } else {
    syncTicker();
  }
});

window.addEventListener("pagehide", () => {
  stopTicker();
  document.removeEventListener("visibilitychange", syncTicker);
}, { once: true });

document.querySelectorAll("[data-copy]").forEach(button => {
  button.addEventListener("click", async () => {
    const command = button.closest(".command-block")?.querySelector("code")?.textContent ?? "";
    const status = document.querySelector("[data-copy-status]");
    try {
      await navigator.clipboard.writeText(command);
      status.textContent = "Command copied.";
    } catch {
      status.textContent = "Copy failed. Select the command to copy it.";
    }
  });
});
