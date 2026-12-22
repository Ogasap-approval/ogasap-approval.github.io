import {
  AdminApprovalAbandonedError,
  createApprovalPollSource,
  enrollApprovalCredential,
  fetchPendingAdminRequest,
  fetchPendingPaymentSign,
  guardedSigningOptions,
  PollCancelledError,
  ServerBusyError,
  pollMigration,
  requestMigration,
  submitAdminApproval,
  submitBundleRejection
} from "./api-client.js";
import { createRejectionModal } from "./bundle-rejection.js";
import { decodeEncryptedBackupQrV1, encryptBackupQrV1, validateEncryptedBackupQrV1 } from "./backup-recovery.js";
import { utf8Decode } from "./core/crypto/bytes.js";
import { decodePhoneSharePackageV1, signNordeaAdminInputV1 } from "./core/protocol/signing.js";
import { validateNordeaAdminSigningInputV1 } from "./core/protocol/envelopes.js";
import {
  BANK_APPROVAL_SUPPRESSION,
  bankApprovalIsOutstanding,
  createAdminRequestController,
  mayAutoSignAdminAction,
  unrecognisedRequestNeedsHolder
} from "./admin-request.js";
import { authorizePendingPayments } from "./approval-kernel.js";
import {
  ADMIN_CHAIN_SERVER_BUSY_TEXT,
  credentialEnrollmentFailedText,
  migrationRequestFailedText,
  SUBMISSION_SCREEN_TITLE,
  submissionScreenText
} from "./approval-result-text.js";
import {
  abandonableRead,
  ADMIN_FETCH_TIMEOUT_MS,
  createAdminRenewalPass,
  createBankAccessGuard,
  createPollScheduler,
  createPollShell,
  createScreenWakeLock,
  FAST_POLL_INTERVAL_MS,
  serverBusyDelayMs,
  withBankAccessWarning,
  withTimeout
} from "./submission-guard.js";
import {
  createMultipartReassembler,
  MULTIPART_PREFIX
} from "./qr-encode.js";
import { createQrDetector } from "./qr-decode.js";
import { assertAppIntegrity, loadIntegrityManifest } from "./integrity.js";
import {
  buildBundleRowModel,
  buildHistoryRowModel,
  normalizeHistoryPayment,
  paymentCountText
} from "./payment-grouping.js";
import { amountMinorToDecimal } from "./payment-view.js";
import {
  backendOriginRequiresPrfUnlock,
  clearEnrollment,
  isStoragePersisted,
  loadBackendOrigin,
  loadPhoneSharePackage,
  loadPhoneSharePrfSalt,
  loadWebAuthnCredential,
  phoneSharePackageRequiresPrfUnlock,
  requestPersistentStorage,
  saveBackendOrigin,
  savePhoneSharePackage,
  saveWebAuthnCredential,
  setLocalShareUnlockVerifier
} from "./storage.js";
import {
  createApprovalCredential,
  isWebAuthnAvailable,
  prfWrapKeyFromCreationResult,
  randomPrfSaltBase64url,
  requestApprovalAssertion,
  requestPrfWrapKey
} from "./webauthn.js";

const RESET_CONFIRM_MS = 10000;
// Delay between decode attempts. The native BarcodeDetector decodes in ~no time,
// and the jsQR fallback now decodes a downscaled frame (see qr-decode.js), so a
// shorter interval gives more attempts/sec — catching a sharp, in-focus frame
// sooner — without pegging the CPU during the brief scan.
const QR_SCAN_INTERVAL_MS = 120;
const MIGRATION_POLL_INTERVAL_MS = 3000;
const SERVER_BUSY_POLL_STATUS = "Server busy — retrying";
const RECOVERY_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ids = [
  "runtimeStatus",
  "homeButton",
  "statusModal",
  "statusModalText",
  "statusModalClose",
  "approvalView",
  "historyView",
  "settingsView",
  "historyButton",
  "settingsButton",
  "bundleQueue",
  "bundleQueueTitle",
  "bundleQueueMeta",
  "bundleTabs",
  "kernelFrame",
  "historyShell",
  "unlockGate",
  "unlockGateButton",
  "historyUnlockGate",
  "historyUnlockGateButton",
  "deviceBadge",
  "approverValue",
  "deviceValue",
  "shareValue",
  "keyValue",
  "webauthnValue",
  "storageValue",
  "appVersionValue",
  "appHashValue",
  "backendOriginInput",
  "saveBackendButton",
  "unlockShareButton",
  "enablePrfButton",
  "scanEnrollmentButton",
  "finishQrEnrollmentButton",
  "createBackupButton",
  "startMigrationButton",
  "migrationNote",
  "enrollmentFile",
  "qrScanner",
  "qrScannerTitle",
  "qrViewfinder",
  "qrVideo",
  "qrScanHint",
  "qrEnrollPrompt",
  "qrEnrollMessage",
  "modalEnrollButton",
  "cancelQrScanButton",
  "qrModal",
  "qrModalTitle",
  "qrModalClose",
  "qrModalText",
  "qrModalSecret",
  "qrModalSecretValue",
  "qrModalSecretCopy",
  "resetButton",
  "recentCount",
  "recentApprovals",
  "activityDetail",
  "activityDetailTitle",
  "activityDetailApprover",
  "activityDetailSummary",
  "activityDetailRows",
  "activityDetailTableWrap",
  "activityDetailClose",
  "adminRequestPanel",
  "adminRequestBadge",
  "adminRequestTitle",
  "adminRequestProgress",
  "adminRequestDetails",
  "approveAdminRequestButton",
  "dismissAdminRequestButton",
  "submissionScreen",
  "submissionTitle",
  "submissionPhase",
  "submissionClock",
  "submissionLeave",
  "rejectModal",
  "rejectModalText",
  "rejectModalError",
  "rejectCancelButton",
  "rejectConfirmButton"
];
const els = Object.fromEntries(ids.map((id) => [id, document.querySelector(`#${id}`)]));
const appHeader = document.querySelector(".app-header");
const state = {
  phoneSharePackage: null,
  webauthnCredential: null,
  storagePersistent: null,
  integrityManifest: null,
  integrityError: null,
  appVersion: "",
  backendOrigin: "",
  backendOriginRequiresPrfUnlock: false,
  shareStorageRequiresPrfUnlock: false,
  prfWrapKey: null,
  prfSaltBase64url: "",
  pendingBundles: [],
  selectedBundleId: "",
  bundle: null,
  lastApprovalResult: null,
  recentApprovals: [],
  selectedApprovalId: "",
  approvedBundleIds: new Set(),
  // Rejected from this phone: kept out of the list even if a poll that started before the rejection
  // still has them as pending.
  rejectedBundleIds: new Set(),
  activeView: "approval",
  resetArmed: false,
  resetTimer: 0,
  qrStream: null,
  qrScanTimer: 0,
  qrScanMode: "enroll",
  backupReassembler: null,
  pendingQrPackage: null,
  qrEnrollPending: false,
  migrationRequired: false,
  pendingMigrationId: "",
  // Replaced whenever the passkey, the share or the backend is (endMigration): an answer that belongs to an older
  // one says nothing about this device.
  migrationContext: {},
  migrationRequesting: false,
  migrationPollActive: false,
  migrationPollTimer: 0,
  kernelReady: false,
  // From the kernel's "started" to its "settled": the submission screen is up, the poll loop is paused and a
  // screen wake lock is held. The poll's own timer and in-flight state live in `bundlePoll`.
  approvalSubmissionActive: false,
  lockGeneration: 0,
  autoUnlockInFlight: false,
  autoUnlockAttemptedGeneration: -1
};

function setStatus(message, level = "normal") {
  els.runtimeStatus.textContent = message;
  els.runtimeStatus.className = level === "error" ? "status-line error" : level === "warning" ? "status-line warning" : "status-line";
  els.runtimeStatus.classList.add("status-button");
  els.runtimeStatus.title = message;
  els.runtimeStatus.setAttribute("aria-label", `Status: ${message}`);
  els.statusModalText.textContent = message;
}

// Where a move to this phone stands. It has its own line in Settings because the status line is taken over by the
// next poll within the same instant. An empty message removes it.
function setMigrationNote(message, level = "normal") {
  els.migrationNote.textContent = message;
  els.migrationNote.className = level === "normal" ? "status-line" : `status-line ${level}`;
  els.migrationNote.classList.toggle("hidden", !message || !state.phoneSharePackage);
  if (message && state.phoneSharePackage) {
    setStatus(message, level);
  }
}

function showStatusModal() {
  els.statusModal.classList.remove("hidden");
  els.runtimeStatus.setAttribute("aria-expanded", "true");
  els.statusModalClose.focus();
}

function hideStatusModal() {
  els.statusModal.classList.add("hidden");
  els.runtimeStatus.setAttribute("aria-expanded", "false");
  els.runtimeStatus.focus();
}

function prfErrorMessage(error) {
  const message = error?.message || String(error);
  return error?.name && error.name !== "Error" ? `${error.name}: ${message}` : message;
}

function isNoPrfKeyError(error) {
  return /WebAuthn PRF returned no key/u.test(error?.message || String(error));
}

function prfReenrollMessage() {
  return "Credential does not support WebAuthn PRF. Reset and re-enroll with a PRF-capable passkey provider.";
}

function initialPrfReason(credential) {
  if (credential.prf_creation_result_available) {
    return credential.prf_creation_error || "PRF result could not be used";
  }
  if (credential.prf_creation_enabled) {
    return "No PRF result returned at registration";
  }
  return "PRF extension not enabled at registration";
}

function needsShareUnlock() {
  return Boolean(state.webauthnCredential && state.shareStorageRequiresPrfUnlock && !state.phoneSharePackage);
}

function publicCredentialForLockedState() {
  if (!state.webauthnCredential?.credential_id) {
    return null;
  }
  return {
    credential_id: state.webauthnCredential.credential_id,
    type: state.webauthnCredential.type ?? "public-key",
    prf_enabled: state.webauthnCredential.prf_enabled === true,
    prf_salt_base64url: state.webauthnCredential.prf_salt_base64url ?? ""
  };
}

function storagePersistenceText() {
  if (state.storagePersistent === null) {
    return "Checking";
  }
  return state.storagePersistent ? "Persistent" : "Not persistent";
}

function prfStorageText() {
  const pkg = state.phoneSharePackage;
  const credential = state.webauthnCredential;
  const locked = needsShareUnlock();
  if (locked) {
    return "PRF active, locked";
  }
  if (credential?.prf_enabled) {
    return "PRF active";
  }
  if (credential?.prf_needs_reenroll) {
    return `Local AES, ${credential.prf_last_error || prfReenrollMessage()}`;
  }
  if (pkg && credential) {
    return credential.prf_last_error ? `Local AES, PRF unavailable: ${credential.prf_last_error}` : "Local AES, PRF not enabled";
  }
  return "No share";
}

function renderStorage() {
  const text = `${storagePersistenceText()} · ${prfStorageText()}`;
  els.storageValue.textContent = text;
  els.storageValue.title = text;
}

function renderUnlockGate() {
  const locked = needsShareUnlock();
  els.unlockGate.classList.toggle("hidden", !locked);
  els.kernelFrame.classList.toggle("hidden", locked);
  els.bundleQueue.classList.toggle("hidden", locked || state.pendingBundles.length <= 1);
  els.historyUnlockGate.classList.toggle("hidden", !locked);
  els.historyShell.classList.toggle("hidden", locked);
  queueAutoUnlock();
  renderSubmissionScreen();
}

function lockPrfSession(message = "App locked") {
  if (!state.shareStorageRequiresPrfUnlock || !state.phoneSharePackage) {
    return false;
  }

  clearPollTimer();
  // An open confirmation goes with the lock, even one posting: it must not cover the unlock gate. The
  // POST finishes on the share it was sent with.
  rejection.dismiss();
  state.lockGeneration += 1;
  state.autoUnlockInFlight = false;
  state.phoneSharePackage = null;
  state.webauthnCredential = publicCredentialForLockedState();
  state.prfWrapKey = null;
  state.prfSaltBase64url = "";
  if (state.backendOriginRequiresPrfUnlock) {
    state.backendOrigin = "";
  }
  state.pendingBundles = [];
  state.selectedBundleId = "";
  state.bundle = null;
  state.lastApprovalResult = null;
  state.recentApprovals = [];
  state.selectedApprovalId = "";
  // A pending bank-admin request must not survive a lock: it was fetched for an unlocked device.
  adminRequests.clear();
  bankAccess.invalidate();
  stopQrScanner();
  renderEnrollment();
  renderRecentApprovals();
  renderBundleQueue();
  // The cleared request has to leave the SCREEN, not just the controller. Its panel owns the
  // approval view while it is up, and an owned view hides the unlock gate — so a stale panel left
  // behind by a lock would hide the one control that can undo the lock.
  renderAdminRequest();
  sendKernelState();
  // After the renders above: nothing seen under the share outlives it, the payment wait included.
  pollShell.reset();
  setStatus(message, "warning");
  return true;
}

function clearTransientApprovalResult() {
  if (!state.lastApprovalResult) {
    return false;
  }
  state.lastApprovalResult = null;
  sendKernelState();
  return true;
}

function handleAppHidden() {
  if (state.qrStream) {
    stopQrScanner();
  }
  if (!lockPrfSession("App locked")) {
    clearTransientApprovalResult();
  }
}

function routeFromLocation() {
  const route = window.location.hash.slice(1);
  return ["approval", "history", "settings"].includes(route) ? route : "approval";
}

function routeHash(view) {
  return `#${view}`;
}

function setRoute(view, mode = "push") {
  const nextState = { view };
  const nextHash = routeHash(view);
  if (mode === "replace") {
    window.history.replaceState(nextState, "", nextHash);
  } else if (window.history.state?.view !== view || window.location.hash !== nextHash) {
    window.history.pushState(nextState, "", nextHash);
  }
}

function showView(view, options = {}) {
  state.activeView = view;
  els.approvalView.classList.toggle("hidden", view !== "approval");
  els.historyView.classList.toggle("hidden", view !== "history");
  els.settingsView.classList.toggle("hidden", view !== "settings");
  els.historyButton.classList.toggle("active", view === "history");
  els.historyButton.setAttribute("aria-pressed", String(view === "history"));
  els.settingsButton.classList.toggle("active", view === "settings");
  els.settingsButton.setAttribute("aria-pressed", String(view === "settings"));
  if (view === "history") {
    renderRecentApprovals();
  }
  renderUnlockGate();
  if (options.history === "push" || options.history === "replace") {
    setRoute(view, options.history);
  }
}

function toggleView(view) {
  showView(state.activeView === view ? "approval" : view, { history: "push" });
}

function kernelFrameUrl() {
  return "./kernel.html";
}

function kernelTargetOrigin() {
  return new URL(els.kernelFrame.src, window.location.href).origin;
}

function normalizeBackendOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== "https:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
    throw new Error("Backend URL must use HTTPS");
  }
  url.pathname = "";
  url.search = "";
  url.hash = "";
  return url.origin;
}

async function backendOriginChangeChallengeBytes(nextOrigin) {
  if (!state.phoneSharePackage || !state.webauthnCredential) {
    throw new Error("Enroll device before saving backend URL");
  }

  const context = [
    "APPROVAL_BACKEND_ORIGIN_CHANGE_V1",
    `page_origin:${window.location.origin}`,
    `approver_id:${state.phoneSharePackage.approver_id}`,
    `device_id:${state.phoneSharePackage.device_id}`,
    `share_index:${state.phoneSharePackage.share_index}`,
    `key_id:${state.phoneSharePackage.key_id}`,
    `credential_id:${state.webauthnCredential.credential_id}`,
    `current_backend_origin:${state.backendOrigin || "-"}`,
    `next_backend_origin:${nextOrigin}`
  ].join("\n");
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${context}\n`)));
}

async function authorizeBackendOriginChange(nextOrigin) {
  const challengeBytes = await backendOriginChangeChallengeBytes(nextOrigin);
  setStatus("Confirm backend change with WebAuthn");
  await requestApprovalAssertion({
    credentialId: state.webauthnCredential.credential_id,
    challengeBytes
  }).catch((error) => {
    throw new Error(`Backend change approval failed: ${error.message}`);
  });
}

function backendOriginStorageOptions() {
  if (!state.webauthnCredential?.prf_enabled) {
    return {};
  }
  if (!state.prfWrapKey || !state.prfSaltBase64url) {
    throw new Error("Unlock share before saving backend URL");
  }
  return {
    prfWrapKey: state.prfWrapKey,
    prfSaltBase64url: state.prfSaltBase64url
  };
}

function clearResetArming() {
  if (state.resetTimer) {
    clearTimeout(state.resetTimer);
    state.resetTimer = 0;
  }
  state.resetArmed = false;
  els.resetButton.textContent = "Reset";
}

function armReset() {
  state.resetArmed = true;
  els.resetButton.textContent = "Confirm Reset";
  setStatus("Click Confirm Reset to clear this device, then confirm with WebAuthn.", "warning");
  if (state.resetTimer) {
    clearTimeout(state.resetTimer);
  }
  state.resetTimer = setTimeout(() => {
    clearResetArming();
    setStatus("Reset cancelled");
  }, RESET_CONFIRM_MS);
}

async function resetEnrollmentChallengeBytes() {
  const context = [
    "APPROVAL_ENROLLMENT_RESET_V1",
    `page_origin:${window.location.origin}`,
    `approver_id:${state.phoneSharePackage?.approver_id ?? "-"}`,
    `device_id:${state.phoneSharePackage?.device_id ?? "-"}`,
    `share_index:${state.phoneSharePackage?.share_index ?? "-"}`,
    `key_id:${state.phoneSharePackage?.key_id ?? "-"}`,
    `credential_id:${state.webauthnCredential?.credential_id ?? "-"}`
  ].join("\n");
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${context}\n`)));
}

async function authorizeEnrollmentReset() {
  if (!state.webauthnCredential) {
    return;
  }

  const challengeBytes = await resetEnrollmentChallengeBytes();
  setStatus("Confirm reset with WebAuthn");
  await requestApprovalAssertion({
    credentialId: state.webauthnCredential.credential_id,
    challengeBytes
  }).catch((error) => {
    throw new Error(`Reset approval failed: ${error.message}`);
  });
}

async function localShareUnlockChallengeBytes() {
  const context = [
    "APPROVAL_LOCAL_SHARE_UNLOCK_V1",
    `page_origin:${window.location.origin}`,
    `credential_id:${state.webauthnCredential?.credential_id ?? "-"}`
  ].join("\n");
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${context}\n`)));
}

// Issue #26: user-verification gate the storage layer runs before unwrapping a
// local-AES (non-PRF) phone share. Returns without a ceremony when no credential
// is registered yet (nothing to verify against).
async function verifyLocalShareUnlock() {
  if (!state.webauthnCredential?.credential_id) {
    return;
  }
  setStatus("Confirm with WebAuthn to unlock the local share");
  await requestApprovalAssertion({
    credentialId: state.webauthnCredential.credential_id,
    challengeBytes: await localShareUnlockChallengeBytes()
  });
}

function totalText(totals = []) {
  return totals.map((total) => amountMinorToDecimal(total.amount_minor, total.currency)).join(", ");
}

function bankPaymentSummaryText(payments = []) {
  const counts = {
    executed: 0,
    pending: 0,
    failed: 0
  };
  for (const payment of payments) {
    const bankStatus = String(payment.bank_status ?? "").toLowerCase();
    const paymentStatus = String(payment.bank_payment_status ?? "").toUpperCase();
    if (paymentStatus === "PAYMENT_EXECUTED" || bankStatus === "executed") {
      counts.executed += 1;
    } else if (
      ["PAYMENT_REJECTED", "PAYMENT_CANCELLED", "AUTHORIZATION_FAILED"].includes(paymentStatus) ||
      ["failed", "auth_expired", "key_inactive", "date_invalid"].includes(bankStatus) ||
      payment.bank_error
    ) {
      counts.failed += 1;
    } else if (paymentStatus || bankStatus) {
      counts.pending += 1;
    }
  }

  const total = counts.executed + counts.pending + counts.failed;
  if (total === 0) {
    return "";
  }
  if (counts.executed === total) {
    return "Bank executed";
  }
  if (counts.failed === total) {
    return "Bank failed";
  }
  if (counts.pending === total) {
    return "";
  }
  const parts = [
    counts.executed ? `${counts.executed} executed` : "",
    counts.pending ? `${counts.pending} pending` : "",
    counts.failed ? `${counts.failed} failed` : ""
  ].filter(Boolean);
  return `Bank mixed: ${parts.join(", ")}`;
}

function bankSubmissionText(submission, payments = []) {
  if (submission?.status === "date_invalid") {
    return "Bank date expired";
  }
  const paymentSummary = bankPaymentSummaryText(payments);
  if (paymentSummary) {
    return paymentSummary;
  }
  if (!submission) {
    return "";
  }
  if (!submission.enabled) {
    return "Bank disabled";
  }
  const total = submission.total_payment_count ?? submission.payment_count ?? 0;
  const done = submission.payment_count ?? 0;
  if (submission.status === "queued") {
    return "Bank queued";
  }
  if (submission.status === "submitting") {
    return `Bank ${done}/${total}`;
  }
  if (submission.status === "executed") {
    return "Bank executed";
  }
  if (submission.status === "submitted") {
    return "Bank submitted";
  }
  if (submission.status === "auth_expired") {
    return "Bank auth expired";
  }
  if (submission.status === "key_refreshing") {
    return "Bank key renewal";
  }
  if (submission.status === "key_inactive") {
    return "Bank key inactive";
  }
  if (submission.status === "date_invalid") {
    return "Bank date expired";
  }
  if (submission.status === "failed") {
    return "Bank failed";
  }
  return `Bank ${submission.status}`;
}

function bankPaymentStatusText(payment) {
  if (payment.bank_status === "auth_expired" || payment.bank_error === "bank_access_token_expired") {
    return "Bank auth expired";
  }
  if (payment.bank_status === "key_refreshing" || payment.bank_error === "bank_signing_key_inactive_refreshing") {
    return "Bank key renewal";
  }
  if (payment.bank_status === "key_inactive" || payment.bank_error === "bank_signing_key_inactive") {
    return "Bank key inactive";
  }
  if (payment.bank_status === "date_invalid" || payment.bank_error === "bank_originating_date_expired") {
    return "Bank date expired";
  }
  if (payment.bank_error) {
    return `Bank failed: ${payment.bank_error}`;
  }
  const status = payment.bank_payment_status ?? payment.bank_status;
  if (!status) {
    return "";
  }
  const reason = payment.bank_payment_status_reason ? ` · ${payment.bank_payment_status_reason}` : "";
  return `Bank ${status}${reason}`;
}

function shortBundleId(bundleId = "") {
  return bundleId.length > 18 ? `${bundleId.slice(0, 10)}...${bundleId.slice(-6)}` : bundleId;
}

function pendingBundleTotalText(bundle) {
  return totalText(bundle?.totals ?? []) || "-";
}

function pendingBundleTitle(bundle, index) {
  // Counts payments, not bank instructions, so the tab agrees with the rows the kernel renders --
  // it runs the same grouping over the same signed bodies. Falls back to the raw instruction count
  // if they cannot be derived: this is only a queue label, and a bundle the shell cannot read is
  // still rejected by the kernel, which is what actually gates signing.
  const inputs = bundle?.payment_inputs ?? [];
  let count;
  try {
    count = paymentCountText(buildBundleRowModel(inputs));
  } catch {
    count = `${inputs.length} payment${inputs.length === 1 ? "" : "s"}`;
  }
  return `Bundle ${index + 1} · ${count}`;
}

function renderBundleQueue() {
  const bundles = state.pendingBundles;
  const multiple = bundles.length > 1 && !needsShareUnlock();
  els.bundleQueue.classList.toggle("hidden", !multiple);
  els.bundleTabs.replaceChildren();
  if (!multiple) {
    els.bundleQueueTitle.textContent = bundles.length === 1 ? "1 bundle pending" : "No bundles pending";
    els.bundleQueueMeta.textContent = "";
    return;
  }

  const selectedIndex = Math.max(0, bundles.findIndex((bundle) => bundle.bundle_id === state.selectedBundleId));
  els.bundleQueueTitle.textContent = `${bundles.length} bundles pending`;
  els.bundleQueueMeta.textContent = `Reviewing ${selectedIndex + 1} of ${bundles.length}`;

  bundles.forEach((bundle, index) => {
    const selected = bundle.bundle_id === state.selectedBundleId;
    const tab = document.createElement("button");
    tab.type = "button";
    tab.className = `bundle-tab${selected ? " selected" : ""}`;
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-selected", String(selected));
    tab.title = bundle.bundle_id;
    tab.addEventListener("click", () => selectPendingBundle(bundle.bundle_id, { userSelected: true }));

    const label = document.createElement("strong");
    label.textContent = pendingBundleTitle(bundle, index);
    const meta = document.createElement("span");
    meta.textContent = `${pendingBundleTotalText(bundle)} · ${shortBundleId(bundle.bundle_id)}`;
    tab.append(label, meta);
    els.bundleTabs.append(tab);
  });
}

function selectPendingBundle(bundleId, options = {}) {
  const bundle = state.pendingBundles.find((item) => item.bundle_id === bundleId) ?? null;
  state.selectedBundleId = bundle?.bundle_id ?? "";
  state.bundle = bundle;
  renderBundleQueue();
  sendKernelState();
  if (options.userSelected && bundle) {
    setBundleStatus(`Reviewing ${shortBundleId(bundle.bundle_id)}`);
  }
}

function timeText(iso) {
  const time = Date.parse(iso);
  if (!Number.isFinite(time)) {
    return "-";
  }
  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit"
  }).format(new Date(time));
}

function approvalTimeText(approval) {
  return timeText(approval?.approved_at || approval?.received_at);
}

function cell(text, className = "") {
  const value = document.createElement("td");
  value.textContent = text;
  if (className) {
    value.className = className;
  }
  return value;
}

function span(text, className = "") {
  const value = document.createElement("span");
  value.textContent = text;
  if (className) {
    value.className = className;
  }
  return value;
}

function emptyRow(text = "-") {
  const row = document.createElement("tr");
  const value = cell(text);
  value.colSpan = 3;
  value.className = "empty-state";
  row.append(value);
  return row;
}

function paymentTextCell(payment) {
  const td = cell(payment.remittance_text || "-");
  const status = bankPaymentStatusText(payment);
  if (status) {
    const detail = document.createElement("span");
    detail.className = "payment-status-line";
    detail.textContent = status;
    td.append(document.createElement("br"), detail);
  }
  return td;
}

function renderPaymentRows(target, payments) {
  target.replaceChildren();
  if (payments.length === 0) {
    target.append(emptyRow("Payment details unavailable"));
    return;
  }

  for (const payment of payments) {
    const row = document.createElement("tr");
    row.append(
      // Falls back to "-" for a bundle approved before the debtor account was carried through, so
      // old history stays renderable rather than showing an empty column.
      cell(payment.debtor_account_masked || "-"),
      cell(payment.creditor_account || "-"),
      paymentTextCell(payment),
      cell(amountMinorToDecimal(payment.amount_minor ?? "0", payment.currency ?? ""), "numeric")
    );
    target.append(row);
  }
}

// UNGROUPED line items, one per bank instruction. bankPaymentSummaryText counts these, and those
// counts describe transfers at the bank -- so they must not be fed the grouped rows.
function visiblePaymentsFromApproval(approval) {
  if (!Array.isArray(approval?.visible_payments)) {
    return [];
  }
  return approval.visible_payments.map((payment) => normalizeHistoryPayment(payment));
}

// GROUPED display rows: split parts of one payout collapse into a single row at the summed amount.
// Takes the raw server items, because eligibility has to see which fields were actually absent.
function historyRowModel(approval) {
  return buildHistoryRowModel(approval?.visible_payments);
}

// A card with no line items at all means the server sent none -- not that the bundle paid nobody --
// so it keeps saying "-" rather than claiming a count of zero.
function historyCountText(model) {
  return model.transferCount === 0 ? "-" : paymentCountText(model);
}

function approvalShareText(approval) {
  const shareIndex = Number(approval?.share_index);
  if (!Number.isInteger(shareIndex)) {
    return "Share unknown";
  }
  return shareIndex === state.phoneSharePackage?.share_index ? `You, share ${shareIndex}` : `Share ${shareIndex}`;
}

function approvalApproverText(approval) {
  return `Approved by ${approvalShareText(approval)}`;
}

function renderRecentApprovals() {
  if (state.selectedApprovalId && !state.recentApprovals.some((approval) => approval.bundle_id === state.selectedApprovalId)) {
    state.selectedApprovalId = "";
  }
  els.historyView.classList.toggle("history-detail-open", Boolean(state.selectedApprovalId));

  const approvals = state.recentApprovals.slice(0, 20);
  els.recentCount.textContent = String(state.recentApprovals.length);
  els.recentApprovals.replaceChildren();

  if (approvals.length === 0) {
    const empty = document.createElement("div");
    empty.className = "activity-empty";
    empty.textContent = "No approvals in the last 24 hours";
    els.recentApprovals.append(empty);
    renderActivityDetail();
    return;
  }

  for (const approval of approvals) {
    const row = document.createElement("button");
    row.type = "button";
    row.className = `activity-row${approval.bundle_id === state.selectedApprovalId ? " selected" : ""}`;
    row.addEventListener("click", () => {
      state.selectedApprovalId = approval.bundle_id;
      renderRecentApprovals();
    });

    const main = document.createElement("div");
    main.className = "activity-main";
    const bundle = document.createElement("strong");
    bundle.textContent = historyCountText(historyRowModel(approval));
    const detail = document.createElement("span");
    detail.textContent = `Approved ${approvalTimeText(approval)} · ${shortBundleId(approval.bundle_id)}`;
    main.append(bundle, detail);

    const meta = document.createElement("div");
    meta.className = "activity-meta";
    const bankStatus = bankSubmissionText(approval.bank_submission, visiblePaymentsFromApproval(approval));
    meta.append(
      span(approvalApproverText(approval), "activity-approver"),
      ...(bankStatus ? [span(bankStatus, "activity-status")] : []),
      span(totalText(approval.totals) || "-", "activity-total")
    );
    row.append(main, meta);
    els.recentApprovals.append(row);
  }
  renderActivityDetail();
}

function renderActivityDetail() {
  const approval = state.recentApprovals.find((item) => item.bundle_id === state.selectedApprovalId);
  if (!approval) {
    els.activityDetail.classList.add("activity-detail-empty");
    els.activityDetailTitle.textContent = "No bundle selected";
    els.activityDetailApprover.textContent = "-";
    els.activityDetailApprover.classList.add("hidden");
    els.activityDetailSummary.textContent = "Approved last 24h";
    els.activityDetailTableWrap.classList.add("hidden");
    els.activityDetailClose.classList.add("hidden");
    els.activityDetailRows.replaceChildren(emptyRow());
    return;
  }

  els.activityDetail.classList.remove("activity-detail-empty");
  const detailRows = historyRowModel(approval);
  els.activityDetailTitle.textContent = historyCountText(detailRows);
  els.activityDetailApprover.textContent = approvalApproverText(approval);
  els.activityDetailApprover.classList.remove("hidden");
  els.activityDetailSummary.textContent = [
    totalText(approval.totals) || "-",
    `Approved ${approvalTimeText(approval)}`,
    bankSubmissionText(approval.bank_submission, visiblePaymentsFromApproval(approval)),
    shortBundleId(approval.bundle_id)
  ].filter(Boolean).join(" · ");
  els.activityDetailTableWrap.classList.remove("hidden");
  els.activityDetailClose.classList.remove("hidden");
  renderPaymentRows(els.activityDetailRows, detailRows.rows);
}

// The hold on Approve while bank access is renewed, and the one admin pass behind it. A change in what it
// holds is sent straight to the kernel, and the status line follows it while a bundle is waiting.
const bankAccess = createBankAccessGuard({
  runPass: (pass) => refreshPendingAdminRequest(pass),
  onChange: () => {
    sendKernelState();
    if (state.bundle && bankAccess.state !== "renewing") {
      setBundleReadyStatus(state.pendingBundles.length);
    }
  }
});

function setBundleReadyStatus(count) {
  setBundleStatus(count > 1 ? `${count} bundles ready for review` : "Bundle ready for review");
}

// Every status line written about a bundle on screen goes through here, so the unconfirmed-renewal warning
// is never replaced by routine text while Approve is enabled under it.
function setBundleStatus(message) {
  const status = withBankAccessWarning(bankAccess.state, message);
  setStatus(status.message, status.level);
}

function sendKernelState() {
  if (!state.kernelReady || !els.kernelFrame.contentWindow) {
    return;
  }
  els.kernelFrame.contentWindow.postMessage({
    source: "approval-shell",
    type: "state",
    phoneSharePackage: state.phoneSharePackage,
    webauthnCredential: state.webauthnCredential,
    backendOrigin: state.backendOrigin,
    bundle: state.bundle,
    lastApprovalResult: state.lastApprovalResult,
    approvedBundleIds: [...state.approvedBundleIds],
    // Open, or an attempt still out after a lock dismissed it: either way Approve stays off.
    rejectionActive: rejection.isOpen() || rejection.isPending(),
    // "renewing" holds Approve until this phone has renewed the bank access (see submission-guard.js).
    bankAccessState: bankAccess.state
  }, kernelTargetOrigin());
}

// --- Rejecting a bundle -------------------------------------------------------
//
// The kernel freezes the bundle on "Afvis bundle" and posts it here; this asks for confirmation and sends
// exactly that (bundle-rejection.js). While the modal is up, everything else is out of reach, the kernel
// frame included, and the kernel keeps its Approve button off.
const rejection = createRejectionModal({
  els: {
    modal: els.rejectModal,
    text: els.rejectModalText,
    error: els.rejectModalError,
    cancel: els.rejectCancelButton,
    confirm: els.rejectConfirmButton
  },
  setInert(on) {
    for (const element of [appHeader, els.bundleQueue, els.adminRequestPanel, els.historyView, els.settingsView, els.kernelFrame]) {
      if (element) {
        element.inert = on;
      }
    }
    sendKernelState();
  },
  send(body, { signal, assertStillValid }) {
    // Read now, not when the modal opened: a lock in between takes the share out of memory. From here a
    // lock stops anything not yet sent, and the answer is verified only with a share still unlocked.
    const share = state.phoneSharePackage;
    const backendOrigin = state.backendOrigin;
    const lockGeneration = state.lockGeneration;
    if (!share || !backendOrigin) {
      return Promise.reject(new Error("share locked"));
    }
    const unlockedAsSent = () => state.lockGeneration === lockGeneration && Boolean(state.phoneSharePackage);
    return submitBundleRejection(body, share, backendOrigin, {
      signal,
      assertStillValid: () => assertStillValid() && unlockedAsSent(),
      currentShare: () => (unlockedAsSent() ? state.phoneSharePackage : null)
    });
  },
  onSettled() {
    sendKernelState();
  },
  onRejected(request, outcome) {
    state.rejectedBundleIds.add(request.bundle_id);
    state.pendingBundles = state.pendingBundles.filter((bundle) => bundle.bundle_id !== request.bundle_id);
    selectPendingBundle(state.selectedBundleId === request.bundle_id ? state.pendingBundles[0]?.bundle_id ?? "" : state.selectedBundleId);
    setStatus(outcome.alreadyRejected ? "Bundle var allerede afvist" : "Bundle afvist");
    schedulePendingBundlePoll(1000);
  }
});

function openRejection(request) {
  // Never over an approval in flight: the kernel should not have asked, and the answer is the same.
  if (state.approvalSubmissionActive || !request?.bundle_id || !request.bundle_hash) {
    sendKernelState();
    return;
  }
  rejection.open(request);
  sendKernelState();
}

// --- The approval submission screen ------------------------------------------
//
// From the approve tap until the kernel posts "settled": the approval POST, its outcome (settled after
// unlock if the app locked once it had been sent), and the payment-authorization round, which needs the
// share in memory. For that whole period the shell stops polling, holds a screen wake lock, and covers the
// app with a screen saying what leaving would do. The kernel owns the words; the shell only draws them.
const wakeLock = createScreenWakeLock();

// An aria-live region re-announces on every write, and the kernel re-posts once a second for its clock.
function setTextIfChanged(element, text) {
  if (element && element.textContent !== text) {
    element.textContent = text;
  }
}

function renderSubmissionScreen(screen) {
  if (screen) {
    setTextIfChanged(els.submissionTitle, screen.title || SUBMISSION_SCREEN_TITLE);
    setTextIfChanged(els.submissionPhase, screen.phase ?? "");
    setTextIfChanged(els.submissionClock, screen.clock ?? "");
    setTextIfChanged(els.submissionLeave, screen.leave ?? "");
  }
  // Out of the way while the share is locked: the unlock gate underneath is the one control the holder must
  // reach, and unlocking is what lets the kernel settle an approval that had already been sent.
  const visible = state.approvalSubmissionActive && !needsShareUnlock();
  els.submissionScreen.classList.toggle("hidden", !visible);
  // Out of reach for keyboard and assistive tech as well as the pointer. Not the kernel frame: WebAuthn needs
  // its focus, and its own controls are disabled while it is busy.
  for (const element of [appHeader, els.bundleQueue, els.adminRequestPanel, els.historyView, els.settingsView]) {
    if (element) {
      element.inert = visible;
    }
  }
}

function beginApprovalSubmission() {
  state.approvalSubmissionActive = true;
  // Stops the loop dead, a run already in flight included: its end no longer re-arms the timer.
  bundlePoll.pause();
  wakeLock.hold();
  renderSubmissionScreen(submissionScreenText({ phase: "signing" }));
}

function endApprovalSubmission() {
  if (!state.approvalSubmissionActive) {
    return;
  }
  state.approvalSubmissionActive = false;
  wakeLock.release();
  renderSubmissionScreen();
  bundlePoll.resume(1000);
}

function handleKernelMessage(event) {
  if (event.source !== els.kernelFrame.contentWindow || event.data?.source !== "approval-kernel") {
    return;
  }
  if (event.origin !== kernelTargetOrigin()) {
    return;
  }
  // The kernel frame's taps never reach this document's listeners; what it reports instead is what they did.
  // Only those reports count: its renders ("height") and echoes follow every poll (KERNEL_ACTIVITY_MESSAGES).
  pollShell.kernelMessage(event.data.type);

  if (event.data.type === "ready") {
    state.kernelReady = true;
    // A kernel that has (re)loaded has no approval in flight, whatever this shell last heard from it.
    endApprovalSubmission();
    sendKernelState();
  } else if (event.data.type === "status") {
    setStatus(event.data.message, event.data.level ?? "normal");
  } else if (event.data.type === "started") {
    beginApprovalSubmission();
    state.lastApprovalResult = null;
    sendKernelState();
  } else if (event.data.type === "submission") {
    renderSubmissionScreen(event.data.screen);
  } else if (event.data.type === "settled") {
    endApprovalSubmission();
  } else if (event.data.type === "approved") {
    state.approvedBundleIds.add(event.data.bundle_id);
    state.lastApprovalResult = event.data.result ?? null;
    state.pendingBundles = state.pendingBundles.filter((bundle) => bundle.bundle_id !== event.data.bundle_id);
    selectPendingBundle(state.pendingBundles[0]?.bundle_id ?? "");
    sendKernelState();
    schedulePendingBundlePoll(1000);
  } else if (event.data.type === "reject-requested") {
    openRejection(event.data.request);
  } else if (event.data.type === "error") {
    state.lastApprovalResult = event.data.result ?? {
      status: "failed",
      title: "Approval failed",
      detail: event.data.message ?? "The approval could not be submitted."
    };
    sendKernelState();
    schedulePendingBundlePoll();
  }
}

function renderIntegrity() {
  if (state.integrityManifest?.manifest_sha256) {
    els.appHashValue.textContent = state.integrityManifest.manifest_sha256;
    els.appHashValue.title = state.integrityManifest.manifest_sha256;
    return;
  }
  els.appHashValue.textContent = state.integrityError ? "Unavailable" : "Checking";
  els.appHashValue.title = state.integrityError?.message ?? "";
}

// The version shown in Settings is the active service worker's CACHE_NAME (the
// build whose cached bytes are actually running). We display the trailing `v<N>`
// tag and keep the full cache name as the hover title.
function renderAppVersion() {
  const cacheName = state.appVersion;
  if (!cacheName) {
    els.appVersionValue.textContent = "Checking";
    els.appVersionValue.title = "";
    return;
  }
  const match = cacheName.match(/v\d+$/u);
  els.appVersionValue.textContent = match ? match[0] : cacheName;
  els.appVersionValue.title = cacheName.startsWith("approval-") ? cacheName : "";
}

// Ask the controlling service worker which build it is (round-trip over a
// MessageChannel). Resolves null when no worker controls the page yet (e.g. the
// very first load before activation) or the worker doesn't answer in time.
function requestServiceWorkerVersion(timeoutMs = 2000) {
  return new Promise((resolve) => {
    const controller = navigator.serviceWorker?.controller;
    if (!controller) {
      resolve(null);
      return;
    }
    const channel = new MessageChannel();
    const timer = setTimeout(() => resolve(null), timeoutMs);
    channel.port1.onmessage = (event) => {
      clearTimeout(timer);
      resolve(typeof event.data?.cacheName === "string" ? event.data.cacheName : null);
    };
    try {
      controller.postMessage({ type: "GET_VERSION" }, [channel.port2]);
    } catch {
      clearTimeout(timer);
      resolve(null);
    }
  });
}

async function refreshAppVersion() {
  const cacheName = await requestServiceWorkerVersion();
  if (cacheName) {
    state.appVersion = cacheName;
    renderAppVersion();
  }
}

function renderQrEnrollment() {
  const scanning = Boolean(state.qrStream);
  // After a successful scan we keep the same modal open but swap the viewfinder
  // for an enroll panel (a big Enroll button) instead of dropping the user back
  // to the settings card to find a tiny button / read a truncated status line.
  const enrollPrompt = state.qrEnrollPending && Boolean(state.pendingQrPackage);
  els.qrScanner.classList.toggle("hidden", !(scanning || enrollPrompt));
  els.qrViewfinder.classList.toggle("hidden", !scanning);
  els.qrScanHint.classList.toggle("hidden", !scanning);
  els.qrEnrollPrompt.classList.toggle("hidden", !enrollPrompt);
  els.qrScannerTitle.textContent = enrollPrompt ? "Finish enrollment" : "Scan QR";
  els.scanEnrollmentButton.disabled = scanning;
  els.finishQrEnrollmentButton.classList.toggle("hidden", !state.pendingQrPackage);
}

function canEnablePrfStorage() {
  return Boolean(
    state.webauthnCredential &&
    !state.webauthnCredential.prf_enabled &&
    !state.shareStorageRequiresPrfUnlock
  );
}

function renderEnrollment() {
  const pkg = state.phoneSharePackage;
  const credential = state.webauthnCredential;
  const enrolled = Boolean(pkg && credential);
  const locked = needsShareUnlock();
  const backendOriginLocked = locked || Boolean(state.backendOriginRequiresPrfUnlock && !state.prfWrapKey);
  els.deviceBadge.textContent = enrolled ? "Enrolled" : locked ? "Locked" : "Not enrolled";
  els.deviceBadge.className = `badge ${enrolled ? "badge-ok" : locked ? "badge-warn" : "badge-muted"}`;
  els.approverValue.textContent = pkg?.approver_id ?? "-";
  els.deviceValue.textContent = pkg?.device_id ?? "-";
  els.shareValue.textContent = pkg ? `${pkg.share_index} of ${pkg.players}, threshold ${pkg.threshold}` : locked ? "Locked by WebAuthn PRF" : "-";
  els.keyValue.textContent = pkg?.key_id ?? "-";
  els.webauthnValue.textContent = credential ? credential.prf_enabled ? "Registered + PRF" : "Registered" : "-";
  renderStorage();
  els.backendOriginInput.value = backendOriginLocked ? "" : state.backendOrigin;
  els.backendOriginInput.placeholder = backendOriginLocked ? "Unlock to view backend" : "https://example.com";
  els.backendOriginInput.disabled = backendOriginLocked;
  els.saveBackendButton.disabled = backendOriginLocked;
  els.unlockShareButton.classList.toggle("hidden", !locked);
  els.enablePrfButton.classList.toggle("hidden", !canEnablePrfStorage());
  els.createBackupButton.classList.toggle("hidden", !enrolled);
  els.startMigrationButton.classList.toggle("hidden", !(enrolled && state.migrationRequired));
  els.migrationNote.classList.toggle("hidden", !(enrolled && els.migrationNote.textContent));
  renderUnlockGate();
  renderIntegrity();
  renderAppVersion();
  renderQrEnrollment();
  sendKernelState();
}

function packageFromQrUrl(value) {
  try {
    const url = new URL(value);
    for (const key of ["package", "enrollment", "data"]) {
      const item = url.searchParams.get(key);
      if (item) {
        return item;
      }
    }
    return url.hash.length > 1 ? decodeURIComponent(url.hash.slice(1)) : value;
  } catch {
    return value;
  }
}

function base64urlToText(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + ((4 - normalized.length % 4) % 4), "=");
  const binary = atob(padded);
  return new TextDecoder().decode(Uint8Array.from(binary, (char) => char.charCodeAt(0)));
}

function validateEnrollmentPackage(pkg) {
  if (pkg?.version === "encrypted_backup_qr_v1") {
    // Recovery path (issue #40): accept the encrypted backup shape here; the
    // passphrase decrypt + share import happens in enrollFromParsedPackage.
    validateEncryptedBackupQrV1(pkg);
    return pkg;
  }
  decodePhoneSharePackageV1(pkg);
  return pkg;
}

async function recoverShareFromBackupQr(payload) {
  const entered = window.prompt("Enter your backup recovery code:");
  if (entered === null) {
    throw new Error("Backup recovery cancelled");
  }
  // Don't gate on an exact length: new backups use a 25-char code, but backups
  // made before the file-backup change used 32 — both must still restore. A wrong
  // code can only be detected by the AES-GCM tag, so turn that late failure into a
  // clear, actionable message instead of a generic decrypt error.
  const passphrase = normalizeRecoveryCode(entered);
  if (!passphrase) {
    throw new Error("No recovery code entered");
  }
  setStatus("Decrypting encrypted backup (Argon2id, this can take a few seconds)");
  try {
    return await decodeEncryptedBackupQrV1(payload, passphrase);
  } catch (error) {
    // A wrong recovery code can ONLY be detected by the AES-GCM auth tag, which
    // surfaces from backup-recovery.js as "backup decryption failed". Any OTHER
    // error means the backup DID decrypt but its contents failed validation —
    // surface that reason verbatim (it is structural, not secret) so a real
    // format/shape problem is diagnosable instead of being hidden behind a
    // generic "wrong code" message.
    const reason = String(error?.message ?? "");
    if (/decryption failed/iu.test(reason)) {
      throw new Error("Wrong recovery code, or this is not the matching backup file — re-enter the code and try again.", { cause: error });
    }
    throw new Error(`Backup decrypted, but the share did not validate: ${reason}`, { cause: error });
  }
}

async function enrollFromParsedPackage(parsed) {
  if (parsed?.version === "encrypted_backup_qr_v1") {
    const share = await recoverShareFromBackupQr(parsed);
    await enrollFromPackage(share);
    setStatus("Recovered share from encrypted backup; device enrolled");
    return;
  }
  await enrollFromPackage(parsed);
}

function parseEnrollmentPackageText(text) {
  let payload = packageFromQrUrl(text.trim());
  for (const prefix of ["approval-enrollment:", "approval-enrollment-v1:"]) {
    if (payload.startsWith(prefix)) {
      payload = payload.slice(prefix.length);
    }
  }

  let lastError = new Error("empty enrollment package");
  const candidates = [payload];
  if (!payload.startsWith("{")) {
    try {
      candidates.push(base64urlToText(payload));
    } catch (error) {
      lastError = error;
    }
  }

  for (const candidate of candidates) {
    try {
      return validateEnrollmentPackage(JSON.parse(candidate));
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError;
}

// Enrollment (#4/#35 PWA side): register the WebAuthn credential PUBLIC KEY with
// the backend registry so server-side assertion verification (and the
// fail-closed bundle-approval path) can validate this device's assertions. The
// backend binds the approver/device/share/key from the threshold backend-auth
// signature; we only supply the credential public key, its algorithm, RP ID and
// allowed origin. Best-effort: needs a configured backend origin and an exported
// public key (older records / public-only locked records may lack it).
async function enrollCredentialWithBackend(credential = state.webauthnCredential) {
  const isCurrent = migrationGuard();
  const pkg = state.phoneSharePackage;
  if (!state.backendOrigin || !pkg || !credential?.credential_id) {
    return false;
  }
  if (!credential.public_key_spki_base64url || !Number.isInteger(credential.public_key_alg) || !credential.rp_id) {
    return false;
  }
  await enrollApprovalCredential({
    version: "enroll_credential_v1",
    approver_id: pkg.approver_id,
    device_id: pkg.device_id,
    share_index: pkg.share_index,
    key_id: pkg.key_id,
    credential_id: credential.credential_id,
    public_key_spki_base64url: credential.public_key_spki_base64url,
    alg: credential.public_key_alg,
    rp_id: credential.rp_id,
    allowed_origins: [window.location.origin]
  }, pkg, state.backendOrigin, { assertStillValid: isCurrent });
  return true;
}

// Both ways a device reaches the backend's enrollment end here: enrolling with a backend already saved, and saving
// the backend on an enrolled device. A new phone always takes the second (its backend cannot be saved before it is
// enrolled), so the migration button has to be offered from either.
function showBackendEnrollmentFailure(context, done, error, options) {
  if (context !== state.migrationContext) {
    return;
  }
  if (error instanceof AdminApprovalAbandonedError) {
    setMigrationNote("The app locked before this phone was registered. Tap Save Backend to try again.", "warning");
    return;
  }
  if (error.code === "context_already_enrolled") {
    // New-phone case: the approver context already has a passkey, so this device cannot self-enroll. It must go
    // through operator-approved migration instead (Request Migration → operator approves on the backend).
    state.migrationRequired = true;
    renderEnrollment();
    setMigrationNote("This approver already has a device. Tap Request Migration to move approval to this phone.", "warning");
    return;
  }
  setStatus(credentialEnrollmentFailedText(done, error, options), "warning");
}

async function enrollFromPackage(pkg) {
  if (!isWebAuthnAvailable()) {
    throw new Error("WebAuthn is required on this browser");
  }

  // Enrolling REPLACES the signing context, and the controls stay reachable while already enrolled.
  // Invalidate here, before any await: a request fetched under the previous share package must not
  // remain displayed or become signable under the new one, and an approval already in flight under
  // the old package must be abandoned rather than completed. The hold is KEPT: if this enrollment fails
  // or is cancelled, the old share is still installed and still needs it.
  adminRequests.clear();
  bankAccess.cancelPasses();
  validateEnrollmentPackage(pkg);
  const credential = await createApprovalCredential({
    approverId: pkg.approver_id,
    deviceId: pkg.device_id
  });
  const prfWrap = await createPrfStorageWrap(credential);
  await savePhoneSharePackage(pkg, prfWrap ? {
    prfWrapKey: prfWrap.wrapKey,
    prfSaltBase64url: prfWrap.saltBase64url
  } : {});
  const storedCredential = storableCredentialRecord(credential, prfWrap);
  await saveWebAuthnCredential(storedCredential);
  // The new context begins HERE, synchronously, with no await before the share is installed: every state
  // sent to the kernel from now on carries the hold, and no bundle shown for the previous share is ever
  // published beside the new one. (A poll that started under the old share is discarded on return.)
  bankAccess.beginContext();
  state.bundle = null;
  state.pendingBundles = [];
  state.selectedBundleId = "";
  state.phoneSharePackage = pkg;
  state.webauthnCredential = storedCredential;
  // A move asked for with the previous passkey is not this passkey's.
  endMigration();
  state.shareStorageRequiresPrfUnlock = Boolean(prfWrap);
  state.prfWrapKey = prfWrap?.wrapKey ?? null;
  state.prfSaltBase64url = prfWrap?.saltBase64url ?? "";
  if (state.backendOrigin && prfWrap) {
    await saveBackendOrigin(state.backendOrigin, {
      prfWrapKey: prfWrap.wrapKey,
      prfSaltBase64url: prfWrap.saltBase64url
    });
    state.backendOriginRequiresPrfUnlock = true;
  }
  state.pendingQrPackage = null;
  renderEnrollment();
  sendKernelState();
  setStatus(prfWrap ? "Device enrolled with WebAuthn PRF storage" : "Device enrolled. Tap Enable PRF in Settings to test PRF storage.", prfWrap ? "normal" : "warning");
  if (state.backendOrigin) {
    const context = state.migrationContext;
    await enrollCredentialWithBackend(credential).catch((error) => {
      showBackendEnrollmentFailure(context, "Device enrolled locally", error, { what: "backend credential enrollment" });
    });
  }
  pollPendingBundles();
  recoverPendingPaymentAuthorization().catch(() => {});
}

function storableCredentialRecord(credential, prfWrap) {
  return {
    credential_id: credential.credential_id,
    type: credential.type,
    created_at: credential.created_at,
    // Non-secret enrollment material so the credential can be (re-)enrolled with
    // the backend registry whenever a backend origin is configured.
    rp_id: typeof credential.rp_id === "string" ? credential.rp_id : "",
    public_key_spki_base64url: typeof credential.public_key_spki_base64url === "string" ? credential.public_key_spki_base64url : "",
    public_key_alg: Number.isInteger(credential.public_key_alg) ? credential.public_key_alg : null,
    resident_key: credential.resident_key === true,
    webauthn_capabilities: credential.webauthn_capabilities ?? {},
    prf_creation_enabled: credential.prf_creation_enabled === true,
    prf_creation_result_available: credential.prf_creation_result_available === true,
    prf_enabled: Boolean(prfWrap),
    prf_salt_base64url: prfWrap?.saltBase64url ?? "",
    prf_last_checked_at: prfWrap ? new Date().toISOString() : "",
    prf_last_error: prfWrap ? "" : initialPrfReason(credential),
    prf_needs_reenroll: false
  };
}

async function createPrfStorageWrap(credential) {
  const creationWrapKey = await prfWrapKeyFromCreationResult(credential).catch((error) => {
    credential.prf_creation_error = prfErrorMessage(error);
    return null;
  });
  if (creationWrapKey && credential.prf_creation_salt_base64url) {
    return {
      wrapKey: creationWrapKey,
      saltBase64url: credential.prf_creation_salt_base64url
    };
  }

  return null;
}

async function unlockPrfShare() {
  if (!state.webauthnCredential) {
    throw new Error("WebAuthn credential is not registered");
  }
  const saltBase64url = state.webauthnCredential.prf_salt_base64url || await loadPhoneSharePrfSalt();
  if (!saltBase64url) {
    throw new Error("Missing WebAuthn PRF salt");
  }

  setStatus("Unlock share with WebAuthn");
  const prfWrapKey = await requestPrfWrapKey({
    credentialId: state.webauthnCredential.credential_id,
    saltBase64url
  });
  state.prfWrapKey = prfWrapKey;
  state.prfSaltBase64url = saltBase64url;
  const sharePackage = await loadPhoneSharePackage({ prfWrapKey });
  if (!sharePackage) {
    state.phoneSharePackage = null;
    throw new Error("Share unlock failed");
  }
  // Synchronously before the share is installed, as at enrollment: from here on the kernel is only ever
  // told about this share together with the hold on Approve.
  bankAccess.beginContext();
  state.phoneSharePackage = sharePackage;
  state.backendOriginRequiresPrfUnlock = await backendOriginRequiresPrfUnlock().catch(() => false);
  state.backendOrigin = await loadBackendOrigin({ prfWrapKey }).catch(() => "");
  if (state.backendOrigin && !state.backendOriginRequiresPrfUnlock) {
    await saveBackendOrigin(state.backendOrigin, { prfWrapKey, prfSaltBase64url: saltBase64url });
    state.backendOriginRequiresPrfUnlock = true;
  }
  state.shareStorageRequiresPrfUnlock = true;
  const storedCredential = await loadWebAuthnCredential().catch(() => null);
  state.webauthnCredential = {
    ...(storedCredential ?? state.webauthnCredential),
    prf_enabled: true,
    prf_salt_base64url: saltBase64url,
    prf_last_checked_at: new Date().toISOString(),
    prf_last_error: ""
  };
  await saveWebAuthnCredential(state.webauthnCredential);
  renderEnrollment();
  sendKernelState();
  setStatus("Share unlocked");
  pollShell.activity();
  pollPendingBundles({ queueIfBusy: true });
}

async function unlockFromLockedView() {
  const targetView = state.activeView === "history" ? "history" : "approval";
  try {
    await unlockPrfShare();
    showView(targetView);
  } catch (error) {
    setStatus(`Unlock failed: ${error.message}`, "error");
    showView(targetView);
  }
}

function queueAutoUnlock() {
  if (
    state.autoUnlockInFlight ||
    !needsShareUnlock() ||
    state.activeView === "settings" ||
    document.visibilityState !== "visible" ||
    state.autoUnlockAttemptedGeneration === state.lockGeneration
  ) {
    return;
  }

  state.autoUnlockInFlight = true;
  state.autoUnlockAttemptedGeneration = state.lockGeneration;
  setTimeout(() => {
    if (!needsShareUnlock() || state.activeView === "settings" || document.visibilityState !== "visible") {
      state.autoUnlockInFlight = false;
      return;
    }
    const targetView = state.activeView === "history" ? "history" : "approval";
    unlockPrfShare()
      .then(() => showView(targetView))
      .catch((error) => {
        setStatus(`Unlock cancelled: ${error.message}`, "warning");
      })
      .finally(() => {
        state.autoUnlockInFlight = false;
      });
  }, 150);
}

async function enablePrfStorage() {
  if (!state.phoneSharePackage || !state.webauthnCredential) {
    throw new Error("Enroll device before enabling PRF storage");
  }
  if (state.webauthnCredential.prf_enabled) {
    setStatus("PRF storage is already active");
    return;
  }

  const saltBase64url = randomPrfSaltBase64url();
  setStatus("Confirm PRF storage with WebAuthn");
  try {
    const prfWrapKey = await requestPrfWrapKey({
      credentialId: state.webauthnCredential.credential_id,
      saltBase64url
    });
    state.prfWrapKey = prfWrapKey;
    state.prfSaltBase64url = saltBase64url;
    await savePhoneSharePackage(state.phoneSharePackage, {
      prfWrapKey,
      prfSaltBase64url: saltBase64url
    });
    if (state.backendOrigin) {
      await saveBackendOrigin(state.backendOrigin, { prfWrapKey, prfSaltBase64url: saltBase64url });
      state.backendOriginRequiresPrfUnlock = true;
    }
    state.webauthnCredential = {
      ...state.webauthnCredential,
      prf_enabled: true,
      prf_salt_base64url: saltBase64url,
      prf_last_checked_at: new Date().toISOString(),
      prf_last_error: ""
    };
    await saveWebAuthnCredential(state.webauthnCredential);
    state.shareStorageRequiresPrfUnlock = true;
    renderEnrollment();
    sendKernelState();
    setStatus("Share storage upgraded to WebAuthn PRF");
  } catch (error) {
    const needsReenroll = isNoPrfKeyError(error);
    state.webauthnCredential = {
      ...state.webauthnCredential,
      prf_enabled: false,
      prf_last_checked_at: new Date().toISOString(),
      prf_last_error: needsReenroll ? prfReenrollMessage() : prfErrorMessage(error),
      prf_needs_reenroll: needsReenroll
    };
    await saveWebAuthnCredential(state.webauthnCredential);
    renderEnrollment();
    throw new Error(`PRF unavailable: ${state.webauthnCredential.prf_last_error}`);
  }
}

async function saveBackendFromSettings() {
  const origin = normalizeBackendOrigin(els.backendOriginInput.value.trim());
  await authorizeBackendOriginChange(origin);
  const storageOptions = backendOriginStorageOptions();
  await saveBackendOrigin(origin, storageOptions);
  // Saving the same backend again does not end a move it is still being asked about.
  if (origin !== state.backendOrigin || !(state.pendingMigrationId || state.migrationRequesting)) {
    endMigration();
  }
  state.backendOrigin = origin;
  state.backendOriginRequiresPrfUnlock = Boolean(storageOptions.prfWrapKey);
  // Different backend, different trust context: anything fetched from the previous one is discarded
  // rather than left approvable against the new one.
  adminRequests.clear();
  if (state.phoneSharePackage) {
    bankAccess.beginContext();
  } else {
    bankAccess.invalidate();
  }
  renderAdminRequest();
  renderEnrollment();
  setStatus("Backend saved");
  if (state.phoneSharePackage && state.webauthnCredential) {
    const context = state.migrationContext;
    await enrollCredentialWithBackend().catch((error) => {
      showBackendEnrollmentFailure(context, "Backend saved", error);
    });
  }
  pollPendingBundles();
}

async function enrollFromPackageFile(file) {
  if (!file) {
    return;
  }
  await enrollFromParsedPackage(parseEnrollmentPackageText(await file.text()));
  els.enrollmentFile.value = "";
}

function stopQrScanner(message = "") {
  if (state.qrScanTimer) {
    clearTimeout(state.qrScanTimer);
    state.qrScanTimer = 0;
  }
  if (state.qrStream) {
    for (const track of state.qrStream.getTracks()) {
      track.stop();
    }
    state.qrStream = null;
  }
  state.backupReassembler = null;
  state.qrScanMode = "enroll";
  els.qrVideo.pause();
  els.qrVideo.srcObject = null;
  renderQrEnrollment();
  if (message) {
    setStatus(message);
  }
}

async function scanQrFrame(detector) {
  if (!state.qrStream) {
    return;
  }

  try {
    const codes = await detector.detect(els.qrVideo);
    const rawValue = codes.find((code) => code.rawValue?.trim())?.rawValue;
    if (rawValue && await handleScannedValue(rawValue.trim())) {
      return;
    }
  } catch (error) {
    stopQrScanner();
    setStatus(`QR scan failed: ${error.message}`, "error");
    return;
  }

  state.qrScanTimer = setTimeout(() => {
    scanQrFrame(detector);
  }, QR_SCAN_INTERVAL_MS);
}

// Routes a decoded QR value by scan mode. Returns true when scanning is complete
// (camera stopped); false to keep scanning (e.g. waiting for more backup frames).
async function handleScannedValue(rawValue) {
  // enroll / recovery scan: a single enrollment package, or a multi-part backup.
  if (rawValue.startsWith(MULTIPART_PREFIX)) {
    const result = await state.backupReassembler.accept(rawValue);
    if (result.status === "progress") {
      setStatus(`Scanning backup… frame ${result.received}/${result.total}`);
      return false;
    }
    if (result.status === "error") {
      setStatus(`Backup QR error: ${result.error}. Keep aiming at the frames.`, "warning");
      state.backupReassembler = createMultipartReassembler();
      return false;
    }
    if (result.status === "complete") {
      state.pendingQrPackage = validateEnrollmentPackage(JSON.parse(utf8Decode(result.bytes)));
      await finishScannedEnrollment();
      return true;
    }
    return false;
  }

  state.pendingQrPackage = parseEnrollmentPackageText(rawValue);
  await finishScannedEnrollment();
  return true;
}

async function openScanner(mode) {
  state.qrScanMode = mode;
  state.pendingQrPackage = null;
  state.qrEnrollPending = false;
  state.backupReassembler = createMultipartReassembler();
  renderQrEnrollment();
  // Native BarcodeDetector (Chromium) when it supports QR, else the vendored
  // canvas+jsQR fallback for WebKit/iOS. Camera is the only hard requirement.
  const detector = await createQrDetector({
    hasCamera: Boolean(navigator.mediaDevices?.getUserMedia),
    BarcodeDetector: globalThis.BarcodeDetector ?? null
  });
  state.qrStream = await navigator.mediaDevices.getUserMedia({
    audio: false,
    // Enrollment QR packages are dense (~150 modules / ~1.5 KB). BarcodeDetector
    // reads the video's INTRINSIC frame, so the default capture (often 640x480)
    // blurs the modules together and never decodes — even with the code filling
    // the screen. Request HD; ideal (not exact) degrades gracefully on weaker
    // cameras and never throws OverconstrainedError.
    video: {
      facingMode: { ideal: "environment" },
      width: { ideal: 1920 },
      height: { ideal: 1080 }
    }
  });
  // Best-effort continuous autofocus for close-range scanning; advanced
  // constraints are silently ignored where unsupported.
  try {
    await state.qrStream.getVideoTracks()[0]?.applyConstraints({
      advanced: [{ focusMode: "continuous" }]
    });
  } catch {
    // focusMode unsupported on this device — the fixed/auto focus still works.
  }
  // Reveal the viewfinder BEFORE attaching the stream and calling play():
  // mobile browsers stall or reject play() on a still-hidden (display:none)
  // <video>, which previously left the camera live with no visible preview.
  renderQrEnrollment();
  els.qrVideo.srcObject = state.qrStream;
  try {
    await els.qrVideo.play();
  } catch {
    // autoplay + muted + playsinline restart playback on their own; a rejected
    // play() (common right after the element is revealed) must not abort scanning.
  }
  setStatus("Scanning enrollment QR");
  scanQrFrame(detector);
}

async function startQrEnrollment() {
  await openScanner("enroll");
}

async function finishQrEnrollment() {
  if (!state.pendingQrPackage) {
    throw new Error("Scan enrollment QR first");
  }
  await enrollFromParsedPackage(state.pendingQrPackage);
}

// Called once a package is scanned (state.pendingQrPackage set). Stops the camera
// but keeps the modal open — switching it from viewfinder to enroll panel — then
// tries to finish enrollment automatically. Auto-enroll usually works; if the
// passkey ceremony needs a fresh user gesture the panel stays put with a
// full-size Enroll button to tap, rather than dumping the user
// to a truncatable status line.
async function finishScannedEnrollment() {
  state.qrEnrollPending = true;
  els.qrEnrollMessage.textContent = "Finishing enrollment with your passkey…";
  stopQrScanner();
  try {
    await finishQrEnrollment();
    state.qrEnrollPending = false;
    renderQrEnrollment();
  } catch {
    // Most commonly the platform requires a fresh user gesture for the passkey
    // ceremony; the raw error is unhelpful here, so just prompt for the tap.
    els.qrEnrollMessage.textContent = "Tap Enroll to finish with your passkey.";
    renderQrEnrollment();
  }
}

// The in-modal Enroll button: a real user gesture, so the passkey ceremony is
// allowed. On success the modal closes; on failure the (full-size) error stays
// in the modal so it is readable, and the user can tap to retry.
async function enrollFromModal() {
  els.qrEnrollMessage.textContent = "Finishing enrollment with your passkey…";
  try {
    await finishQrEnrollment();
    state.qrEnrollPending = false;
  } catch (error) {
    els.qrEnrollMessage.textContent = error.message;
  }
  renderQrEnrollment();
}

function dismissQrEnrollPrompt() {
  state.qrEnrollPending = false;
  state.pendingQrPackage = null;
  renderQrEnrollment();
}

// The recovery code is the secret that protects the encrypted backup file. It is
// GENERATED (never user-chosen) so it can't be a weak, brute-forceable passphrase
// despite Argon2id. 125 bits of entropy in Crockford base32 (no I/L/O/U), shown
// once as five hyphen-separated 5-char groups — strong, yet feasible to write down.
const RECOVERY_CODE_CHARS = 25; // 25 Crockford-base32 chars = 125 bits, drawn from 16 random bytes (the 3 trailing bits are discarded)

function generateRecoveryCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(Math.ceil((RECOVERY_CODE_CHARS * 5) / 8)));
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < RECOVERY_CODE_CHARS) {
      out += RECOVERY_CODE_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out;
}

// Display form: five 5-char groups (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX) for easy
// hand-transcription. The hyphens are presentation only — not part of the secret.
function formatRecoveryCode(code) {
  return (code.match(/.{1,5}/gu) ?? [code]).join("-");
}

// Canonicalize a typed recovery code back to the exact string used as the Argon2id
// passphrase: uppercase, drop separators/spaces, and fold the glyphs Crockford
// base32 omits onto their intended characters (I/L->1, O->0, U->V) so an honest
// mis-transcription still decrypts.
function normalizeRecoveryCode(input) {
  return (input ?? "")
    .toUpperCase()
    .replace(/[IL]/gu, "1")
    .replace(/O/gu, "0")
    .replace(/U/gu, "V")
    .replace(/[^0-9A-Z]/gu, "");
}

// The backup modal only shows the recovery code now — there is no QR to render.
function showQrModal({ title, text, secret = "" }) {
  els.qrModalTitle.textContent = title;
  els.qrModalText.textContent = text;
  if (secret) {
    els.qrModalSecretValue.textContent = secret;
    els.qrModalSecret.classList.remove("hidden");
  } else {
    els.qrModalSecretValue.textContent = "-";
    els.qrModalSecret.classList.add("hidden");
  }
  els.qrModal.classList.remove("hidden");
}

function hideQrModal() {
  els.qrModal.classList.add("hidden");
}

async function copyRecoveryCode() {
  const code = els.qrModalSecretValue.textContent ?? "";
  try {
    await navigator.clipboard.writeText(code);
    setStatus("Recovery code copied");
  } catch {
    setStatus("Copy failed — select and copy the code manually", "warning");
  }
}

// Trigger a browser download of `data` (serialized as pretty JSON) under `filename`.
function downloadJsonFile(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // Revoke on the next tick so the download has a chance to start first.
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

// Feature A: create an encrypted backup of this device's phone share and download
// it as a single encrypted file the user keeps somewhere safe. The generated
// recovery code (shown once, stored apart from the file) is required to restore.
// The share must be unlocked in memory first (PRF/UV ceremony) before re-encrypting.
async function createAndExportBackup() {
  if (needsShareUnlock()) {
    await unlockPrfShare();
  }
  if (!state.phoneSharePackage) {
    throw new Error("Unlock your share before creating a backup");
  }
  const recoveryCode = generateRecoveryCode();
  setStatus("Encrypting backup (Argon2id, this can take a few seconds)…");
  const payload = await encryptBackupQrV1({
    share: state.phoneSharePackage,
    passphrase: recoveryCode,
    createdAt: new Date().toISOString()
  });
  const filename = `nofipa-share-backup-${new Date().toISOString().slice(0, 10)}.json`;
  downloadJsonFile(filename, payload);
  showQrModal({
    title: "Encrypted backup saved",
    text: `Saved "${filename}" — keep this file somewhere safe. To restore on another device, tap "Restore / Enroll", choose this file, then enter the recovery code below. You need BOTH the file and the code; the code is shown only once and is stored nowhere.`,
    secret: formatRecoveryCode(recoveryCode)
  });
  setStatus("Backup downloaded — save the recovery code shown.");
}

// Feature B (new phone): ask the backend to register this device's freshly minted
// passkey for the already-enrolled context. The backend stores it as PENDING
// (awaiting_approval) on share-possession proof, then this device polls until an
// operator approves it on the backend. There is no old-phone confirmation step.
async function startMigration() {
  const context = state.migrationContext;
  state.migrationRequesting = true;
  try {
    await sendMigrationRequest(context);
  } catch (error) {
    if (context === state.migrationContext) {
      throw error instanceof AdminApprovalAbandonedError
        ? new Error("The app locked before the request was sent. Tap Request Migration again.")
        : error;
    }
  } finally {
    if (context === state.migrationContext) {
      state.migrationRequesting = false;
    }
  }
}

async function sendMigrationRequest(context) {
  const pkg = state.phoneSharePackage;
  const credential = state.webauthnCredential;
  if (!pkg || !credential?.credential_id) {
    throw new Error("Enroll this device before requesting migration");
  }
  if (!credential.public_key_spki_base64url || !Number.isInteger(credential.public_key_alg) || !credential.rp_id) {
    throw new Error("This device's passkey is missing its public key; reset and re-enroll");
  }
  if (!state.backendOrigin) {
    throw new Error("Configure the backend before requesting migration");
  }
  setStatus("Requesting device migration…");
  const result = await requestMigration({
    version: "migration_request_v1",
    new_credential_id: credential.credential_id,
    new_public_key_spki_base64url: credential.public_key_spki_base64url,
    alg: credential.public_key_alg,
    rp_id: credential.rp_id,
    allowed_origins: [window.location.origin]
  }, pkg, state.backendOrigin, { assertStillValid: migrationGuard() });
  if (context !== state.migrationContext) {
    return;
  }
  state.pendingMigrationId = result.migration_id;
  setMigrationNote("Migration requested. An operator must approve it on the backend — keep this open; the device activates automatically once approved.");
  pollMigrationUntilResolved(result.migration_id);
}

// Still the passkey, share and backend this was started with, and not locked since.
function migrationGuard() {
  const context = state.migrationContext;
  const lockGeneration = state.lockGeneration;
  return () => state.migrationContext === context && state.lockGeneration === lockGeneration;
}

// The passkey, the share or the backend changed: nothing known about a move applies any more.
function endMigration() {
  stopMigrationPoll();
  state.migrationContext = {};
  state.migrationRequesting = false;
  state.migrationRequired = false;
  state.pendingMigrationId = "";
  setMigrationNote("");
}

function stopMigrationPoll() {
  state.migrationPollActive = false;
  if (state.migrationPollTimer) {
    clearTimeout(state.migrationPollTimer);
    state.migrationPollTimer = 0;
  }
}

function pollMigrationUntilResolved(migrationId) {
  stopMigrationPoll();
  state.migrationPollActive = true;
  let busyStreak = 0;
  const tick = async () => {
    let nextDelayMs = MIGRATION_POLL_INTERVAL_MS;
    if (!state.migrationPollActive || state.pendingMigrationId !== migrationId) {
      return;
    }
    if (bundlePoll.paused || !state.phoneSharePackage || !state.backendOrigin) {
      // An approval is in flight, and this poll waits its turn rather than competing with it; or the app is locked,
      // and there is no share to sign with.
      state.migrationPollTimer = setTimeout(tick, MIGRATION_POLL_INTERVAL_MS);
      return;
    }
    try {
      // A timed read: the poll's guard, plus this migration still being the one waited on, through the request.
      const isCancelled = pollContextGuard();
      const status = await pollMigration(migrationId, state.phoneSharePackage, state.backendOrigin, {
        assertStillValid: () => !isCancelled() && state.migrationPollActive && state.pendingMigrationId === migrationId
      });
      if (!state.migrationPollActive || state.pendingMigrationId !== migrationId) {
        return;
      }
      if (status.status === "approved") {
        stopMigrationPoll();
        state.migrationRequired = false;
        state.pendingMigrationId = "";
        setMigrationNote("Migration approved — this device is now active.");
        renderEnrollment();
        pollPendingBundles({ queueIfBusy: true });
        return;
      }
      if (status.status === "rejected" || status.status === "not_found") {
        stopMigrationPoll();
        state.pendingMigrationId = "";
        // `not_found` is also what an approved move becomes once the server stops keeping it.
        setMigrationNote(status.status === "rejected"
          ? "Migration rejected. The old device is still the active one."
          : "This migration request is no longer open. If this phone cannot approve payments, tap Request Migration again.", "warning");
        renderEnrollment();
        return;
      }
      busyStreak = 0;
    } catch (error) {
      // Transient (offline / nonce churn) — keep polling. A busy server is asked again later, not in 3s.
      if (error instanceof ServerBusyError) {
        busyStreak += 1;
        nextDelayMs = serverBusyDelayMs({ retryAfterMs: error.retryAfterMs, consecutive: busyStreak });
      } else {
        busyStreak = 0;
      }
    }
    if (state.migrationPollActive && state.pendingMigrationId === migrationId) {
      state.migrationPollTimer = setTimeout(tick, nextDelayMs);
    }
  };
  tick();
}

async function resetEnrollment() {
  if (!state.resetArmed) {
    armReset();
    return;
  }

  // Invalidate at the moment the transition commits, ahead of the asynchronous authorization and
  // storage deletion below. Clearing only after those awaits leaves a window in which an approval
  // can still complete against a context the user has already torn down. The hold is kept until the
  // share is actually gone below: a reset cancelled at WebAuthn leaves it installed.
  adminRequests.clear();
  bankAccess.cancelPasses();
  clearResetArming();
  await authorizeEnrollmentReset();
  clearPollTimer();
  await clearEnrollment();
  state.phoneSharePackage = null;
  state.webauthnCredential = null;
  state.backendOrigin = "";
  state.pendingBundles = [];
  state.selectedBundleId = "";
  state.bundle = null;
  state.lastApprovalResult = null;
  state.recentApprovals = [];
  state.selectedApprovalId = "";
  adminRequests.clear();
  bankAccess.invalidate();
  state.pendingQrPackage = null;
  state.qrEnrollPending = false;
  state.shareStorageRequiresPrfUnlock = false;
  state.backendOriginRequiresPrfUnlock = false;
  state.prfWrapKey = null;
  state.prfSaltBase64url = "";
  state.approvedBundleIds.clear();
  endMigration();
  stopQrScanner();
  renderEnrollment();
  renderRecentApprovals();
  renderBundleQueue();
  // Same reason as the lock path: a panel left on screen keeps owning the approval view, and after
  // a reset nothing polls any more, so nothing would ever come along to take it down.
  renderAdminRequest();
  sendKernelState();
  pollShell.reset();
  setStatus("Enrollment reset");
}

// The shell's poll loop, paused for as long as an approval is in flight (beginApprovalSubmission). Every
// request it makes costs the server another threshold signature on the one loop that is verifying that
// approval: on 2026-09-15 it added about 8.5s to a 25.7s approval.
//
// Its four reads (pending bundles, recent approvals, the admin request, the payment authorization) come from ONE
// consolidated request per run where the server has it (createApprovalPollSource), and it runs every 3 s only
// while something is happening, every 15 s otherwise. Every decision about that is pollShell's (createPollShell):
// this file only reports to it.
const pollSource = createApprovalPollSource();
const pollShell = createPollShell({
  bankAccessState: () => bankAccess.state,
  rejectionPending: () => rejection.isPending(),
  adminSnapshot: () => adminRequests.snapshot(),
  hasShare: () => Boolean(state.phoneSharePackage)
});
let lastPollStartedAt = 0;

// True once the context this was called under has ended, for good: the bank-access generation moved (a lock, a
// reset, even one still awaiting WebAuthn, a new share, a backend change), or the share, the backend or the lock
// generation changed. The generation only ever counts up, so a backend changed A -> B -> A, or a share put back,
// never revives work started before. Asked before every request poll work starts after an await, and handed to
// the requests and signatures themselves, so nothing is signed for a context that is gone.
function pollContextGuard() {
  const generation = bankAccess.generation;
  const share = state.phoneSharePackage;
  const origin = state.backendOrigin;
  const lockGeneration = state.lockGeneration;
  return () => bankAccess.generation !== generation || state.phoneSharePackage !== share || state.backendOrigin !== origin
    || state.lockGeneration !== lockGeneration;
}

const bundlePoll = createPollScheduler({
  intervalMs: () => pollShell.intervalMs(),
  canSchedule: () => Boolean(state.phoneSharePackage && state.backendOrigin),
  // A server that asked for a wait is not asked again before it: not by a resume, a direct call or a queued one.
  minDelayMs: () => pollShell.busyForMs(),
  run: async ({ scheduled }) => {
    lastPollStartedAt = Date.now();
    // This run's INITIAL reads, and only those, come from one consolidated request: the bundle read, the first
    // refresh of an admin pass this run starts (a joined pass has its own), and the timed payment round. It asks
    // only for those, so the server prepares no payment draft for a run that will not sign one.
    const parts = ["pendingBundles", "recentApprovals"];
    if (!bankAccess.joinsPass()) {
      parts.push("adminRequest");
    }
    if (scheduled) {
      parts.push("paymentSign");
    }
    const isCancelled = pollContextGuard();
    const cycle = pollSource.begin(state.phoneSharePackage, state.backendOrigin, parts, { isCancelled });
    // On EVERY run, the direct one an unlock makes included. Checking only on timed ticks is what let a
    // holder approve and leave before the first check: the approval pauses this loop, so the first tick
    // after an unlock-and-approve came too late (2026-10-18). The guard joins a pass already running.
    // Given up on at ADMIN_FETCH_TIMEOUT_MS, after which a fallback it would still start is refused (abandonableRead).
    bankAccess.poll({ initialFetch: abandonableRead((options) => pollShell.observe("admin", cycle.take("adminRequest", options))) });
    const polled = pollPendingBundlesOnce(cycle);
    if (scheduled) {
      recoverPendingPaymentAuthorization({
        fetchPending: (options) => pollShell.observe("payment", cycle.take("paymentSign", options)),
        isCancelled
      }).catch(() => {});
    }
    return polled;
  }
});
pollShell.attach(bundlePoll);

// What a poll showed, for noticing that it changed. Bundles by id only: reading a pending bundle re-mints its
// transport date, so its body differs on every read without anything having happened.
function pollFingerprint(bundles, recentApprovals) {
  return JSON.stringify([bundles.map((bundle) => bundle?.bundle_id ?? null), recentApprovals]);
}

// A person touched the app: the next poll comes within the fast interval rather than up to 15 s later.
function noteUserActivity() {
  pollShell.activity();
}

// The app came back to the front (shown or focused): poll now, unless a poll has only just started. Both
// events usually arrive together, and the second must not send a second poll.
function pollOnReturn() {
  pollShell.activity();
  // Not while the server has asked for a wait: its Retry-After wins over coming back to the app.
  if (state.phoneSharePackage && state.backendOrigin && pollShell.busyForMs() === 0
    && Date.now() - lastPollStartedAt >= FAST_POLL_INTERVAL_MS) {
    pollPendingBundles();
  }
}


// Drops the timer and any queued follow-up (app lock, reset). Does not pause.
function clearPollTimer() {
  bundlePoll.cancel();
}

// Without a delay, whatever the cadence says now.
function schedulePendingBundlePoll(delay) {
  bundlePoll.schedule(delay);
}

// --- Nordea admin approval ---------------------------------------------------
//
// A rare, operator-initiated action that nonetheless needs a share holder's signature. Everything
// the request authorizes is rendered from `visible_admin_action`, which the protocol derives from
// the SIGNED bytes — so what is shown here is what gets signed, not what the backend claims.

// Why the service declined to ask for anything. An unrecognised reason falls through to its raw name
// rather than to silence — the same choice adminDetailRows makes for unknown fields, and for the same
// reason: something odd to ask about beats nothing at all.
const ADMIN_SUPPRESSION_TEXT = Object.freeze({
  // THE ONE THAT ASKS FOR SOMETHING. Everything else on this panel is now a progress note; this is
  // the single sentence in the whole bank-setup flow that needs a person to get up and do
  // something. It is shown ONLY when the bank itself has told the service it is waiting — never on
  // a timer, never inferred from which step we think we are on — so a holder who reads it can trust
  // that there is genuinely a prompt sitting in their Nordea ID app.
  awaiting_bank_approval: "The bank is waiting for you to approve in your Nordea ID app. Open it and approve there — everything else happens by itself, and this will clear on its own once the bank has your approval.",
  // Kept for a service that has not been updated yet: the ceiling that produced it no longer exists
  // (a step that keeps failing now throttles and alerts rather than stopping), but a rolled-back
  // backend must not render a raw state name at the one person who can act on it.
  attempt_ceiling: "This setup has failed repeatedly and has stopped retrying on its own. It needs an operator before it can continue.",
  // A step that ran and got nowhere, waiting out its backoff. Nothing for the holder to do: it
  // retries by itself and signs by itself. If it never clears, an operator hears about it through
  // the service's own alerts, which is the channel for it now that nobody is watching this screen.
  backing_off: "A bank request did not go through. It will be retried automatically — nothing is needed from you.",
  // Same, from a service predating the rename. Same reassurance, same absence of a request to act.
  cooling_down: "The next request is not ready yet. It will happen by itself in a moment.",
  already_pending: "A request is already in progress on another device or tab.",
  // This used to warn that renewal requests would keep appearing here, hourly, forever — which was
  // true and was the problem. They no longer appear: the bank's access still lasts about an hour and
  // still cannot renew itself unattended, but this app now signs the renewal in the background while
  // it is open, without asking. So the sentence that set the expectation of hourly prompts is
  // replaced by the one thing a holder still needs to know: keeping the app open is what keeps the
  // access alive.
  //
  // The step counter beside this still says 6 of 6, because the SETUP ladder really is finished.
  // Renewal is maintenance and was deliberately kept off that ladder.
  ready: "Bank setup is complete and nothing needs your approval. The bank's access is renewed automatically while this app is open — leaving it open on an unlocked share is what keeps payments flowing.",
  refresh_token_dead: "The bank consent has lapsed and the setup has to be started again. This needs an operator.",
  refreshed_server_side: "The access token was renewed automatically. Nothing needed your approval."
});

// What each step of the bank setup is actually doing, in the holder's terms. Same fallback rule as
// ADMIN_SUPPRESSION_TEXT: an unrecognised state shows its raw name rather than blanking the line,
// so a backend that gains a step surfaces as something odd to ask about rather than as silence.
const ADMIN_FLOW_STEP_LABELS = Object.freeze({
  need_access: "Requesting bank access",
  need_authorize: "Nominating the approver",
  // NOT "waiting". This step needs the holder TWICE, in two different apps, and only the first half
  // is obvious: they approve in the Nordea ID app, which makes the authorization code exist at the
  // bank, and then they must come back and approve HERE again — that second approval is the signed
  // request that actually collects the code. Nothing fetches it on their behalf.
  //
  // The old wording described a passive wait, so a holder did exactly what the screen said, came
  // back, found the same step, and reasonably reported that the app had reset itself.
  need_code: "Approve in your Nordea ID app, then come back and approve here again",
  need_token: "Exchanging the access token",
  need_signing_key: "Creating the signing key",
  // The same two-app shape as need_code, and it was missing entirely — so the holder on the last rung
  // of the ladder read "Step 6 of 6 — need_signing_key_status", the raw state name. The fallback that
  // produced it is for a backend that GAINS a step, and this is not one: the service has had this
  // state since it learned that a key the bank answers with is AUTHENTICATION_PENDING and cannot sign
  // anything until its SCA completes. The key is created with authentication_type DECOUPLED, so the
  // bank pushes that SCA to the nominated Nordea ID — and, exactly as with the code, nothing collects
  // the result on the holder's behalf.
  need_signing_key_status: "Activate the key in your Nordea ID app, then come back and approve here again",
  ready: "Setup complete"
});

// "Step 3 of 5 · ●●●○○" — the count first, because the reassurance a holder needs mid-sequence is
// that there IS an end and this is not it. Dots are decorative and marked as such: a screen reader
// reading five circles adds nothing to the sentence beside them.
function renderFlowProgress(progress) {
  const el = els.adminRequestProgress;
  if (!el) return;
  const step = progress?.step;
  const total = progress?.total;
  // A service that sends no progress renders exactly as it did before this field existed. Bounds
  // are re-checked here and not merely at the schema: this line is read as fact by the one person
  // who can act, and "Step 7 of 5" would undermine every other number on the panel.
  if (!Number.isInteger(step) || !Number.isInteger(total) || step < 1 || total < 1 || step > total) {
    el.classList.add("hidden");
    el.replaceChildren();
    return;
  }
  el.classList.remove("hidden");
  el.replaceChildren();

  const count = document.createElement("strong");
  count.textContent = `Step ${step} of ${total}`;
  const dots = document.createElement("span");
  dots.className = "flow-dots";
  dots.setAttribute("aria-hidden", "true");
  dots.textContent = ` · ${"●".repeat(step)}${"○".repeat(total - step)}`;
  el.append(count, dots);

  const label = ADMIN_FLOW_STEP_LABELS[progress?.state] ?? progress?.state;
  if (label) {
    const detail = document.createElement("span");
    detail.textContent = ` — ${label}`;
    el.append(detail);
  }
}

// What the BUTTON does, which is not always "approve". The label was static markup from before this
// panel had distinct steps, and on the status step it read "Approve bank request" while the text
// above it told the holder to go and approve in the Nordea ID app — so the most prominent control on
// screen described the wrong action, and two holders sat pressing it expecting it to do the thing
// the sentence beside it had just told them to do elsewhere.
//
// The status step in particular APPROVES NOTHING at the bank: it signs a request that asks whether
// the human has approved yet. Saying so is the difference between an obvious order of operations and
// a screen that contradicts itself.
const ADMIN_ACTION_BUTTON_LABELS = Object.freeze({
  corporate_access_start: "Request bank access",
  corporate_access_authorize: "Nominate approver",
  corporate_access_status: "Check if approved",
  corporate_access_token: "Get access token",
  signing_key_create: "Create signing key",
  signing_key_status: "Check signing key"
});

const DEFAULT_ADMIN_BUTTON_LABEL = "Approve bank request";

const ADMIN_ACTION_LABELS = Object.freeze({
  corporate_access_start: "Request bank access",
  corporate_access_authorize: "Authorize bank access",
  corporate_access_status: "Check bank access status",
  corporate_access_token: "Exchange bank access token",
  signing_key_create: "Create bank signing key",
  signing_key_status: "Check signing key status"
});

// The headline must match the variant, not just the endpoint. Under DECOUPLED a named human is
// nominated to approve in the Nordea app; under REDIRECT nobody is nominated at all — approval comes
// from whoever follows the link. Labelling both "Nominate approver" told the holder a specific
// person gated the request when, for a redirect, none does. A false headline is the same failure as
// a false detail, and it is read first.
function adminActionLabel(action) {
  const base = ADMIN_ACTION_LABELS[action?.action] ?? action?.action ?? "-";
  if (action?.authentication_type === "DECOUPLED" && action?.authorizer_id) {
    return `${base} (approver nominated)`;
  }
  if (action?.authentication_type === "REDIRECT") {
    return `${base} (approved via redirect link)`;
  }
  return base;
}

// MINUTES. Nordea's duration field is the one field in this integration measured in minutes, and
// rendering it as seconds understated every grant by 60x: a two-year request (1,051,200) displayed
// as "~12 days". The holder read the smaller number and approved it, which is the failure this
// panel exists to prevent — the bytes were right and the consent was not.
function durationText(minutes) {
  if (!Number.isInteger(minutes)) return "-";
  const days = Math.round(minutes / 1440);
  if (days >= 365) {
    const years = (days / 365).toFixed(days % 365 === 0 ? 0 : 1);
    return `${minutes.toLocaleString()} min (~${years} year${years === "1" ? "" : "s"})`;
  }
  if (days >= 1) return `${minutes.toLocaleString()} min (~${days} day${days === 1 ? "" : "s"})`;
  return `${minutes.toLocaleString()} min`;
}

// Labels for the fields we know about, in the order they should be read. `authorizer_id` comes
// first among the details deliberately: naming the wrong person hands the bank decision to someone
// who should not have it, and it is the field least likely to be noticed otherwise.
const ADMIN_FIELD_LABELS = Object.freeze({
  authorizer_id: "Approver nominated",
  grant_type: "Grant",
  duration_minutes: "Valid for",
  scope: "Scope",
  roles: "Roles",
  authentication_type: "Approval type",
  authentication_method: "Approval method",
  redirect_uri: "Redirect to",
  state: "State",
  agreement_number: "Agreement",
  resource_path: "Resource"
});

function adminFieldText(key, value) {
  if (key === "duration_minutes") return durationText(value);
  if (Array.isArray(value)) return value.join(", ");
  return String(value);
}

// Renders EVERY field of the derived action, not a hand-maintained subset. A field that is part of
// what the holder authorizes but has no row is invisible consent — the same failure as showing an
// unverified action, one level down. Unknown keys fall back to their raw name so a protocol
// addition surfaces as something odd to ask about rather than as nothing at all.
function adminDetailRows(action) {
  const rows = [["Action", adminActionLabel(action)]];
  if (!action || typeof action !== "object") return rows;
  const keys = Object.keys(action).filter((key) => key !== "action");
  const known = Object.keys(ADMIN_FIELD_LABELS).filter((key) => keys.includes(key));
  const unknown = keys.filter((key) => !(key in ADMIN_FIELD_LABELS));
  for (const key of [...known, ...unknown]) {
    const value = action[key];
    if (value === undefined || value === null || value === "") continue;
    rows.push([ADMIN_FIELD_LABELS[key] ?? key, adminFieldText(key, value)]);
  }
  return rows;
}

function renderAdminRequest() {
  const snap = adminRequests.snapshot();
  // Every admin read ends here: a change, or the flow now waiting, brings the next poll forward.
  pollShell.adminRendered(snap);
  // THE ONE CONDITION. The panel says one thing — "go and act in your Nordea ID app" — and the only
  // state that may put it on screen is the service reporting that the bank, having been sent the
  // request that starts that approval, is waiting for exactly that. Everything else this flow does
  // is signed in the background and shows nothing at all: a request in flight, a backoff, a finished
  // setup, an error the service will retry or alert on. None of them wants anything from the person
  // holding the phone, and a panel that appears for them is a panel that gets skimmed past on the
  // day it matters.
  const waiting = bankApprovalIsOutstanding(snap);
  // THE SECOND CONDITION, and deliberately a different sentence. A request this build will not sign
  // unattended has to reach a person somehow; before this it reached nobody, because the gate above
  // is the only thing that put the panel on screen. It cannot compete with the prompt: the predicate
  // yields to `bankApprovalWaiting`, so at most one of these is ever true.
  const anomaly = !waiting && unrecognisedRequestNeedsHolder(snap);
  const holderNeeded = waiting || anomaly;
  els.adminRequestPanel?.classList.toggle("hidden", !holderNeeded);
  // Panel and takeover read the SAME value, and that is load-bearing rather than tidy. A panel that
  // could be up without owning the view would put a bank request and a payment release side by side
  // — and the anomaly panel carries a live Approve button, so it is exactly the pairing this
  // arrangement exists to prevent. A stuck admin request blocking the payment queue is the cheaper
  // failure: it is rare, it is loud, and it cannot be mistaken for authorising money.
  // ONLY THE NORDEA ID WAIT TAKES THE VIEW. The payment queue is what this app is for, and hiding it
  // is a cost that has to be earned. A bank-approval wait earns it: no access token means no payment
  // can be submitted anyway, so there is nothing behind the panel to act on. An unrecognised request
  // does not — the setup chain is stuck, the payments are not, and blanking them helps nobody.
  //
  // The invariant this relaxes said panel and takeover must read the same value, on the grounds that
  // a panel up beside the queue would put two different Approve buttons on a money-releasing screen.
  // That was right while the anomaly panel HAD a button. It no longer does (below), so the hazard is
  // gone rather than traded away.
  els.approvalView?.classList.toggle("admin-request-only", waiting);
  if (!holderNeeded || !els.adminRequestDetails) return;
  els.adminRequestDetails.replaceChildren();

  if (anomaly) {
    renderFlowProgress(snap.flowProgress);
    els.adminRequestBadge.textContent = "Needs review";
    els.adminRequestBadge.className = "badge badge-warn";
    els.adminRequestTitle.textContent = "Bank request this app does not recognise";
    // NO BUTTON, deliberately. This panel is reached only for a request the build could not
    // characterise — an action outside ADMIN_AUTO_SIGN_ACTIONS, or one whose meaning could not be
    // derived from its bytes at all. Approving that is not consent, it is a rubber stamp on bytes
    // neither the holder nor this app understands, and the honest remedy is a reviewed code change
    // that adds the action to the allowlist.
    //
    // What was ever valuable here is being TOLD: without a panel the chain stalls behind a
    // server-side alert nobody is watching while a holder stands looking at an idle screen. Removing
    // the button is also what lets this sit beside the payment queue rather than replacing it.
    els.approveAdminRequestButton.hidden = true;
    els.approveAdminRequestButton.disabled = true;
    const detail = snap.action
      ? adminDetailRows(snap.action)
      : [["Status", snap.error || "This request could not be verified on this device."]];
    detail.push(["What now", "Nothing is signed and nothing is at risk. This needs an operator — the bank setup will not continue until the request is recognised."]);
    for (const [label, value] of detail) {
      const wrap = document.createElement("div");
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      wrap.append(dt, dd);
      els.adminRequestDetails.append(wrap);
    }
    return;
  }

  // Where the setup has got to. This is the screen that most needs it: "the bank is waiting for you"
  // with no sense of how much is left is how a holder ends up asking whether it has stalled.
  renderFlowProgress(snap.flowProgress);

  // Amber means "you", and here it always does — the panel is only ever up because a person is being
  // asked for something. That is the point of gating it this tightly: the badge no longer has to
  // argue about which of several states it is in, because there is only one.
  els.adminRequestBadge.textContent = "Approve in Nordea ID";
  els.adminRequestBadge.className = "badge badge-warn";
  els.adminRequestTitle.textContent = "Approve in your Nordea ID app";
  // Nothing is signed HERE. The approval this panel asks for happens in the bank's own app, and
  // whatever the service still needs a threshold signature for — including the status polls that
  // ask whether the holder has approved yet — is signed in the background. A live button on this
  // screen would offer a gesture that does none of what the sentence above it asks for.
  els.approveAdminRequestButton.hidden = true;
  els.approveAdminRequestButton.disabled = true;
  els.approveAdminRequestButton.textContent = DEFAULT_ADMIN_BUTTON_LABEL;

  const rows = [["Status", ADMIN_SUPPRESSION_TEXT[BANK_APPROVAL_SUPPRESSION]]];
  for (const [label, value] of rows) {
    const wrap = document.createElement("div");
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    wrap.append(dt, dd);
    els.adminRequestDetails.append(wrap);
  }
}

// Ordering lives in admin-request.js, tested in test/pwa-admin-request.test.mjs. app.js only
// renders, so a stale fetch or an overlapping refresh has nowhere here to go wrong.
const adminRequests = createAdminRequestController({
  // `options` carries the caller's guard (a renewal pass, a chain) into the signed read.
  fetchPendingAdminRequest: (options) => withTimeout(
    fetchPendingAdminRequest(state.phoneSharePackage, state.backendOrigin, options),
    ADMIN_FETCH_TIMEOUT_MS
  ),
  validateAdminInput: (input) => validateNordeaAdminSigningInputV1(input)
});

// THE WHOLE CHANGE, IN ONE LINE. What was a request waiting for a tap is now a request waiting for a
// poll. Everything the bank setup needs — the six-step chain, and the access-token renewal that recurs
// for the life of the integration — is signed by this pass, in the background, for as long as somebody
// has this app open with their share unlocked. It renders BEFORE it signs: if the request turns out to be
// one this build will not sign unattended, the panel is already up and a human is already looking at it.
const adminRenewalPass = createAdminRenewalPass({
  controller: adminRequests,
  render: () => renderAdminRequest(),
  runChain: ({ isCurrent }) => runAdminChain({ automatic: true, isCurrent })
});

// ONE PASS, run by bankAccess on every poll (createAdminRenewalPass, tested in
// test/bank-access-guard.test.mjs). Resolves to what the LAST check of the pass saw, which is what decides
// whether Approve is released.
async function refreshPendingAdminRequest(pass = {}) {
  if (!state.phoneSharePackage || !state.backendOrigin) {
    adminRequests.clear();
    renderAdminRequest();
    return null;
  }
  return adminRenewalPass(pass);
}

// The bundles THIS holder approved, as far as this phone can tell.
//
// Two sources, and neither is a security boundary — see the note in approval-kernel.js. This bounds a
// backend bug or a mix-up between the two holders; the guarantee that a background signature can only
// ever finish authorizing an already-created payment is structural and lives in the envelope.
//
//   - state.recentApprovals is refreshed on every poll from the company-signed, schema-validated
//     /recent-approvals response, and each item carries the approver_id that approved it. It is
//     DURABLE in the only sense that matters here: it survives a reload, a cleared cache and a new
//     device, because the record lives on the server rather than in this tab.
//   - state.approvedBundleIds covers the seconds between approving a bundle and the next poll seeing
//     it, which is exactly when the round normally runs.
//
// Deliberately NOT a persisted local set. That was the obvious alternative and it is worse: storage is
// cleared on re-enrollment and absent on a new device, so a phone that lost it would refuse to finish
// a payment forever — silently disabling the recovery path that is the whole reason this round exists.
// The 72h /recent-approvals window matches both Nordea's authorization window and the backend's own
// candidate window, so anything still signable is still visible here.
function bundlesThisHolderApproved() {
  const mine = new Set(state.approvedBundleIds);
  const approverId = state.phoneSharePackage?.approver_id;
  if (approverId) {
    for (const approval of state.recentApprovals) {
      if (approval?.approver_id === approverId && typeof approval.bundle_id === "string") {
        mine.add(approval.bundle_id);
      }
    }
  }
  return mine;
}

// The background half of the payment-authorization round. NOBODY IS ASKED.
//
// A payment the bank has created but nobody has authorized will never execute — it just ages out of
// the 72h window. That happens whenever the phone goes away between the submit and the second signing
// round (app closed, network dropped, tab killed), and it is the live production state this was
// written for: a 1 DKK payout accepted on 2026-09-07 and still sitting at AUTHORIZATION_PARTIAL.
//
// So the round runs on every poll while the share is unlocked, and after an approval, with no gesture
// and no panel. The holder already answered this question when they approved the bundle; all that is
// left is the half of it that could not be signed until the bank had assigned its ids. What they get
// instead of a prompt is a status line here and the bank status on each payment in history.
//
// The backend now offers only the bundles THIS holder approved, and this end refuses anything it
// cannot relate to one of them — so an authorization waiting on the other holder is left for them
// rather than quietly completed here.
//
// Never throws into the refresh cycle and never touches the approval UI: a holder opening the app to
// approve something must not be shown a failure from a background errand. Repeating it is safe by
// construction — signing authorizes payments the bank has already created and cannot create another.
// `fetchPending` (optional): a timed poll run's part of its consolidated request. Without it, the endpoint.
// `isCancelled` (optional): the poll run's own guard; without it, one taken now. Asked before the round's first
// request and through it, immediately before it signs and through each signature, and through the submit's
// preparation (authorizePendingPayments), so a lock or reset while it runs signs and sends nothing more under the
// context that is gone. The holder's foreground round after an approval (kernel-frame.js) and an approval's
// settlement never see this guard: they have their own.
async function recoverPendingPaymentAuthorization({ fetchPending, isCancelled = pollContextGuard() } = {}) {
  if (!state.phoneSharePackage || !state.backendOrigin || !state.integrityManifest) {
    return;
  }
  const share = state.phoneSharePackage;
  const origin = state.backendOrigin;
  const read = fetchPending ?? ((options) => fetchPendingPaymentSign(share, origin, options));
  let endSigning = () => {};
  let outcome;
  try {
    outcome = await authorizePendingPayments({
      phoneSharePackage: share,
      backendOrigin: origin,
      integrityManifest: state.integrityManifest,
      // Read at call time, so a poll that has not landed yet simply means "nothing recognised this
      // cycle" rather than a wrong answer. The next poll picks it up.
      recognizeBundle: (bundleId) => bundlesThisHolderApproved().has(bundleId),
      isCancelled,
      // The kernel hands its guard (this one, and its own signal) to the read, which stops at its next await.
      fetchPending: (_share, _origin, options) => {
        if (isCancelled()) {
          throw new PollCancelledError();
        }
        return read(options);
      },
      // Called just before it signs. This round, and only this one, holds the poll fast until it ends.
      onStatus: () => {
        if (!isCancelled()) {
          endSigning();
          endSigning = pollShell.paymentSigningStarted();
        }
      }
    });
  } catch {
    // Silent by design: the backend alerts on a payment left waiting, and that is the channel for it.
    return;
  } finally {
    endSigning();
  }
  // An answer for a share that has since gone (lock, reset, another enrollment) says nothing about this one.
  if (isCancelled()) {
    return;
  }
  pollShell.paymentOutcome(outcome);
  if (!outcome.authorized) {
    return;
  }
  const stillPartial = outcome.result?.still_partial ?? [];
  const count = outcome.visibleAuthorization?.payment_count ?? 0;
  // The one thing the holder must be able to see happened without having been asked. `still_partial`
  // is the bank saying it wants another signer, which no further signature from this phone can supply.
  setStatus(
    stillPartial.length > 0
      ? `Payment authorization completed for ${count} payments; ${stillPartial.length} still need a second approver at the bank`
      : `Payment authorization completed for ${count} payments`,
    stillPartial.length > 0 ? "warning" : "normal"
  );
}

// Which reasons for a chain ending are worth a line on the status bar.
//
// Nearly nothing is, and that is the point: a chain that ran, signed four requests and stopped
// because the bank is now waiting on a human has done exactly what it should, and narrating it
// would put bank chatter in front of a holder whose actual job on this screen is approving
// payments. So the filter is "does this need a person" — the same question the panel asks.
const ADMIN_OUTCOMES_WORTH_SAYING = Object.freeze(new Set([
  // The one real request in the flow.
  "awaiting_bank_approval",
  // Both need an operator, and neither resolves by waiting.
  "refresh_token_dead",
  "attempt_ceiling"
]));

/**
 * Run the bank-setup chain to wherever it stops.
 *
 * `automatic` is not a different chain — it is the same sequence with the same bounds, run without
 * a gesture and without narrating itself. Two things do differ, and both are about consent rather
 * than cosmetics:
 *
 *   accept — an automatic run is bounded by ADMIN_AUTO_SIGN_ACTIONS, the set this build is allowed
 *            to sign unattended. A manual run is bounded by the wider set a human can be shown and
 *            can agree to. An automatic run can therefore never sign something a tapped one would
 *            have had to display first.
 *   onStep — a manual run names each step as it is signed, because the holder authorized a SEQUENCE
 *            and is owed the sight of it. An automatic run has no such debt; it only keeps the
 *            panel's rendered action current for anyone who happens to be looking.
 */
async function runAdminChain({ automatic = false, isCurrent = () => true } = {}) {
  // Capture the signing context ONCE, here. Reading state.phoneSharePackage / state.backendOrigin
  // after an await would let a share signed for one backend be submitted to another if the origin
  // changed mid-signature; the controller's epoch check then refuses the submission outright.
  const context = Object.freeze({
    phoneSharePackage: state.phoneSharePackage,
    backendOrigin: state.backendOrigin,
    shareIndex: decodePhoneSharePackageV1(state.phoneSharePackage).shareIndex
  });
  if (!automatic) els.approveAdminRequestButton.disabled = true;
  try {
    // Several signatures, one authorization. Obtaining bank access is six sequential HTTP requests
    // that cannot be bundled into a single signature — each signs its own request, and steps after
    // the first sign a URL containing an id only the previous response produces.
    //
    // `accept` is the enumerated set. Anything else halts the chain and falls back to the panel,
    // where a human reads it — a backend cannot walk a phone somewhere new, gesture or no gesture.
    const outcome = await adminRequests.approveChain({
      context,
      isCurrent,
      accept: automatic
        ? mayAutoSignAdminAction
        : (action) => Object.hasOwn(ADMIN_ACTION_LABELS, action?.action),
      onStep: (action, index) => {
        if (!automatic) setStatus(`Step ${index + 1}: ${adminActionLabel(action)}`, "normal");
        renderAdminRequest();
      },
      // Asked immediately before the signature, and inside it after its digests (guardedSigningOptions): a lock,
      // reset, backend change or superseded pass stops it there. A manual chain's guard is its own (the
      // controller's epoch); only an automatic one also answers to its pass.
      sign: async (input, _action, ctx) => {
        const guard = () => {
          if (!ctx.isStillValid()) throw new AdminApprovalAbandonedError();
        };
        guard();
        return signNordeaAdminInputV1(input, ctx.phoneSharePackage, guardedSigningOptions(guard));
      },
      submit: async (input, signed, ctx) => submitAdminApproval(
        {
          request_id: input.request_id,
          phone_sign_share_base64url: signed.sign_share_base64url,
          share_index: ctx.shareIndex
        },
        ctx.phoneSharePackage,
        ctx.backendOrigin,
        { assertStillValid: ctx.isStillValid }
      )
    });
    const done = outcome.steps?.length ?? 0;
    // A superseded background pass says nothing: the pass that replaced it speaks for this context.
    if (!isCurrent()) return;
    if (!outcome.ok) {
      // A FAILURE IS ALWAYS SAID, automatic or not. Silence is what the background is for; a bank
      // setup that stopped going is the case where invisibility becomes the problem rather than the
      // feature, and nothing else on this screen would ever mention it.
      const message = {
        context_changed: "Bank setup stopped because the device context changed",
        outside_authorized_set: "Bank setup stopped: the bank asked for a step this app will not sign on its own",
        deadline: "Bank setup stopped because it was taking too long; it will resume by itself",
        step_limit: "Bank setup stopped after the expected number of steps",
        server_busy: ADMIN_CHAIN_SERVER_BUSY_TEXT,
        not_approvable: "This bank request could not be verified and was not approved"
      }[outcome.reason] ?? "This bank request could not be verified and was not approved";
      setStatus(done ? `${message} (${done} step${done === 1 ? "" : "s"} completed)` : message, "warning");
      return;
    }
    // A paused chain is a SUCCESS: the sequence ran as far as it can without the human doing the
    // out-of-band approval in the Nordea ID app.
    const paused = ADMIN_SUPPRESSION_TEXT[outcome.suppression];
    if (automatic) {
      // Say only what needs a person. Everything else the chain does — signing four requests,
      // renewing an access token, finding nothing to do — is plumbing, and plumbing that announces
      // itself on the same line as "Bundle ready for review" is not invisible, it is just quieter.
      if (paused && ADMIN_OUTCOMES_WORTH_SAYING.has(outcome.suppression)) {
        setStatus(paused, "warning");
      }
      return;
    }
    // "Advanced N steps" is WRONG for the status check, and wrong in the way that matters. Checking
    // whether the bank has recorded an approval signs a request and completes a step, so the count
    // goes up whether or not anything actually moved — and a holder who has not yet approved in the
    // Nordea ID app was being told his setup progressed. He then waits for something that is waiting
    // for him. Naming that case is the whole point of this screen.
    const lastStep = outcome.steps?.[outcome.steps.length - 1]?.action;
    const onlyChecked = lastStep === "corporate_access_status" && !outcome.suppression;
    setStatus(
      paused
        ?? (onlyChecked
          ? "Checked with the bank: your approval in the Nordea ID app has not been registered yet. Approve there, then check again."
          : (done ? `Bank setup advanced ${done} step${done === 1 ? "" : "s"}` : "Nothing was waiting for approval")),
      "normal"
    );
  } catch (error) {
    // The chain is re-run by the poll, and nothing about the request changes by waiting: say so calmly.
    setStatus(error instanceof ServerBusyError ? ADMIN_CHAIN_SERVER_BUSY_TEXT : `Bank request approval failed: ${error.message}`, "warning");
  } finally {
    renderAdminRequest();
  }
}

// The manual fallback, still wired to the button. It is reached only for a request this build will
// not sign unattended — an action outside the auto-sign set, or one whose meaning could not be
// derived — which is exactly the case where a person should be reading it.
async function approvePendingAdminRequest() {
  return runAdminChain({ automatic: false });
}

// Direct calls go through the scheduler too, so the in-flight guard, the queued follow-up ({ queueIfBusy: true })
// and the approval pause apply to them exactly as to the timer.
function pollPendingBundles(options = {}) {
  return bundlePoll.runNow(options);
}

// One pass of the bundle poll. Returns false when there is nothing to poll with, which leaves the
// timer disarmed.
async function pollPendingBundlesOnce(cycle) {
  if (!state.phoneSharePackage) {
    state.pendingBundles = [];
    state.selectedBundleId = "";
    state.bundle = null;
    state.recentApprovals = [];
    state.selectedApprovalId = "";
    renderRecentApprovals();
    renderBundleQueue();
    sendKernelState();
    if (needsShareUnlock()) {
      if (state.activeView !== "history") {
        showView("approval");
      }
      setStatus("Unlock share to check approvals", "warning");
    } else {
      setStatus("Enroll device in Settings to check approvals", "warning");
    }
    return false;
  }
  if (!state.backendOrigin) {
    state.pendingBundles = [];
    state.selectedBundleId = "";
    state.bundle = null;
    state.recentApprovals = [];
    state.selectedApprovalId = "";
    renderRecentApprovals();
    renderBundleQueue();
    sendKernelState();
    setStatus("Set backend URL in Settings to check approvals", "warning");
    return false;
  }

  const pollShare = state.phoneSharePackage;
  const pollBackendOrigin = state.backendOrigin;
  try {
    if (!state.bundle) {
      setStatus("Checking for approvals");
    }
    // Answered, the bundle reader's busy streak is over; told "busy", it counts (createPollShell observe).
    const [bundles, recentApprovals] = await pollShell.observe("bundles", Promise.all([
      cycle.take("pendingBundles"),
      cycle.take("recentApprovals")
    ]));
    if (state.phoneSharePackage !== pollShare || state.backendOrigin !== pollBackendOrigin) {
      return;
    }
    pollShell.observed("bundles", pollFingerprint(bundles, recentApprovals));
    state.recentApprovals = recentApprovals;
    renderRecentApprovals();
    const pendingBundles = bundles.filter((bundle) => !state.approvedBundleIds.has(bundle.bundle_id)
      && !state.rejectedBundleIds.has(bundle.bundle_id));
    state.pendingBundles = pendingBundles;
    const selectedStillPending = pendingBundles.some((bundle) => bundle.bundle_id === state.selectedBundleId);
    const nextBundle = selectedStillPending
      ? pendingBundles.find((bundle) => bundle.bundle_id === state.selectedBundleId)
      : pendingBundles[0];

    if (!nextBundle) {
      state.pendingBundles = [];
      state.selectedBundleId = "";
      state.bundle = null;
      renderBundleQueue();
      sendKernelState();
      setStatus("No pending approvals");
      return;
    }

    selectPendingBundle(nextBundle.bundle_id);
    setBundleReadyStatus(pendingBundles.length);
  } catch (error) {
    // A run cancelled by a lock or reset has nothing to report: the lock's own status says what happened.
    if (error instanceof PollCancelledError || state.phoneSharePackage !== pollShare || state.backendOrigin !== pollBackendOrigin) {
      return true;
    }
    if (error instanceof ServerBusyError) {
      // The consolidated poll or a fallback reader was answered "busy" (already counted by pollShell.observe). A calm,
      // fixed line, and the next poll waits (createPollShell serverBusy: Retry-After, doubling, never past a minute,
      // fast cadence held off). Nothing from that response is shown or kept (api-client.js).
      setStatus(SERVER_BUSY_POLL_STATUS, "warning");
      return true;
    }
    setStatus(`Approval polling failed: ${error.message}`, "error");
  }
  return true;
}

async function init() {
  window.addEventListener("message", handleKernelMessage);
  window.addEventListener("popstate", () => showView(routeFromLocation()));
  pollShell.activity();
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      handleAppHidden();
    } else if (document.visibilityState === "visible") {
      queueAutoUnlock();
      // The browser drops a wake lock whenever the page is hidden; take it back if still submitting.
      wakeLock.handleVisibilityChange();
      pollOnReturn();
    }
  });
  window.addEventListener("focus", () => pollOnReturn());
  document.addEventListener("pointerdown", noteUserActivity, { capture: true, passive: true });
  document.addEventListener("keydown", noteUserActivity, { capture: true });
  window.addEventListener("pagehide", handleAppHidden);
  els.kernelFrame.src = kernelFrameUrl();
  els.homeButton.addEventListener("click", () => showView("approval", { history: "push" }));
  els.historyButton.addEventListener("click", () => toggleView("history"));
  els.settingsButton.addEventListener("click", () => toggleView("settings"));
  els.enrollmentFile.addEventListener("change", () => enrollFromPackageFile(els.enrollmentFile.files[0]).catch((error) => {
    setStatus(error.message, "error");
  }));
  els.scanEnrollmentButton.addEventListener("click", () => startQrEnrollment().catch((error) => {
    stopQrScanner();
    setStatus(error.message, "error");
  }));
  els.finishQrEnrollmentButton.addEventListener("click", () => finishQrEnrollment().catch((error) => {
    setStatus(error.message, "error");
  }));
  els.modalEnrollButton.addEventListener("click", () => enrollFromModal());
  els.cancelQrScanButton.addEventListener("click", () => {
    // Same control serves both modal modes: stop the camera while scanning, or
    // dismiss the enroll panel once a scan is pending.
    if (state.qrStream) {
      stopQrScanner("QR scan cancelled");
    } else {
      dismissQrEnrollPrompt();
    }
  });
  els.createBackupButton.addEventListener("click", () => createAndExportBackup().catch((error) => {
    hideQrModal();
    setStatus(error.message, "error");
  }));
  els.startMigrationButton.addEventListener("click", () => startMigration().catch((error) => {
    // A busy answer does not say whether the request was registered (approval-result-text.js).
    setMigrationNote(migrationRequestFailedText(error), error instanceof ServerBusyError ? "warning" : "error");
  }));
  els.qrModalClose.addEventListener("click", () => hideQrModal());
  els.qrModalSecretCopy.addEventListener("click", () => copyRecoveryCode());
  els.unlockShareButton.addEventListener("click", () => unlockPrfShare().catch((error) => {
    setStatus(error.message, "error");
  }));
  els.unlockGateButton.addEventListener("click", () => unlockFromLockedView());
  els.historyUnlockGateButton.addEventListener("click", () => unlockFromLockedView());
  els.enablePrfButton.addEventListener("click", () => enablePrfStorage().catch((error) => {
    setStatus(error.message, "error");
  }));
  els.approveAdminRequestButton?.addEventListener("click", () => {
    approvePendingAdminRequest().catch((error) => setStatus(error.message, "warning"));
  });
  els.dismissAdminRequestButton?.addEventListener("click", () => {
    // Dismissal is per-request and local: the request stays pending server-side, and a NEW one
    // re-opens the panel. Nothing here can cancel a bank request.
    adminRequests.dismiss();
    renderAdminRequest();
  });
  els.resetButton.addEventListener("click", () => resetEnrollment().catch((error) => {
    setStatus(error.message, "error");
  }));
  els.saveBackendButton.addEventListener("click", () => saveBackendFromSettings().catch((error) => {
    setStatus(error.message, "error");
  }));
  els.activityDetailClose.addEventListener("click", () => {
    state.selectedApprovalId = "";
    renderRecentApprovals();
  });
  els.runtimeStatus.addEventListener("click", showStatusModal);
  els.statusModalClose.addEventListener("click", hideStatusModal);
  els.statusModal.addEventListener("click", (event) => {
    if (event.target === els.statusModal) {
      hideStatusModal();
    }
  });
  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !els.statusModal.classList.contains("hidden")) {
      hideStatusModal();
    } else if (event.key === "Escape" && rejection.isOpen()) {
      rejection.close();
    }
  });
  els.rejectCancelButton.addEventListener("click", () => rejection.close());
  els.rejectConfirmButton.addEventListener("click", () => {
    rejection.confirm().catch((error) => setStatus(error.message, "error"));
  });
  els.rejectModal.addEventListener("click", (event) => {
    if (event.target === els.rejectModal) {
      rejection.close();
    }
  });

  if ("serviceWorker" in navigator) {
    // Strict cache-first SW (see pwa/service-worker.js): a deployed CACHE_NAME
    // bump only reaches installed clients if the browser actually re-fetches the
    // worker and installs it. Fire-and-forget register() left installed PWAs
    // serving stale bytes until a stray navigation happened to trigger a check.
    // updateViaCache:"none" keeps the worker script (and its imports) off the
    // HTTP cache; update() on load and on every foreground actively pulls a new
    // worker; controllerchange reloads once so the page runs the new code.
    navigator.serviceWorker.register("./service-worker.js", {
      type: "module",
      updateViaCache: "none"
    }).then((registration) => {
      registration.update().catch(() => {});
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") {
          registration.update().catch(() => {});
        }
      });
    }).catch(() => {});

    // Only reload when a NEW worker supersedes an existing controller. On a
    // first-ever install controller is null and clients.claim() still fires
    // controllerchange — guarding on controller avoids a spurious reload then.
    if (navigator.serviceWorker.controller) {
      let reloadedForUpdate = false;
      navigator.serviceWorker.addEventListener("controllerchange", () => {
        if (reloadedForUpdate) {
          return;
        }
        reloadedForUpdate = true;
        window.location.reload();
      });
    }

    // Surface the active worker's build version in Settings: query once a worker
    // controls the page, and re-query when a new worker takes over.
    navigator.serviceWorker.ready.then(() => refreshAppVersion()).catch(() => {});
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      refreshAppVersion();
    });
  } else {
    state.appVersion = "n/a";
    renderAppVersion();
  }

  // Issue #26: gate every local-AES share unwrap behind a WebAuthn UV ceremony.
  setLocalShareUnlockVerifier(verifyLocalShareUnlock);

  let persistent = await isStoragePersisted().catch(() => false);
  if (!persistent) {
    persistent = await requestPersistentStorage().catch(() => false);
  }
  state.storagePersistent = persistent;

  // Issue #10: verify the full app-controlled graph (HTML + renderer/controller
  // + crypto), not only the signing sub-graph, before trusting the app. This
  // FAILS CLOSED: on any integrity failure we abort init before loading key
  // material, polling, or signing. (The SRI-pinned bootstrap.js is the primary
  // verify-before-import gate; this is the same enforcement if app.js is ever
  // reached without it.)
  try {
    state.integrityManifest = await loadIntegrityManifest();
    await assertAppIntegrity(state.integrityManifest);
  } catch (error) {
    state.integrityError = error;
    state.integrityManifest = null;
    renderEnrollment();
    setStatus(`App integrity check failed: ${error.message}`, "error");
    throw error; // fail closed: do not load key material, poll, or sign
  }
  state.shareStorageRequiresPrfUnlock = await phoneSharePackageRequiresPrfUnlock().catch(() => false);
  state.webauthnCredential = await loadWebAuthnCredential({
    publicOnly: state.shareStorageRequiresPrfUnlock
  }).catch(() => null);
  state.backendOriginRequiresPrfUnlock = await backendOriginRequiresPrfUnlock().catch(() => false);
  const storedShare = state.shareStorageRequiresPrfUnlock ? null : await loadPhoneSharePackage().catch(() => null);
  if (storedShare) bankAccess.beginContext();
  state.phoneSharePackage = storedShare;
  state.backendOrigin = state.shareStorageRequiresPrfUnlock || state.backendOriginRequiresPrfUnlock ? "" : await loadBackendOrigin().catch(() => "");
  renderEnrollment();
  renderRecentApprovals();
  sendKernelState();
  showView(routeFromLocation(), { history: "replace" });
  await pollPendingBundles();
  await recoverPendingPaymentAuthorization().catch(() => {});
}

init().catch((error) => {
  setStatus(error.message, "error");
});
