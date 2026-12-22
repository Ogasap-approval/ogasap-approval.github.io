// What the app shell does while an approval is being submitted, kept free of the DOM so it is tested as
// behaviour: it stops its own polling out of the way, and it keeps the screen from locking.
//
// WHY THE POLL HAS TO STOP. The server answers an approval only after it has combined and checked every
// signature the phone sent, one after another on one event loop. On 2026-09-15 that POST took 25.7s, and
// the same phone sent 12 backend-auth nonce requests and 13 signed GETs while it waited: every one of them
// is another threshold signature the same server has to produce, on the same loop, and together they added
// about 8.5s. The shell did try to stop — its "started" handler cleared the timer — but a poll that was
// already in flight re-armed the timer in its `finally`, and from then on the loop simply kept going.

import { adminRequestIsActive } from "./admin-request.js";

/**
 * A self-rescheduling poll that can be paused.
 *
 *   run({ scheduled })  the poll itself. `scheduled` is true when the timer fired, false for a direct call.
 *                       Return `false` to skip rescheduling (nothing to poll with yet).
 *   canSchedule()       checked whenever the timer would be armed; false leaves it disarmed.
 *   intervalMs          the delay before the next run: a number, or a function asked each time the timer is
 *                       armed without an explicit delay (createPollCadence's intervalMs).
 *   minDelayMs()        a floor under every run that is not the timer firing: whatever delay the timer is armed
 *                       with (schedule, resume, expedite) is at least this, and a direct call made while it is
 *                       above zero arms the timer instead of running (createPollShell busyForMs: a server that
 *                       asked for a wait is not asked again before it).
 *
 * While paused NOTHING arms the timer and nothing runs — not a direct call, not a queued follow-up, and not
 * the `finally` of a run that was already in flight when the pause began. `resume()` polls again only if
 * something was held back.
 */
export function createPollScheduler({
  run,
  intervalMs,
  canSchedule = () => true,
  minDelayMs = () => 0,
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = (handle) => clearTimeout(handle),
  now = () => Date.now()
}) {
  let timer = 0;
  let dueAt = 0;
  let inFlight = false;
  let queued = false;
  let paused = false;
  let heldBack = false;
  const interval = typeof intervalMs === "function" ? intervalMs : () => intervalMs;

  function clear() {
    if (timer) {
      clearTimer(timer);
      timer = 0;
    }
  }

  function schedule(delayMs = interval()) {
    delayMs = Math.max(delayMs, minDelayMs());
    clear();
    if (paused) {
      heldBack = true;
      return false;
    }
    if (!canSchedule()) {
      return false;
    }
    dueAt = now() + delayMs;
    timer = setTimer(() => {
      timer = 0;
      runNow({ scheduled: true });
    }, delayMs);
    return true;
  }

  async function runNow({ queueIfBusy = false, scheduled = false } = {}) {
    if (paused) {
      heldBack = true;
      return;
    }
    if (inFlight) {
      if (queueIfBusy) {
        queued = true;
      }
      return;
    }
    if (!scheduled && minDelayMs() > 0) {
      // Not now: the timer runs it once the wait is over.
      schedule();
      return;
    }
    clear();
    inFlight = true;
    let reschedule = true;
    try {
      reschedule = (await run({ scheduled })) !== false;
    } finally {
      inFlight = false;
      if (paused) {
        // THE BUG THIS REPLACES. This run started before the pause; its end must not restart the loop.
        queued = false;
        heldBack = true;
      } else if (queued) {
        queued = false;
        runNow();
      } else if (reschedule) {
        schedule();
      }
    }
  }

  return {
    runNow,
    schedule,
    clear,
    // Drop the timer and any queued follow-up without pausing: the app lock, a reset.
    cancel() {
      clear();
      queued = false;
    },
    pause() {
      if (timer || inFlight || queued) {
        // The loop was alive; resume() must bring it back rather than leave it dead.
        heldBack = true;
      }
      paused = true;
      clear();
      queued = false;
    },
    // Bring an armed timer forward to at most `delayMs` from now; never pushes one back. A run in flight
    // re-arms in its `finally` with whatever interval applies by then, and a paused or disarmed loop is
    // left as it is.
    expedite(delayMs) {
      if (paused || !timer || dueAt - now() <= Math.max(delayMs, minDelayMs())) {
        return false;
      }
      return schedule(delayMs);
    },
    // Push an armed timer back to at least `delayMs` from now; never brings one forward. A run in flight re-arms in
    // its `finally` with the floor that applies by then.
    postpone(delayMs) {
      if (paused || !timer || dueAt - now() >= delayMs) {
        return false;
      }
      return schedule(delayMs);
    },
    resume(delayMs = interval()) {
      if (!paused) {
        return false;
      }
      paused = false;
      const due = heldBack;
      heldBack = false;
      return due ? schedule(delayMs) : false;
    },
    get paused() {
      return paused;
    },
    get inFlight() {
      return inFlight;
    },
    get armed() {
      return Boolean(timer);
    },
    get queued() {
      return queued;
    }
  };
}

// HOW OFTEN AN UNLOCKED PHONE POLLS.
//
// Every poll costs the server threshold signatures: the backend-auth nonce is company-signed, the request's
// backend-auth signature is verified, and the answer is company-signed. Four endpoints every 3 s came to about
// 1.1 s of server CPU per refresh, some 37 % of a core for each phone left open on the desk. Most of that time
// nothing is happening, so an idle phone polls every 15 s and goes back to 3 s the moment anything could be:
//
//   - a person did something (createPollShell.activity): the app was opened, shown or focused, unlocked, touched,
//     or the kernel reported an approval or rejection the holder started (KERNEL_ACTIVITY_MESSAGES). Never a
//     render, a resize or a state echo: those follow every poll, and counting them would keep the poll fast forever;
//   - something is being waited for (isBusy, decided by the shell from the same predicates its screens use);
//   - something just changed: a read came back different from the same read before it.
//
// Each of the last two lasts RECENT_ACTIVITY_MS. Nothing is shown that was not shown before; while idle a change
// can only appear up to 15 s later.
export const FAST_POLL_INTERVAL_MS = 3000;
export const IDLE_POLL_INTERVAL_MS = 15_000;
export const RECENT_ACTIVITY_MS = 60_000;

// How long to wait after the server said it is busy (api-client.js ServerBusyError; ported from nofipa-approve #99).
// Retry-After when it could be read (already clamped to 2-60s by the client), otherwise 5s; doubled for each
// consecutive busy answer and never more than a minute, so an outage costs the server one poll a minute per phone.
export const SERVER_BUSY_DEFAULT_DELAY_MS = 5_000;
export const SERVER_BUSY_MAX_DELAY_MS = 60_000;

export function serverBusyDelayMs({ retryAfterMs = null, consecutive = 1 } = {}) {
  const base = Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : SERVER_BUSY_DEFAULT_DELAY_MS;
  const repeats = Math.min(16, Math.max(0, Math.trunc(Number(consecutive) || 1) - 1));
  return Math.min(SERVER_BUSY_MAX_DELAY_MS, base * 2 ** repeats);
}

// The kernel messages that report something the holder did. "height", "status", "submission" and "ready" are
// renders and echoes, sent after every poll; they are not a person.
export const KERNEL_ACTIVITY_MESSAGES = Object.freeze(new Set(["started", "settled", "approved", "error", "reject-requested"]));

export function createPollCadence({ isBusy = () => false, now = () => Date.now() } = {}) {
  let lastActivityAt = -Infinity;
  const lastSeen = new Map();

  return {
    noteActivity() {
      lastActivityAt = now();
    },
    // What one read (`channel`) saw, as a string. Returns true, and counts as activity, when it differs from
    // what the same read saw before; the first one after a reset does not.
    noteObserved(channel, fingerprint) {
      const previous = lastSeen.get(channel);
      lastSeen.set(channel, fingerprint);
      if (previous !== undefined && previous !== fingerprint) {
        lastActivityAt = now();
        return true;
      }
      return false;
    },
    // The share went away (lock, reset): nothing it saw is kept, and the next reads start a fresh comparison.
    forgetObserved() {
      lastSeen.clear();
    },
    intervalMs() {
      return isBusy() || now() - lastActivityAt < RECENT_ACTIVITY_MS ? FAST_POLL_INTERVAL_MS : IDLE_POLL_INTERVAL_MS;
    }
  };
}

/**
 * THE SHELL'S POLLING DECISIONS, all of them, so app.js holds none of its own: it reports what happened and asks
 * this. It owns the cadence; app.js never touches it directly.
 *
 *   intervalMs()             what the scheduler re-arms with
 *   attach(scheduler)        the scheduler a change brings forward
 *   activity()               a person did something (opened, shown, focused, unlocked, touched)
 *   kernelMessage(type)      activity only for KERNEL_ACTIVITY_MESSAGES: renders and echoes are not a person
 *   observed(channel, fp)    what one read saw. A change, or a time-sensitive state, brings an armed idle timer
 *                            forward: an answer that lands after the bundle read armed 15 s must not wait for it
 *   adminRendered(snapshot)  an admin read reached the screen
 *   paymentSigningStarted()  a payment round is about to sign; returns the function that ends THAT round only
 *   paymentOutcome(outcome)  a payment round's answer
 *   serverBusy(error, reader)  a poll read ("bundles", "admin" or "payment") was answered "server busy"
 *                            (ServerBusyError): wait serverBusyDelayMs, doubled for each consecutive busy answer to
 *                            THAT reader, and push an armed timer back to it
 *   serverAnswered(reader)   that reader was answered: its busy streak is over
 *   observe(reader, read)    the two above, from a read's own outcome; resolves or rejects as the read does
 *   busyForMs()              how much of the longest busy wait is left (0 when none)
 *   reset()                  lock or reset: forget what was seen, the payment wait, any round's signing and busy waits
 *
 * A BUSY WAIT WINS OVER EVERYTHING THAT WOULD MAKE THE POLL FAST: while it lasts it is a floor under every poll the
 * scheduler starts (createPollScheduler minDelayMs: the cadence, a resume after an approval, a direct call), and
 * nothing brings the timer forward (activity, a change, a payment round). Each reader keeps its own streak, so a
 * bundle read that is answered does not wipe out the admin or payment reads still being told "busy" (a server
 * without the consolidated poll answers each on its own).
 *
 * It holds the poll fast (intervalMs) while something is time-sensitive: a bank renewal, a live bank request or a
 * person awaited in the Nordea ID app (adminRequestIsActive), a rejection still out, a payment round signing, a
 * payment the bank is waiting on.
 */
export function createPollShell({
  bankAccessState = () => "ok",
  rejectionPending = () => false,
  adminSnapshot = () => null,
  hasShare = () => false,
  now = () => Date.now()
} = {}) {
  let scheduler = null;
  let paymentWaiting = false;
  const signingRounds = new Set();
  const busyReaders = new Map(); // reader -> { streak, until }
  const busyForMs = () => {
    let left = 0;
    for (const { until } of busyReaders.values()) left = Math.max(left, until - now());
    return left;
  };

  function isTimeSensitive() {
    if (bankAccessState() === "renewing" || rejectionPending() || signingRounds.size > 0) {
      return true;
    }
    if (hasShare() && paymentWaiting) {
      return true;
    }
    return adminRequestIsActive(adminSnapshot());
  }

  const cadence = createPollCadence({ isBusy: isTimeSensitive, now });
  const expedite = () => {
    if (busyForMs() === 0) scheduler?.expedite(FAST_POLL_INTERVAL_MS);
  };
  const expediteIfFast = () => {
    if (cadence.intervalMs() === FAST_POLL_INTERVAL_MS) {
      expedite();
    }
  };

  const shell = {
    intervalMs: () => Math.max(cadence.intervalMs(), busyForMs()),
    attach(pollScheduler) {
      scheduler = pollScheduler;
    },
    activity() {
      cadence.noteActivity();
      expedite();
    },
    kernelMessage(type) {
      if (KERNEL_ACTIVITY_MESSAGES.has(type)) {
        shell.activity();
      }
    },
    observed(channel, fingerprint) {
      cadence.noteObserved(channel, fingerprint);
      expediteIfFast();
    },
    adminRendered(snapshot) {
      shell.observed("admin", JSON.stringify([snapshot?.identity ?? null, snapshot?.suppression ?? null,
        Boolean(snapshot?.bankApprovalWaiting), snapshot?.error ?? "", snapshot?.flowProgress ?? null]));
    },
    paymentSigningStarted() {
      const round = {};
      signingRounds.add(round);
      expedite();
      return () => {
        signingRounds.delete(round);
      };
    },
    paymentOutcome(outcome) {
      paymentWaiting = outcome?.reason === "awaiting_payment_authorization";
      shell.observed("payment", JSON.stringify([Boolean(outcome?.authorized), outcome?.reason ?? null, outcome?.bundleId ?? null]));
      if (outcome?.authorized) {
        // The bank now has an authorization to act on; its answer is what the next polls are for.
        shell.activity();
      }
    },
    serverBusy(error, reader = "bundles") {
      const streak = (busyReaders.get(reader)?.streak ?? 0) + 1;
      const delay = serverBusyDelayMs({ retryAfterMs: error?.retryAfterMs ?? null, consecutive: streak });
      busyReaders.set(reader, { streak, until: now() + delay });
      // An answer that lands after the run re-armed the timer (an admin or payment read) still holds it back.
      scheduler?.postpone?.(busyForMs());
    },
    serverAnswered(reader = "bundles") {
      busyReaders.delete(reader);
    },
    // A poll read reported under its reader: answered ends that reader's streak, "busy" counts towards its wait, and
    // the read's own outcome is passed on unchanged.
    observe(reader, read) {
      return Promise.resolve(read).then((value) => {
        shell.serverAnswered(reader);
        return value;
      }, (error) => {
        if (error?.name === "ServerBusyError") {
          shell.serverBusy(error, reader);
        }
        throw error;
      });
    },
    busyForMs,
    reset() {
      cadence.forgetObserved();
      paymentWaiting = false;
      signingRounds.clear();
      busyReaders.clear();
    }
  };
  return shell;
}

/**
 * A Screen Wake Lock held for as long as something is `hold()`-ing it.
 *
 * The phone's auto-lock can be 30 seconds, shorter than an approval takes today, and a lock that fires in the
 * middle of one is exactly what the submission screen asks the holder not to do. The browser releases a
 * wake lock whenever the page is hidden, so it is re-requested each time the page is visible again while
 * still wanted.
 *
 * Silent everywhere it cannot work: no API (iOS home-screen apps before 18.4, older browsers), a refusal
 * (battery saver, permissions policy), a page that is not visible. The screen still says what it says; this
 * only removes one way of ending up in the case it warns about.
 */
export function createScreenWakeLock({
  getWakeLock = () => globalThis.navigator?.wakeLock,
  isVisible = () => globalThis.document?.visibilityState === "visible"
} = {}) {
  let wanted = false;
  let sentinel = null;
  let requesting = null;

  function held() {
    return Boolean(sentinel && sentinel.released !== true);
  }

  async function acquire() {
    if (!wanted || held() || requesting) {
      return requesting ?? undefined;
    }
    const wakeLock = getWakeLock();
    if (typeof wakeLock?.request !== "function" || !isVisible()) {
      return undefined;
    }
    const attempt = (async () => {
      try {
        const lock = await wakeLock.request("screen");
        if (!wanted) {
          // Released while the request was pending: give it straight back.
          await lock?.release?.().catch?.(() => {});
          return;
        }
        sentinel = lock;
        lock?.addEventListener?.("release", () => {
          if (sentinel === lock) {
            sentinel = null;
          }
        });
      } catch {
        // Refused or unavailable in this context. Degrade silently.
      }
    })();
    requesting = attempt;
    try {
      await attempt;
    } finally {
      if (requesting === attempt) {
        requesting = null;
      }
    }
    return undefined;
  }

  return {
    get supported() {
      return typeof getWakeLock()?.request === "function";
    },
    get held() {
      return held();
    },
    hold() {
      wanted = true;
      return acquire();
    },
    release() {
      wanted = false;
      const lock = sentinel;
      sentinel = null;
      if (lock && lock.released !== true) {
        return Promise.resolve(lock.release?.()).catch(() => {});
      }
      return Promise.resolve();
    },
    // Wire to `visibilitychange`. A no-op unless still wanted and visible again.
    handleVisibilityChange() {
      return acquire();
    }
  };
}

// RENEW BANK ACCESS BEFORE THE FIRST APPROVAL OF A SESSION.
//
// The Nordea access token lives about an hour, and only an unlocked phone can renew it: the service holds
// two of the three shares the renewal needs. So a holder who opens the app, approves and closes it within a
// few seconds used to approve against a dead token — the renewal was only looked for on the poll's TIMED
// ticks, the approval paused the poll, and on 2026-10-18 the holder had left by the time the first check
// ran. The service held the bundle (nofipa-payments #62) and it went out three hours later, after a second
// approval, when somebody next opened the app.
//
// So the shell checks on EVERY poll, timed or not, and it holds Approve from the moment a share is
// installed until a check has PROVED there is nothing left for this phone to sign. "The check finished" is
// not proof: a fetch can fail, a chain can pause on a backoff, a mint can throw. Only the answers below are.

export const BANK_ACCESS_HOLD_MS = 20_000;
// A pass this old is not joined: whatever it is waiting on is not going to answer, and polling must go on.
export const BANK_ACCESS_PASS_JOIN_MS = 30_000;

// The service's positive "no phone signature is wanted now": its flow found nothing to request at the
// holder-present threshold, or it renewed without one.
const NOTHING_TO_SIGN = new Set(["ready", "refreshed_server_side"]);

/**
 * What the FINAL check of a pass proves.
 *
 *   "ok"             the service said there is nothing for a phone to sign.
 *   "not_designated" an empty answer: this phone cannot renew (it is not a designated approver, or the
 *                    service's automatic flow is off), so holding it would help nobody. The service always
 *                    gives a designated approver a reason when it sends no request — a failed mint says
 *                    "mint_failed" — so an empty body cannot be a renewal that went wrong.
 *   "unconfirmed"    everything else, in this order: no answer, a request still pending, any other reason.
 */
export function classifyBankAccess(result) {
  if (!result || result.fetched !== true || result.current === false) return "unconfirmed";
  if (result.hasRequest) return "unconfirmed";
  const progress = result.flowProgress ?? null;
  if (NOTHING_TO_SIGN.has(result.suppression) && (!progress || progress.state === "ready")) return "ok";
  if (!progress && !result.suppression) return "not_designated";
  return "unconfirmed";
}

/**
 * One admin pass at a time, owned by a context generation, and the Approve hold that goes with it.
 *
 *   runPass({ isCurrent, onAutoSignable })  one renewal pass; resolves to the FINAL check's result
 *                                            ({ fetched, current, hasRequest, suppression, flowProgress }).
 *                                            `isCurrent()` goes false once the pass is superseded, and the
 *                                            pass must not sign or submit anything after that.
 *   onChange()                               the published state changed; re-send it to the kernel.
 *
 *   state   "renewing"     Approve is held.
 *           "unconfirmed"  a hold ran out without proof; Approve is back, with a warning.
 *           "ok"           nothing to wait for.
 *
 * Releasing a hold never cancels a request already sent: a pass whose hold ran out keeps running, and
 * if it ends in proof it still clears "unconfirmed" to "ok". Only a SUPERSEDED pass (a newer pass, a
 * new context, cancelPasses, invalidate) has its answer ignored.
 */
export function createBankAccessGuard({
  runPass,
  onChange = () => {},
  now = () => Date.now(),
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = (handle) => clearTimeout(handle),
  holdMs = BANK_ACCESS_HOLD_MS,
  joinMs = BANK_ACCESS_PASS_JOIN_MS
}) {
  let generation = 0;
  let pass = null; // { generation, startedAt, promise }
  let hold = null; // { generation, timer }
  let outcome = "ok";

  function publish(previous) {
    if (current() !== previous) onChange();
  }

  function current() {
    return hold ? "renewing" : outcome;
  }

  function endHold() {
    if (hold) {
      clearTimer(hold.timer);
      hold = null;
    }
  }

  function startHold() {
    endHold();
    const owner = { generation, timer: 0 };
    owner.timer = setTimer(() => {
      if (hold !== owner) return;
      const previous = current();
      hold = null;
      outcome = "unconfirmed";
      publish(previous);
    }, holdMs);
    hold = owner;
  }

  function joinsPass() {
    return Boolean(pass && pass.generation === generation && now() - pass.startedAt < joinMs);
  }

  function settle(owner, result) {
    if (pass !== owner) return; // superseded or invalidated: its answer means nothing now
    pass = null;
    const previous = current();
    const verdict = classifyBankAccess(result);
    if (verdict === "unconfirmed") {
      // A hold stays until proof or its cap; the next poll runs another pass. Without a hold, a
      // previously confirmed state is left alone — one failed background check is not news.
      return;
    }
    if (hold?.generation === owner.generation) endHold();
    outcome = "ok";
    publish(previous);
  }

  return {
    // A new share is about to be installed. Call it synchronously right before the assignment, so that
    // every state the kernel is sent from then on already carries the hold.
    beginContext() {
      const previous = current();
      generation += 1;
      pass = null;
      outcome = "ok";
      startHold();
      publish(previous);
    },
    // Something is about to replace the share but may still be cancelled (a reset awaiting WebAuthn, an
    // enrollment validating its package): stop every pass now, and keep the hold and the warning, because
    // if the operation is abandoned the share on screen is still the one they were protecting.
    cancelPasses() {
      generation += 1;
      pass = null;
      if (hold) hold.generation = generation;
    },
    // The share is gone (lock, reset done): drop the pass and the hold.
    invalidate() {
      const previous = current();
      generation += 1;
      pass = null;
      endHold();
      outcome = "ok";
      publish(previous);
    },
    // Would poll() join a pass already running, rather than start one? Asked synchronously right before it.
    joinsPass,
    // Called on every poll run. Joins a young pass of this generation, or starts one. `extra` goes to runPass only
    // for a pass this call STARTS (the run's own initial read, e.g. its consolidated poll); a joined pass never
    // sees it.
    poll(extra = {}) {
      if (joinsPass()) {
        return pass.promise;
      }
      const owner = { generation, startedAt: now(), promise: null };
      pass = owner;
      const isCurrent = () => pass === owner;
      const onAutoSignable = () => {
        // A later request about to be signed: hold Approve until it settles (or the cap). Not after a cap
        // has already run out unproven: the hold is spent, and re-arming it on every retry of the same
        // failing request would disable Approve for 20 s out of every few. Only proof (-> "ok") or a new
        // context earns a fresh hold.
        if (!isCurrent() || hold || outcome === "unconfirmed") return;
        const previous = current();
        startHold();
        publish(previous);
      };
      owner.promise = Promise.resolve()
        .then(() => runPass({ ...extra, isCurrent, onAutoSignable }))
        .catch(() => null)
        .then((result) => settle(owner, result));
      return owner.promise;
    },
    get state() {
      return current();
    },
    get generation() {
      return generation;
    }
  };
}

// A pending-admin-request GET that never answers would otherwise stall the pass, and with it the renewal,
// for as long as the socket stays open. Abandoning a READ is safe: the controller treats it as a failed
// fetch, and a late answer is simply dropped. (The admin POST is not wrapped: once it is sent its outcome
// is uncertain, and pretending it was cancelled would be worse than waiting for it.)
export const ADMIN_FETCH_TIMEOUT_MS = 15_000;

export function withTimeout(promise, ms, { setTimer = (fn, delay) => setTimeout(fn, delay), clearTimer = (handle) => clearTimeout(handle) } = {}) {
  let handle = 0;
  const timeout = new Promise((_resolve, reject) => {
    handle = setTimer(() => reject(new Error("timed out")), ms);
  });
  return Promise.race([Promise.resolve(promise), timeout]).finally(() => clearTimer(handle));
}

/**
 * A read given up on at `timeoutMs` (withTimeout), which also gives up on what it would still start: the read is
 * handed `{ assertStillValid }`, the caller's guard (`options.assertStillValid`) AND "not yet given up on", so a late
 * fallback it starts after the timeout (a 404 from a server without the consolidated poll, a part it left out) is
 * refused rather than signed for a pass that has moved on (api-client.js take).
 */
export function abandonableRead(read, timeoutMs = ADMIN_FETCH_TIMEOUT_MS) {
  return (options = {}) => {
    let abandoned = false;
    const stillWanted = () => !abandoned && (options.assertStillValid?.() ?? true);
    return withTimeout(Promise.resolve().then(() => read({ assertStillValid: stillWanted })), timeoutMs).finally(() => {
      abandoned = true;
    });
  };
}

/**
 * One renewal pass over the real admin-request controller: refresh, sign what may be signed unattended,
 * then check once more — that last answer is what the guard classifies, because a chain ending "paused"
 * can mean done or backing off, and only the service can say which.
 *
 * A running chain belongs to the pass that started it. A pass that has been superseded (a lock, a new
 * context, a pass older than the join window) no longer blocks anybody: the next pass refreshes and, if
 * the old chain still holds the controller, finds the request not approvable and stays unconfirmed. That
 * keeps signing serialised without letting one hung chain stop renewal for the rest of the session.
 */
export function createAdminRenewalPass({ controller, runChain, render = () => {} }) {
  let chainOwner = null; // the isCurrent of the pass whose chain is running

  // `initialFetch` (optional) answers this pass's FIRST refresh only, the one the poll run that started it made in
  // its consolidated request. Every later refresh, the chain's own included, asks the endpoint: a snapshot taken
  // before a step was submitted must never be read after it.
  return async function runRenewalPass({ isCurrent = () => true, onAutoSignable = () => {}, initialFetch } = {}) {
    // A chain in flight runs its own refresh before every step; refreshing underneath it would only churn.
    if (chainOwner?.()) return null;
    // The pass's own guard goes into every refresh it makes, so a lock during a read's nonce round-trip stops it
    // before the share signs again (the consolidated read already carries the poll run's guard).
    // `initialFetch` gets it too: if it falls back to the endpoint, that request is this pass's own (api-client.js take).
    const seen = await controller.refresh(initialFetch, { assertStillValid: isCurrent });
    if (!isCurrent()) return null;
    render();
    const snap = controller.snapshot();
    // The gate is the controller's, derived from the bytes that would be signed: anything else stays on
    // the panel for a human.
    if (!snap.visible || !snap.canApprove || !snap.autoSignable) return seen;
    chainOwner = isCurrent;
    try {
      onAutoSignable();
      await runChain({ isCurrent });
    } finally {
      if (chainOwner === isCurrent) chainOwner = null;
    }
    if (!isCurrent()) return null;
    const after = await controller.refresh(undefined, { assertStillValid: isCurrent });
    if (isCurrent()) render();
    return after;
  };
}

// The status line while a bundle is waiting. A hold that ran out without proof is said for as long as it
// is true, not once: the next poll's "Bundle ready for review" would otherwise erase it within seconds.
export function withBankAccessWarning(bankAccessState, message) {
  return bankAccessState === "unconfirmed"
    ? { message: BANK_ACCESS_UNCONFIRMED_TEXT, level: "warning" }
    : { message, level: "normal" };
}

export const BANK_ACCESS_UNCONFIRMED_TEXT = "Bank access could not be renewed. If you approve now, keep this app open until the payments are authorized.";
