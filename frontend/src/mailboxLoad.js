export const MAILBOX_POLL_MS = 5000;
export const MAILBOX_LIST_TIMEOUT_MS = 180000;
export const MAILBOX_SLOW_LOAD_MS = 8000;

export function shouldSkipMailboxPoll({
  hidden = false,
  pollStopped = false,
  authFailed = false,
  inFlight = false,
} = {}) {
  return Boolean(hidden || pollStopped || authFailed || inFlight);
}

export function isAbortError(error) {
  if (!error) return false;
  if (error.name === 'AbortError') return true;
  return /AbortError|aborted/i.test(String(error.message || error));
}

export function createTimeoutController(timeoutMs, abortController = new AbortController()) {
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    abortController.abort();
  }, timeoutMs);

  return {
    controller: abortController,
    timedOut: () => timedOut,
    cancel() {
      clearTimeout(timer);
    },
  };
}
