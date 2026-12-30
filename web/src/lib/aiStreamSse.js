// SSE decoding and streamed chat event parsing helpers for the AI assistant.

export const CHAT_STORAGE_KEY = 'fugare.ai.chat.v1';
export const HISTORY_MAX_MESSAGES = 12;
export const HISTORY_MAX_BYTES = 16 * 1024;
export const MAX_CHAT_MESSAGE_BYTES = 64 * 1024;

export const STREAM_EVENT_NAMES = Object.freeze(['tool', 'action', 'delta', 'done', 'error']);
const KNOWN_EVENTS = new Set(STREAM_EVENT_NAMES);

const encoder = new TextEncoder();

export function utf8ByteLength(text) {
  return encoder.encode(String(text)).length;
}

export function abortError() {
  if (typeof DOMException === 'function') {
    return new DOMException('The operation was aborted.', 'AbortError');
  }
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

export function stringValue(value) {
  return typeof value === 'string' ? value : '';
}

export function cloneJson(value) {
  if (value === undefined) return {};
  try {
    return JSON.parse(JSON.stringify(value));
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------------------
// SSE parsing
// ---------------------------------------------------------------------------

/**
 * Create an incremental SSE parser.
 *
 * `push(chunk)` accepts Uint8Array/ArrayBuffer/ArrayBufferView or string
 * chunks and returns completed frames `{ event, data }` (data is the raw
 * joined data string). `finish()` flushes the UTF-8 decoder and dispatches a
 * trailing event even when the final blank line is omitted.
 */
export function createSSEParser() {
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let eventName = '';
  let dataLines = [];

  function dispatch(out) {
    if (dataLines.length > 0) {
      out.push({ event: eventName || 'message', data: dataLines.join('\n') });
    }
    eventName = '';
    dataLines = [];
  }

  function processLine(line, out) {
    if (line === '') {
      dispatch(out);
      return;
    }
    if (line.startsWith(':')) return; // SSE comment
    const colon = line.indexOf(':');
    let field;
    let value;
    if (colon === -1) {
      field = line;
      value = '';
    } else {
      field = line.slice(0, colon);
      value = line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
    }
    if (field === 'event') {
      eventName = value;
    } else if (field === 'data') {
      dataLines.push(value);
    }
    // `id`, `retry` and unknown fields are ignored.
  }

  function drain(final, out) {
    const raw = buffer;
    let start = 0;
    let pos = 0;
    while (pos < raw.length) {
      const ch = raw[pos];
      if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && pos === raw.length - 1 && !final) break;
        const line = raw.slice(start, pos);
        const skip = ch === '\r' && raw[pos + 1] === '\n' ? 2 : 1;
        processLine(line, out);
        pos += skip;
        start = pos;
        continue;
      }
      pos += 1;
    }
    if (final) {
      if (start < raw.length) processLine(raw.slice(start), out);
      buffer = '';
      dispatch(out);
    } else {
      buffer = raw.slice(start);
    }
  }

  return {
    push(chunk) {
      const out = [];
      if (typeof chunk === 'string') {
        const pending = decoder.decode();
        buffer += pending + chunk;
      } else if (chunk !== undefined && chunk !== null) {
        let bytes;
        if (chunk instanceof Uint8Array) {
          bytes = chunk;
        } else if (ArrayBuffer.isView(chunk)) {
          bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
        } else if (chunk instanceof ArrayBuffer) {
          bytes = new Uint8Array(chunk);
        } else {
          return out;
        }
        buffer += decoder.decode(bytes, { stream: true });
      } else {
        return out;
      }
      drain(false, out);
      return out;
    },
    finish() {
      const out = [];
      buffer += decoder.decode();
      drain(true, out);
      return out;
    },
  };
}

/**
 * Parse one raw SSE frame into a known protocol event `{ event, data }`.
 * Returns null for unknown event names or malformed/non-object JSON payloads.
 */
export function decodeAIStreamEvent(frame) {
  if (!frame || typeof frame !== 'object') return null;
  const event = typeof frame.event === 'string' ? frame.event : typeof frame.type === 'string' ? frame.type : '';
  if (!KNOWN_EVENTS.has(event)) return null;
  let data = frame.data;
  if (typeof data === 'string') {
    const trimmed = data.trim();
    if (!trimmed) return null;
    try {
      data = JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  return { event, data };
}

function openChunkIterator(source) {
  let input = source;
  if (
    input &&
    typeof input.getReader !== 'function' &&
    input.body &&
    typeof input.body.getReader === 'function'
  ) {
    input = input.body;
  }
  if (input && typeof input.getReader === 'function') {
    const reader = input.getReader();
    return {
      next: () => reader.read(),
      cancel: (reason) => reader.cancel(reason),
      close: () => {
        try {
          reader.releaseLock();
        } catch {
          // Already released by cancel/error.
        }
      },
    };
  }
  if (input && typeof input[Symbol.asyncIterator] === 'function') {
    const iter = input[Symbol.asyncIterator]();
    return {
      next: () => iter.next(),
      cancel: async (reason) => {
        if (typeof iter.return === 'function') await iter.return(reason);
      },
      close: () => {},
    };
  }
  if (
    input &&
    typeof input[Symbol.iterator] === 'function' &&
    typeof input !== 'string' &&
    !(input instanceof Uint8Array) &&
    !(input instanceof ArrayBuffer)
  ) {
    const iter = input[Symbol.iterator]();
    return {
      next: async () => iter.next(),
      cancel: async (reason) => {
        if (typeof iter.return === 'function') iter.return(reason);
      },
      close: () => {},
    };
  }
  let consumed = false;
  return {
    next: async () => {
      if (consumed) return { done: true, value: undefined };
      consumed = true;
      return { done: false, value: input };
    },
    cancel: async () => {},
    close: () => {},
  };
}

/**
 * Read a byte/text stream and yield decoded known AI chat events
 * (`{ event, data }`). Accepts a ReadableStream, a fetch Response, an async
 * iterable (or sync iterable/array) of chunks. Aborting `signal` cancels the
 * underlying reader and throws an AbortError.
 */
export async function* parseAIStream(source, options = {}) {
  const { signal } = options;
  if (signal && signal.aborted) throw abortError();
  const iterator = openChunkIterator(source);
  const parser = createSSEParser();
  let abortHandler = null;
  let abortPromise = null;
  if (signal) {
    abortPromise = new Promise((_, reject) => {
      abortHandler = () => reject(abortError());
      signal.addEventListener('abort', abortHandler, { once: true });
    });
    abortPromise.catch(() => {});
  }
  let completed = false;
  let cancelled = false;
  try {
    while (true) {
      if (signal && signal.aborted) throw abortError();
      const result = abortPromise
        ? await Promise.race([iterator.next(), abortPromise])
        : await iterator.next();
      if (result.done) break;
      for (const frame of parser.push(result.value)) {
        const decoded = decodeAIStreamEvent(frame);
        if (decoded) yield decoded;
      }
    }
    for (const frame of parser.finish()) {
      const decoded = decodeAIStreamEvent(frame);
      if (decoded) yield decoded;
    }
    completed = true;
  } catch (err) {
    const reason = err && err.name === 'AbortError' ? err : signal && signal.aborted ? abortError() : err;
    if (reason && reason.name === 'AbortError') {
      cancelled = true;
      try {
        await iterator.cancel(reason);
      } catch {
        // Ignore cancellation failures from fake/closed streams.
      }
    }
    throw reason;
  } finally {
    if (signal && abortHandler) signal.removeEventListener('abort', abortHandler);
    if (!completed && !cancelled) {
      try {
        await iterator.cancel();
      } catch {
        // Ignore cancellation failures.
      }
    }
    iterator.close();
  }
}

// ---------------------------------------------------------------------------
// Conversation state reducer
// ---------------------------------------------------------------------------

/** Build a fresh conversation state. */
