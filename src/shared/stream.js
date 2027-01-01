// The pieces of a streamed answer, as they arrive. The signal is watched here as well as by fetch: after a
// garbage collection fetch can miss it, and an answer you have stopped would go on to its end.
export async function* piecesOf(body, signal) {
  const reader = body.getReader();
  const stop = () => { reader.cancel().catch(() => {}); };
  signal?.addEventListener('abort', stop, { once: true });
  try {
    for (;;) {
      signal?.throwIfAborted();
      const { done, value } = await reader.read();
      if (done) break;
      yield value;
    }
    signal?.throwIfAborted(); // stopped, not finished
  } finally {
    signal?.removeEventListener('abort', stop);
    stop();
  }
}
