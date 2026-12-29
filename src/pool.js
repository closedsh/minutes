// Runs `work` over the items with at most `size` agents at once. Each agent has a number,
// from 1, and takes the next item when it finishes one.
export async function pool(items, size, work) {
  let next = 0;
  let failure = null;
  const agent = async (id) => {
    while (!failure && next < items.length) {
      const i = next++;
      try { await work(items[i], i, id); } catch (err) { failure ??= err; }
    }
  };
  // Every agent is waited for, so none is still writing results after the scan has ended.
  await Promise.all(Array.from({ length: Math.max(1, Math.min(size, items.length)) }, (_, i) => agent(i + 1)));
  if (failure) throw failure;
}
