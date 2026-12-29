// Folds a new review of one threat into the saved findings. Used by the command and the screen.

// Keep the code as it was at review time, so the screen matches what was reviewed.
function snippet(readLines, f) {
  try {
    const lines = readLines(f.file);
    const from = Math.max(1, f.startLine - 4);
    const to = Math.min(lines.length, Math.max(f.endLine, f.startLine) + 4, from + 60);
    return { start: from, lines: lines.slice(from - 1, to) };
  } catch (err) {
    return { start: 1, lines: [`(could not read this file: ${err.message})`] };
  }
}

export function mergeReview(data, threatId, result, readLines) {
  const before = data.findings.filter((f) => f.threatId === threatId);
  const fresh = result.findings.map((f) => {
    // A re-run keeps your decision on a finding with the same title in the same file.
    const old = before.find((o) => o.file === f.file && o.title === f.title);
    // A fix marked done whose finding comes back is not done.
    const reopened = old?.fixStatus === 'done';
    return { ...f, threatId, code: snippet(readLines, f), decision: old?.decision ?? null, fixStatus: reopened ? 'todo' : old?.fixStatus ?? 'todo', reopened };
  });
  // A done fix is confirmed only if this review reports nothing at all in that file.
  const confirmed = before.filter((o) => o.fixStatus === 'done' && !fresh.some((f) => f.file === o.file)).map((o) => ({ ...o, confirmed: true }));
  return {
    ...data,
    findings: [...data.findings.filter((f) => f.threatId !== threatId), ...fresh, ...confirmed],
    reviewed: { ...data.reviewed, [threatId]: result.summary },
  };
}
