// Terminal mouse reports (SGR mode). Node's key decoder splits one click into many
// "keypresses", so collect them here before they can act as commands.
export const MOUSE_ON = '\x1b[?1000h\x1b[?1002h\x1b[?1006h';
export const MOUSE_OFF = '\x1b[?1006l\x1b[?1002l\x1b[?1000l';

export function createMouse() {
  let report = null;
  let from = null; // where the left button went down
  let dragged = false;
  // Returns null for an ordinary key, otherwise {}, { press }, { wheel, x, y }, { click }, or { select, done } while dragging.
  // A click counts when the button is let go without having moved, so dragging never presses anything.
  return (str, key) => {
    if (key?.sequence === '\x1b[<') {
      report = '';
      return {};
    }
    if (report === null) return null;
    const ch = str ?? '';
    if (/^[0-9;]$/.test(ch) && report.length < 20) {
      report += ch;
      return {};
    }
    const [button, x, y] = report.split(';').map(Number);
    report = null;
    if (ch !== 'M' && ch !== 'm') return null;
    if (button === 64 || button === 65) return { wheel: button === 64 ? 'up' : 'down', x, y };
    if (ch === 'M' && button === 0) {
      from = { x, y };
      dragged = false;
      return { press: from };
    }
    if (!from) return {};
    // 32 is the left button held while the pointer moves.
    if (ch === 'M' && button === 32) {
      if (!dragged && x === from.x && y === from.y) return {};
      dragged = true;
      return { select: { from, to: { x, y } } };
    }
    if (ch !== 'm' || button !== 0) return {};
    const start = from;
    from = null;
    return dragged ? { select: { from: start, to: { x, y } }, done: true } : { click: start };
  };
}
