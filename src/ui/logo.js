// The minutes mascot for the opening screen: a round twin-bell alarm clock with a face.
// It is drawn as pixels, two to a character cell (▀ ▄ █), so the circle comes out round.
import { width } from './text.js';

const W = 25;
const H = 28;
const CX = 12;
const CY = 15;

function pixels() {
  const grid = Array.from({ length: H }, () => Array(W).fill(null));
  const set = (x, y, style) => { if (grid[y]?.[x] !== undefined) grid[y][x] = style; };
  const each = (test, style) => grid.forEach((row, y) => row.forEach((_, x) => { if (test(x, y)) set(x, y, style); }));
  const near = (x, y, cx, cy) => Math.hypot(x - cx, y - cy);

  // Two bells and the hammer between them, then two feet.
  for (const side of [-1, 1]) each((x, y) => near(x, y, CX + side * 8, 5) <= 4.2 && y <= 6, 'orange');
  for (const x of [11, 12, 13]) set(x, 0, 'orange');
  set(12, 1, 'orange');
  set(12, 2, 'orange');
  for (const side of [-1, 1]) for (const [dx, dy] of [[7, 26], [8, 26], [8, 27], [9, 27]]) set(CX + side * dx, dy, 'orange');

  // A solid face, with a clear gap so the bells stand apart from it.
  each((x, y) => near(x, y, CX, CY) <= 12.3, null);
  each((x, y) => near(x, y, CX, CY) <= 11.3, 'orange');

  // Features are left unpainted, so they show dark on the orange, with or without colour.
  const cut = (x, y) => set(x, y, null);
  for (const [x, y] of [[CX, 6], [CX, 7], [CX + 9, CY], [CX + 8, CY], [CX - 9, CY], [CX - 8, CY]]) cut(x, y);
  // Eyes, the two hands as a nose, and a wide smile.
  for (const x of [7, 8, 16, 17]) for (const y of [10, 11, 12, 13]) cut(x, y);
  for (const [x, y] of [[12, 12], [12, 13], [12, 14], [12, 15], [13, 15], [14, 15]]) cut(x, y);
  for (let x = 8; x <= 16; x++) for (const y of [18, 19]) cut(x, y);
  for (const [x, y] of [[7, 17], [7, 18], [17, 17], [17, 18], [10, 20], [11, 20], [12, 20], [13, 20], [14, 20], [10, 21], [11, 21], [12, 21], [13, 21], [14, 21]]) cut(x, y);
  return grid;
}

// Folds two rows of pixels into one row of text.
function fold(grid) {
  return Array.from({ length: grid.length / 2 }, (_, r) => {
    const spans = [];
    grid[r * 2].forEach((top, x) => {
      const bottom = grid[r * 2 + 1][x];
      const char = top && bottom ? '█' : top ? '▀' : bottom ? '▄' : ' ';
      const style = top ?? bottom ?? '';
      if (spans.at(-1)?.[1] === style) spans.at(-1)[0] += char;
      else spans.push([char, style]);
    });
    return spans;
  });
}

const big = fold(pixels());
// The same clock, hand drawn for shorter screens.
const small = [
  '▗▄▖  ▄  ▗▄▖',
  ' ▗▄█████▄▖ ',
  ' ██ ███ ██ ',
  ' ███ ▀▀███ ',
  ' ▝█▄▄▄▄▄█▘ ',
  '   ▀▀▀▀▀   ',
].map((line) => [[line, 'orange']]);

// A ticket with the same face, for the TICKETS tab while it is empty. "#" is painted.
const painted = (rows) => fold(rows.map((row) => [...row].map((c) => (c === '#' ? 'orange' : null))));
export const TICKET = {
  big: painted([
    '  #################   #######  ',
    ' ################### ######### ',
    '###############################',
    '###############################',
    '#####  ######  ##### ##########',
    '#####  ######  ##### ##########',
    '#####  ######  ############# ##',
    '#####  ######  ##### ######  ##',
    '#################### # ###  ###',
    '##### ######## #######  #  ####',
    '#####          ##### ##   #####',
    '######        ###### ### ######',
    '########    ###################',
    '###############################',
    ' ################### ######### ',
    '  #################   #######  ',
  ]),
  small: painted([
    ' ########### ###### ',
    '####################',
    '### #### ### ##### #',
    '### #### ######## ##',
    '############ # # ###',
    '### #### ### ## ####',
    '####    ############',
    ' ########### ###### ',
  ]),
};

// The same face for the other tabs, while they are empty: a shield for the threat model, a chart for the risk
// of the project, an open lock for the attacks, and a page for the reports.
export const SHIELD = { big: painted([
  '        ###        ',
  '###################',
  '###################',
  '###################',
  '#####  #####  #####',
  '#####  #####  #####',
  '#####  #####  #####',
  '#####  #####  #####',
  '###################',
  '##### ####### #####',
  '#####         #####',
  ' #####       ##### ',
  ' #######   ####### ',
  '  ###############  ',
  '   #############   ',
  '     #########     ',
  '       #####       ',
  '         #         ',
]) };
export const CHART = { big: painted([
  '              ##########',
  '              ##########',
  '              ##  ##  ##',
  '              ##  ##  ##',
  '              ##  ##  ##',
  '       #####  ##########',
  '       #####  # ###### #',
  '       #####  ##      ##',
  '       #####  ####  ####',
  '#####  #####  ##########',
  '#####  #####  ##########',
  '#####  #####  ##########',
  '                        ',
  '########################',
]) };
export const LOCK = { big: painted([
  '     #########     ',
  '   ####     ####   ',
  '   ###       ###   ',
  '   ###             ',
  '   ###             ',
  '###################',
  '###################',
  '#####  #####  #####',
  '#####  #####  #####',
  '#####  #####  #####',
  '###################',
  '##### ####### #####',
  '#####         #####',
  '######       ######',
  '########   ########',
  '###################',
]) };
export const PAGE = { big: painted([
  '#############     ',
  '############# #   ',
  '############# ##  ',
  '############# ### ',
  '#############     ',
  '##################',
  '#####  ####  #####',
  '#####  ####  #####',
  '#####  ####  #####',
  '##################',
  '#### ######## ####',
  '####          ####',
  '#######    #######',
  '##################',
]) };

export const centred = (spans, w) => [[' '.repeat(Math.max(0, Math.floor((w - spans.reduce((n, [t]) => n + width(t), 0)) / 2))), ''], ...spans];

const TITLE = 3; // a gap, the name and the line under it

// The largest clock that fits in `h` lines, or null if neither does. The gap is the first thing to go.
export function logoLines(w, h) {
  const art = [big, small].find((a) => a.length + TITLE <= h) ?? (small.length + TITLE - 1 <= h ? small : null);
  return art ? [
    ...art.map((spans) => centred(spans, w)),
    ...(art.length + TITLE <= h ? [[]] : []),
    centred([['minutes', 'bold'], ['_', 'orange']], w),
    centred([['threat model and code review', 'dim']], w),
  ] : null;
}
