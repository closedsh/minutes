// Drawings made of pixels, two to a character cell (▀ ▄ █), so circles come out round. A drawing is a list of rows
// in which one letter is one pixel and "." is empty. No files or terminal here.

// Each colour as it should be, and the nearest of the 256 colours. Many terminals make those 256 from your theme,
// so orange may be anything there. That is why the exact colour is used where the terminal can show one.
export const INKS = {
  o: ['255;138;28', 208], l: ['255;180;84', 215], h: ['255;217;160', 223], s: ['217;98;12', 166], d: ['156;66;11', 130], // orange, then lit, shining, in shade, dark
  c: ['255;241;216', 230], e: ['241;211;166', 223], // the dial, and its edge
  k: ['51;25;12', 234], w: ['255;255;255', 231], b: ['255;173;133', 216], r: ['229;83;61', 167], // eyes and mouth, the light in the eyes, cheeks, tongue
  W: ['255;255;255', 231], // a white line on orange
  t: ['28;196;196', 44], T: ['12;143;147', 30], // the lens
  q: ['95;175;255', 75], Q: ['58;127;200', 68], // the colour of low risk
  m: ['195;202;214', 252], n: ['138;147;166', 103], // steel
};
// Left empty while colours are off, so that the face, the lens, the edge of the dial and the check mark still show.
const HOLES = 'krtTeW';

// Two rows of pixels make one line of text. The style of a span says which pixels it has: "px", the upper, the lower.
export const fold = (rows) => Array.from({ length: rows.length / 2 }, (_, line) => {
  const spans = [];
  [...rows[line * 2]].forEach((upper, x) => {
    const lower = rows[line * 2 + 1][x];
    const char = upper === '.' && lower === '.' ? ' ' : upper === lower ? '█' : upper === '.' ? '▄' : '▀';
    const style = char === ' ' ? '' : `px ${upper}${lower}`;
    if (spans.at(-1)?.[1] === style) spans.at(-1)[0] += char;
    else spans.push([char, style]);
  });
  return spans;
});

// The text of such a span as the terminal needs it.
export function paintPixels(text, style, color, exact) {
  const [upper, lower] = style.slice(3);
  if (!color) {
    const [above, below] = [upper, lower].map((ink) => ink !== '.' && !HOLES.includes(ink));
    return text.replace(/[▀▄█]/g, above && below ? '█' : above ? '▀' : below ? '▄' : ' ');
  }
  const code = (layer, ink) => (exact ? `${layer};2;${INKS[ink][0]}` : `${layer};5;${INKS[ink][1]}`);
  // A full cell has the colour behind it too: in some fonts █ leaves a thin line open.
  const codes = upper === '.' ? code(38, lower) : lower === '.' ? code(38, upper) : `${code(38, upper)};${code(48, lower)}`;
  return `\x1b[${codes}m${text}\x1b[0m`;
}
