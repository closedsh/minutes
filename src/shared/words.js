// A number with its word: "1 file", "3 files". `many` is the word for more than one, if "s" is not enough.
export const counted = (n, word, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;
