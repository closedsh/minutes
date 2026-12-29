// Tells whether a file has changed since it was last looked at.
import { createHash } from 'node:crypto';

export const hashOf = (lines) => createHash('sha256').update(lines.join('\n')).digest('hex');
