import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function fixtureDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-stress-'));
  process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
