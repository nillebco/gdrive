import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { savedTokenServer } from '../main.js';

test('savedTokenServer reads the server saved in the token file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gdrive-'));
  const tokenPath = path.join(dir, 'token.json');
  fs.writeFileSync(tokenPath, JSON.stringify({ token: 't', token_server: 'https://connect.example.com' }));
  assert.equal(savedTokenServer(tokenPath), 'https://connect.example.com');
});

test('savedTokenServer is null without a saved server or token file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gdrive-'));
  const tokenPath = path.join(dir, 'token.json');
  assert.equal(savedTokenServer(tokenPath), null);
  fs.writeFileSync(tokenPath, JSON.stringify({ token: 't' }));
  assert.equal(savedTokenServer(tokenPath), null);
});
