import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { digest } from '../policy/values.js';
import { operators, promises, topologyModel } from '../examples/scenario.js';

function call(...args) {
  return spawnSync(process.execPath, ['bin/review.js', ...args], { encoding: 'utf-8' });
}

test('命令区分拓扑证据不符、文件不可读和批次正常登记', t => {
  const dir = mkdtempSync(join(tmpdir(), 'review-interface-'));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  function file(name, value) {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value));
    return path;
  }
  const net = topologyModel();
  const rules = file('rules.json', promises);
  const snapshot = file('net.json', net);
  const healthy = call('check', snapshot, rules);
  assert.equal(healthy.status, 0, healthy.stderr);
  assert.equal(JSON.parse(healthy.stdout).fingerprint, digest(net));
  const current = structuredClone(net);
  current.devices.find(item => item.id === 'core').active = false;
  const unsafe = call('check', file('unsafe.json', current), rules);
  assert.equal(unsafe.status, 2);
  assert.equal(JSON.parse(unsafe.stdout).report.counts.failed, 3);
  const missing = call('check', join(dir, 'gone.json'), rules);
  assert.equal(missing.status, 1);
  assert.equal(JSON.parse(missing.stderr).error, 'ENOENT');

  const path = join(dir, 'state', 'review.sqlite');
  const before = call('status', path);
  assert.equal(before.status, 1);
  const initialized = call('initialize', path, file('init.json', { topology: net, contracts: promises, operators }));
  assert.equal(initialized.status, 0, initialized.stderr);
  assert.equal(JSON.parse(initialized.stdout).current, digest(net));
  const verifier = call('verify', path);
  assert.equal(verifier.status, 0, verifier.stderr);
  assert.equal(JSON.parse(verifier.stdout).through, 1);
  const mistaken = call('verify', path, 'extra');
  assert.equal(mistaken.status, 1);
  assert.equal(JSON.parse(mistaken.stderr.split('\n')[0]).error, 'arguments');
});
