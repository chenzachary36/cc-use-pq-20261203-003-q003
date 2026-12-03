import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { applyStage } from '../changes/plan.js';
import { operators, promises, topologyModel, viableChange } from './scenario.js';

const folder = mkdtempSync(join(tmpdir(), 'transfer-review-example-'));
function command(...args) {
  const out = execFileSync(process.execPath, ['bin/review.js', ...args], { encoding: 'utf-8' });
  return JSON.parse(out);
}

function local(name, value) {
  const file = join(folder, name);
  writeFileSync(file, JSON.stringify(value), { mode: 0o600 });
  return file;
}

try {
  const net = topologyModel();
  const db = join(folder, 'workspace.sqlite');
  const work = local('workspace.json', { topology: net, contracts: promises, operators });
  const first = command('initialize', db, work);
  const proposal = viableChange(net);
  const registered = command('register', db, 'net-operator', local('plan.json', proposal));
  assert.equal(registered.review.allStagesPass, true);
  command('approve', db, 'security-reviewer', proposal.id, registered.review.candidate);
  let topology = net;
  for (const [index, stage] of proposal.stages.entries()) {
    topology = applyStage(topology, stage);
    command('observe', db, 'field-observer', proposal.id, local('observed.json', { step: index + 1, topology }));
  }
  const current = command('status', db, proposal.id);
  assert.equal(current.plan.status, 'completed');
  assert.notEqual(current.current, first.current);
  const inspected = command('inspect', db);
  assert.equal(inspected.report.pass, true);
  assert.equal(inspected.report.counts.checked, 4);
  const verified = command('verify', db);
  assert.equal(verified.passed, true);
  assert.equal(verified.through, 5);
  console.log(JSON.stringify({ approved: current.plan.id, stages: current.plan.cursor,
    protectedFlows: inspected.report.counts.checked, ledgerEvents: verified.through }, null, 2));
} finally {
  rmSync(folder, { recursive: true, force: true });
}
