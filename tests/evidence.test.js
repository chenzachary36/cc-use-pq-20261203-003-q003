import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openReview } from '../changes/session.js';
import { contracts } from '../policy/contracts.js';
import { digest } from '../policy/values.js';
import { inventory, matchInventory } from '../verification/coverage.js';
import { compareObservations } from '../verification/observations.js';
import { operators, promises, topologyModel, viableChange } from '../examples/scenario.js';

const clock = '2026-12-03T01:00:00.000Z';
const time = { from: '2026-12-03T00:00:00.000Z', until: '2026-12-03T02:00:00.000Z' };

function item(id, from, to, signal, options = {}) {
  return { id, from, to, port: 443, protocol: 'tcp', signal, observedAt: clock, ...options };
}

test('没有响应不是隔离证据，只有正确边界确证的阻断才与预测一致', () => {
  const net = topologyModel();
  const input = { snapshot: digest(net), ...time, observations: [
    item('actual', 'car-one', 'dispatch', 'delivered'),
    item('timeout', 'booking', 'handover', 'no-response'),
    item('diverged', 'booking', 'handover', 'blocked', { device: 'core' }),
    item('seen-denied', 'booking', 'handover', 'blocked', { device: 'radio' }),
    item('unknown', 'car-one', 'handover', 'delivered')
  ] };
  const inspected = compareObservations(net, promises, input);
  assert.deepEqual(inspected.results.map(entry => entry.status),
    ['confirmed', 'inconclusive', 'drift', 'confirmed', 'outside_contract']);
  assert.deepEqual(inspected.missing.sort(), ['car-two/dispatch/tcp/443', 'dispatch/handover/tcp/443']);
  assert.equal(inspected.results[2].evidence[0].at, 'radio');
  assert.equal(inspected.results[3].evidence[0].contract, 'public-separated');
  assert.throws(() => compareObservations(net, promises, { ...input, snapshot: 'a'.repeat(64) }),
    error => error.code === 'observation_snapshot_mismatch');
  const outside = { ...input, until: '2026-12-03T00:30:00.000Z' };
  assert.throws(() => compareObservations(net, promises, outside), error => error.code === 'observation_outside_window');
  const unsourced = { ...input, observations: [item('missing', 'booking', 'handover', 'blocked')] };
  assert.throws(() => compareObservations(net, promises, unsourced), error => error.code === 'incomplete_observation');
});

test('声明清单的多端口展开报告漏覆盖及与隔离相冲突的用途', () => {
  function service(id, source, destination, ports) {
    return { id, source, destination, ports, protocol: 'tcp', owner: 'transport-team', purpose: '合成登记服务' };
  }
  const net = topologyModel();
  const rows = [
    service('dispatch-a', 'car-one', 'dispatch', [8443, 443]),
    service('dispatch-b', 'car-two', 'dispatch', [443]),
    service('portal-clinical', 'booking', 'handover', [443]),
    service('typo', 'unregistered', 'handover', [443])
  ];
  const result = matchInventory(net, contracts(promises), inventory(rows));
  assert.equal(result.passed, false);
  assert.deepEqual(result.results.map(row => row.classification),
    ['declared', 'uncovered', 'declared', 'contradicted', 'unknown_endpoint']);
  assert.deepEqual(result.missing, [
    { from: 'dispatch', to: 'handover', protocol: 'tcp', port: 443, contracts: ['dispatch-to-clinic'] }
  ]);
  assert.throws(() => inventory([service('one', 'car-one', 'dispatch', [443, 443])]),
    error => error.code === 'duplicate_port');
});

test('分页锚点与全账核对能定位生效记录、计划和陈旧状态漂移', t => {
  const dir = mkdtempSync(join(tmpdir(), 'policy-evidence-'));
  const file = join(dir, 'history.sqlite');
  const api = openReview(file, () => clock);
  t.after(() => {
    api.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const topology = topologyModel();
  api.initialize({ topology, contracts: promises, operators });
  const input = viableChange(topology);
  const registration = api.register('net-operator', input);
  api.approve('security-reviewer', input.id, registration.review.candidate);
  assert.deepEqual(api.verifyRecords().issues, []);
  const first = api.history({ limit: 1 });
  const second = api.history({ ...first.next, limit: 1 });
  assert.equal(first.checkpoint.after, 1);
  assert.equal(second.entries[0].entry.kind, 'proposed');
  assert.equal(second.entries[0].previous, first.checkpoint.anchor);
  assert.throws(() => api.history({ ...first.next, anchor: '9'.repeat(64) }),
    error => error.code === 'event_anchor_mismatch');
  assert.throws(() => api.verifyRecords(2), error => error.code === 'verification_limit');

  const store = new DatabaseSync(file);
  try {
    store.prepare("UPDATE plans SET progress=json_set(progress, '$.status','completed') WHERE id=?").run(input.id);
    assert.ok(api.verifyRecords().issues.some(issue => issue.code === 'plan_progress_changed'));
    store.prepare("UPDATE events SET body=json_set(body,'$.actor','net-operator') WHERE sequence=3").run();
    const altered = api.verifyRecords();
    assert.equal(altered.passed, false);
    assert.ok(altered.issues.some(issue => issue.code === 'event_integrity'));
    assert.ok(altered.issues.some(issue => issue.code === 'approval_authorization'));
  } finally {
    store.close();
  }
});

test('从已留存配置核验观察，无需信任提交人所选的当前配置', t => {
  const dir = mkdtempSync(join(tmpdir(), 'policy-snapshot-'));
  const api = openReview(join(dir, 'review.sqlite'), () => clock);
  t.after(() => {
    api.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const topology = topologyModel();
  const init = api.initialize({ topology, contracts: promises, operators });
  const observations = { snapshot: init.current, ...time, observations: [
    item('contact', 'car-one', 'dispatch', 'delivered')
  ] };
  const finds = api.compareEvidence(observations);
  assert.equal(finds.snapshot, init.current);
  assert.equal(finds.results[0].status, 'confirmed');
  assert.throws(() => api.compareEvidence({ ...observations, snapshot: 'a'.repeat(64) }),
    error => error.code === 'missing_snapshot');
});
