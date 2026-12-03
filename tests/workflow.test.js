import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { applyStage } from '../changes/plan.js';
import { openReview } from '../changes/session.js';
import { digest } from '../policy/values.js';
import { change, operators, promises, stage, topologyModel, viableChange } from '../examples/scenario.js';

const at = '2026-12-03T01:00:00.000Z';
const author = 'net-operator';
const auditor = 'security-reviewer';
const recorder = 'field-observer';
const error = code => exception => exception.code === code;

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-policy-'));
  const file = join(dir, 'review.sqlite');
  const topology = topologyModel();
  let api = openReview(file, () => at);
  const config = { topology, contracts: promises, operators };
  const original = api.initialize(config);
  t.after(() => {
    api.close();
    rmSync(dir, { force: true, recursive: true });
  });
  return {
    file, config, original, topology,
    api: () => api,
    restart() {
      api.close();
      api = openReview(file, () => at);
      return api;
    }
  };
}

test('审查角色与预计指纹都正确后才准许观察，跨重启继续同批', t => {
  const fixture = setup(t);
  let api = fixture.api();
  const topology = fixture.topology;
  assert.deepEqual(api.initialize(fixture.config), { ...fixture.original, replayed: true });
  const change = viableChange(topology);
  assert.throws(() => api.register(auditor, change), error('unauthorized_role'));
  const registered = api.register(author, change);
  assert.equal(registered.review.originalPass, true);
  assert.equal(registered.review.allStagesPass, true);
  assert.deepEqual(api.register(author, change), registered);
  assert.throws(() => api.register(author, { ...change, reason: '另一份申请' }), error('duplicate_plan'));
  assert.throws(() => api.approve(author, change.id, registered.review.candidate), error('unauthorized_role'));
  assert.throws(() => api.approve(auditor, change.id, fixture.original.current), error('candidate_mismatch'));
  const approved = api.approve(auditor, change.id, registered.review.candidate);
  assert.equal(approved.status, 'approved');

  const first = applyStage(topology, change.stages[0]);
  const next = applyStage(first, change.stages[1]);
  assert.throws(() => api.observe(recorder, change.id, { step: 2, topology: next }), error('unexpected_step'));
  assert.throws(() => api.observe(auditor, change.id, { step: 1, topology: first }), error('unauthorized_role'));
  const progress = api.observe(recorder, change.id, { step: 1, topology: first });
  assert.equal(progress.cursor, 1);
  assert.equal(api.status().active, change.id);
  api = fixture.restart();
  assert.equal(api.status(change.id).plan.status, 'observing');
  assert.deepEqual(api.observe(recorder, change.id, { step: 1, topology: first }), progress);
  assert.throws(() => api.observe(recorder, change.id, { step: 1, topology: topology }), error('observation_conflict'));
  const final = api.observe(recorder, change.id, { step: 2, topology: next });
  assert.equal(final.status, 'completed');
  assert.equal(api.status().current, digest(next));
  assert.equal(api.status().active, null);
  assert.equal(api.inspect().report.pass, true);
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('末阶段安全也不能批准中途断流的计划', t => {
  const f = setup(t);
  const api = f.api();
  const baseline = f.topology;
  const originalRules = baseline.devices.find(item => item.id === 'radio').rules;
  const request = change(baseline, 'unsafe', [
    stage('temporary-interruption', [{ kind: 'replace-rules', target: 'radio', value: [] }]),
    stage('later-restoration', [{ kind: 'replace-rules', target: 'radio', value: originalRules }])
  ]);
  const option = api.register(author, request);
  assert.equal(option.review.finalPass, true);
  assert.equal(option.review.allStagesPass, false);
  assert.throws(() => api.approve(auditor, request.id, option.review.candidate), error('unsafe_stage'));
  assert.equal(api.status().active, null);
  assert.equal(api.status(request.id).plan.status, 'proposed');
  assert.deepEqual(api.history({ limit: 5 }).entries.map(r => r.entry.kind), ['initialized', 'proposed']);
});

test('发现现场配置偏离后冻结推进，恢复需返回最后确认的安全拓扑', t => {
  const f = setup(t);
  const api = f.api();
  const active = viableChange(f.topology);
  const pending = api.register(author, active);
  const competing = api.register(author, viableChange(f.topology, 'still-queued'));
  api.approve(auditor, active.id, pending.review.candidate);
  assert.throws(() => api.approve(auditor, competing.id, competing.review.candidate), error('approval_unavailable'));

  const first = applyStage(f.topology, active.stages[0]);
  const altered = structuredClone(first);
  altered.devices.find(item => item.id === 'core').active = false;
  const partial = api.observe(recorder, active.id, { step: 1, topology: altered });
  assert.equal(partial.status, 'halted');
  assert.equal(api.status().current, f.original.current);
  const preview = api.previewRestoration(active.id);
  assert.equal(preview.canClear, false);
  assert.ok(preview.differences.devices.some(item => item.id === 'core' && item.fields.includes('active')));
  assert.ok(preview.observations.some(item => item.flow?.from === 'car-one'));
  assert.throws(() => api.reconcile(auditor, active.id, { topology: altered, reason: '尚未恢复' }), error('restore_required'));
  assert.throws(() => api.observe(recorder, active.id, { step: 2, topology: first }), error('unexpected_step'));
  const restored = api.reconcile(auditor, active.id, { topology: f.topology, reason: '现场已回到原来状态' });
  assert.equal(restored.status, 'reconciled');
  assert.equal(api.status().active, null);
  assert.equal(api.approve(auditor, competing.id, competing.review.candidate).status, 'approved');
  assert.equal(api.verifyRecords().planCount, 2);
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('写入历史失败会撤回现场确认并允许重交', t => {
  const f = setup(t);
  const api = f.api();
  const request = viableChange(f.topology);
  const preflight = api.register(author, request);
  api.approve(auditor, request.id, preflight.review.candidate);
  const recorded = applyStage(f.topology, request.stages[0]);
  const pipeline = new DatabaseSync(f.file);
  try {
    pipeline.exec(`CREATE TRIGGER stop_events BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'event store paused'); END`);
    assert.throws(() => api.observe(recorder, request.id, { step: 1, topology: recorded }), /event store paused/);
    assert.equal(api.status(request.id).plan.cursor, 0);
    assert.equal(api.status().current, f.original.current);
    assert.throws(() => api.inspect(digest(recorded)), error('missing_snapshot'));
    pipeline.exec('DROP TRIGGER stop_events');
    assert.equal(api.observe(recorder, request.id, { step: 1, topology: recorded }).cursor, 1);
    assert.equal(api.verifyRecords().passed, true);
  } finally {
    pipeline.close();
  }
});

test('兼容计划的预期放行在另批完成后失效', t => {
  const f = setup(t);
  const api = f.api();
  const main = viableChange(f.topology);
  const first = api.register(author, main);
  const competing = api.register(author, viableChange(f.topology, 'parallel-plan'));
  api.approve(auditor, main.id, first.review.candidate);
  const stageOne = applyStage(f.topology, main.stages[0]);
  api.observe(recorder, main.id, { step: 1, topology: stageOne });
  const finalStage = applyStage(stageOne, main.stages[1]);
  api.observe(recorder, main.id, { step: 2, topology: finalStage });
  assert.throws(() => api.approve(auditor, competing.id, competing.review.candidate), error('approval_unavailable'));
  assert.throws(() => api.register(author, viableChange(f.topology, 'late-plan')), error('base_mismatch'));
  assert.equal(api.inspect(f.original.current).report.pass, true);
  assert.equal(api.status().current, digest(finalStage));
});
