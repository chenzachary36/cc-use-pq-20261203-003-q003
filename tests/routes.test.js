import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectPlan } from '../changes/plan.js';
import { compare, review } from '../verification/review.js';
import { change, promises, replace, stage, topologyModel, traffic } from '../examples/scenario.js';

function device(net, name) {
  return net.devices.find(item => item.id === name);
}

function car(result) {
  return result.findings.find(item => item.flow?.from === 'car-one');
}

test('返回方向转经别的节点时不能借用原路径的许可', () => {
  const original = topologyModel();
  const base = review(original, promises);
  assert.equal(base.pass, true);
  assert.equal(car(base).reverse.trace[0].mechanism, 'session-return');
  const newNet = structuredClone(original);
  device(newNet, 'core').routes.find(item => item.network === '10.40.1.0/24').via = 'relay';
  const changed = review(newNet, promises);
  assert.equal(changed.pass, false);
  const finding = car(changed);
  assert.equal(finding.outcome, 'return_failed');
  assert.equal(finding.forward.result, 'delivered');
  assert.equal(finding.reverse.at, 'relay');
  assert.equal(finding.reverse.trace.at(-1).mechanism, 'default');
  assert.equal(changed.summary.responsibleBoundaries[0].device, 'relay');
  assert.ok(changed.summary.responsibleBoundaries[0].findings.every(item => item.direction === 'return'));
  assert.equal(compare(base, changed).filter(item => item.change === 'changed').length, 2);
});

test('用更具体路由而非较低 metric 选择下一跳，等价分歧保守报告', () => {
  const net = topologyModel();
  const original = device(net, 'radio');
  original.routes.push({ network: '10.40.3.0/24', via: 'relay', metric: 200 });
  const returnRelay = device(net, 'core').routes.find(item => item.network === '10.40.1.0/24');
  returnRelay.via = 'relay';
  const first = car(review(net, promises));
  assert.equal(first.pass, true);
  assert.equal(first.forward.trace[0].next, 'relay');
  assert.equal(first.forward.trace[0].network, '10.40.3.0/24');
  assert.equal(first.reverse.trace[1].mechanism, 'session-return');
  original.routes.push({ network: '10.40.3.0/24', via: 'core', metric: 200 });
  const tied = car(review(net, promises));
  assert.equal(tied.outcome, 'forward_failed');
  assert.equal(tied.forward.result, 'route_ambiguous');
  assert.equal(tied.forward.at, 'radio');
});

test('路由环或失联不足以证明隔离策略', () => {
  const net = topologyModel();
  const allow = [traffic('public-test', 'public', 'clinic')];
  for (const item of net.devices) item.rules.unshift(...allow);
  device(net, 'core').routes.find(item => item.network === '10.40.4.0/24').via = 'radio';
  const loop = review(net, promises).findings.find(item => item.kind === 'isolated');
  assert.equal(loop.outcome, 'isolation_unproven');
  assert.equal(loop.forward.result, 'route_loop');
  assert.equal(loop.forward.at, 'radio');
  device(net, 'radio').active = false;
  const offline = review(net, promises).findings.find(item => item.kind === 'isolated');
  assert.equal(offline.outcome, 'isolation_unproven');
  assert.equal(offline.forward.result, 'device_unavailable');
});

test('阶段审核按合并后的快照检查，但保留每一阶段的不安全结果', () => {
  const base = topologyModel();
  const old = device(base, 'radio').rules;
  const loss = old.filter(rule => rule.id !== 'vehicle-dispatch');
  const plan = change(base, 'interrupted', [
    stage('broken', [{ kind: 'replace-rules', target: 'radio', value: loss }]),
    stage('fixed', [{ kind: 'replace-rules', target: 'radio', value: old }])
  ]);
  const report = inspectPlan(base, promises, plan);
  assert.equal(report.originalPass, true);
  assert.equal(report.finalPass, true);
  assert.equal(report.allStagesPass, false);
  assert.equal(report.stages[0].findings.length, 2);
  assert.deepEqual(report.stages[1].findings, []);
});

test('分区内迁出一个端点也不能静默缩小审批覆盖', () => {
  const base = topologyModel();
  const plan = change(base, 'move-car', [
    stage('remove-from-scope', [{ kind: 'move-endpoint', target: 'car-two',
      value: { zone: 'public', address: '10.40.2.22' } }])
  ]);
  const report = inspectPlan(base, promises, plan);
  assert.equal(report.allStagesPass, false);
  assert.equal(report.stages[0].findings.length, 1);
  assert.equal(report.stages[0].findings[0].outcome, 'coverage_lost');
  assert.equal(report.stages[0].findings[0].flow.from, 'car-two');
});

test('开放路径与默认阻断拥有不同结果，冲突承诺停止预检', () => {
  const clean = topologyModel();
  const allow = traffic('local-public-observation', 'public', 'clinic');
  let exposed = clean;
  for (const target of ['radio', 'core', 'clinical-edge']) {
    exposed = replace(exposed, target, [allow, ...device(exposed, target).rules]);
  }
  const outcome = review(exposed, promises).findings.find(item => item.kind === 'isolated');
  assert.equal(outcome.outcome, 'overexposed');
  assert.equal(outcome.forward.at, 'clinical-edge');
  const dueling = [...promises, { ...promises[2], id: 'wrong-scope', kind: 'required' }];
  assert.throws(() => review(exposed, dueling), error => error.code === 'conflicting_expectations');
});

test('UDP 承诺仅需前向，TCP 规则不自动适用同一端口', () => {
  const net = topologyModel();
  const before = promises.map(item => item.id === 'dispatch-to-clinic' ? { ...item, protocol: 'udp' } : item);
  const failure = review(net, before).findings.find(item => item.contract === 'dispatch-to-clinic');
  assert.equal(failure.outcome, 'forward_failed');
  const definition = traffic('udp-handover', 'operator', 'clinic', { protocol: 'udp', track: false });
  const one = replace(net, 'core', [definition, ...device(net, 'core').rules]);
  const two = replace(one, 'clinical-edge', [definition, ...device(one, 'clinical-edge').rules]);
  const successes = review(two, before);
  const item = successes.findings.find(item => item.contract === 'dispatch-to-clinic');
  assert.equal(successes.pass, true);
  assert.equal(item.forward.result, 'delivered');
  assert.equal(item.reverse, null);
});
