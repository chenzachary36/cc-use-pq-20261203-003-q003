import { digest } from '../policy/values.js';
import { fetchPlan } from './store.js';

function sameOperator(state, actor, permission) {
  return state.operators.some(op => op.id === actor && op.role === permission);
}

export function checkProjections(db, events, state) {
  const plans = new Map();
  const issues = [];
  let active = null;
  let known = null;
  for (const row of events) {
    const event = row.entry;
    const invalid = code => issues.push({ sequence: row.sequence, code, plan: event.plan ?? null });
    if (event.kind === 'initialized') {
      known = event.fingerprint;
      if (state.identity !== digest({ current: known, promised: state.promised, operators: state.operators })) {
        invalid('operator_binding_changed');
      }
      continue;
    }
    if (event.kind === 'proposed') {
      if (!sameOperator(state, event.actor, 'network') || known !== event.base || plans.has(event.plan)) {
        invalid('proposal_authorization');
      }
      plans.set(event.plan, { author: event.actor, approver: null, cursor: 0,
        status: 'proposed', observed: new Map(), base: event.base, event: row.sequence });
      continue;
    }

    const plan = plans.get(event.plan);
    if (!plan) {
      invalid('unknown_projection');
      continue;
    }
    if (event.kind === 'approved') {
      const stored = fetchPlan(db, event.plan);
      if (active || plan.base !== known || plan.status !== 'proposed'
          || !sameOperator(state, event.actor, 'safety')
          || !stored?.preflight.allStagesPass || stored.preflight.candidate !== event.fingerprint) {
        invalid('approval_authorization');
      }
      plan.status = 'approved';
      plan.approver = event.actor;
      active = event.plan;
      continue;
    }
    if (event.kind === 'observed' || event.kind === 'halted') {
      if (active !== event.plan || !['approved', 'observing'].includes(plan.status)
          || event.step !== plan.cursor + 1 || !sameOperator(state, event.actor, 'observer')) {
        invalid('observation_authorization');
      }
      const accepted = event.kind === 'observed';
      plan.observed.set(event.step, { actor: event.actor, expected: event.expected, hash: event.actual, accepted });
      if (!accepted) {
        plan.status = 'halted';
        continue;
      }
      plan.cursor = event.step;
      known = event.actual;
      const stored = fetchPlan(db, event.plan);
      if (stored?.document.stages.length === event.step) {
        plan.status = 'completed';
        active = null;
      } else {
        plan.status = 'observing';
      }
      continue;
    }
    if (event.kind === 'reconciled') {
      if (active !== event.plan || plan.status !== 'halted' || event.fingerprint !== known
          || !sameOperator(state, event.actor, 'safety')) {
        invalid('restoration_authorization');
      }
      plan.status = 'reconciled';
      active = null;
    }
  }

  for (const [key, expected] of plans) {
    const actual = fetchPlan(db, key)?.progress;
    const error = code => issues.push({ sequence: expected.event, plan: key, code });
    if (!actual || actual.author !== expected.author || actual.approver !== expected.approver
        || actual.cursor !== expected.cursor || actual.status !== expected.status) {
      error('plan_progress_changed');
      continue;
    }
    if (actual.observations.length !== expected.observed.size) {
      error('plan_observations_changed');
      continue;
    }
    for (const observed of actual.observations) {
      const { step, failures, ...fact } = observed;
      const saved = expected.observed.get(step);
      if (!saved || digest(fact) !== digest(saved)) {
        error('plan_observations_changed');
        break;
      }
    }
  }
  return issues;
}
