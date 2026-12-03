import { contractFlows, contracts } from '../policy/contracts.js';
import { normalizeTopology } from '../policy/topology.js';
import { closureDocument, closureReport } from '../policy/closures.js';
import { array, checkHash, date, description, digest, id, indexed, must, number, object, options, ordered } from '../policy/values.js';
import { review } from '../verification/review.js';
import { compareObservations } from '../verification/observations.js';
import { evaluateReport, preflightClosure, residue } from '../verification/closure.js';
import { verifyHistory } from './verification.js';
import { restorationReport } from './recovery.js';
import { append, ledger } from './history.js';
import { applyStage, inspectPlan, normalizePlan } from './plan.js';
import { database, fetchClosure, fetchPlan, insertClosure, insertPlan, patchWorkspace,
  snapshot, updateClosure, updatePlan, workspace } from './store.js';

function member(raw) {
  object(raw, ['id', 'role']);
  return { id: id(raw.id), role: options(raw.role, ['network', 'safety', 'observer']) };
}

function role(instance, actor, expected) {
  const handle = id(actor);
  const found = instance.operators.find(item => item.id === handle);
  must(found?.role === expected, 'unauthorized_role', '操作者未登记该职责');
  return handle;
}

function record(db, fingerprint, net) {
  db.execute('INSERT OR IGNORE INTO snapshots (fingerprint,document) VALUES (?,?)',
    fingerprint, JSON.stringify(net));
}

function loadSnapshot(db, key) {
  const found = snapshot(db, key);
  must(digest(found) === key, 'snapshot_integrity', '快照与登记指纹不符');
  return found;
}

function needPlan(db, name) {
  const plan = fetchPlan(db, id(name));
  must(plan, 'unknown_plan', '没有该变更');
  return plan;
}

function needClosure(db, name) {
  const closure = fetchClosure(db, id(name));
  must(closure, 'unknown_closure', '没有该收口登记');
  return closure;
}

function publicPlan(plan) {
  return { id: plan.document.id, requested: plan.document, review: plan.preflight, ...plan.progress };
}

function publicClosure(closure) {
  return { id: closure.document.id, requested: closure.document, review: closure.preflight,
    ...closure.progress };
}

export function openReview(file, clock = () => new Date().toISOString()) {
  const db = database(file);
  function time() {
    const at = clock();
    date(at);
    return at;
  }
  function writeEvent(kind, detail) {
    return append(db, { kind, at: time(), ...detail });
  }
  return {
    initialize(raw) {
      object(raw, ['topology', 'contracts', 'operators']);
      const net = normalizeTopology(raw.topology);
      const promised = contracts(raw.contracts);
      const operators = ordered(array(raw.operators, 100, member, 3));
      indexed(operators);
      must(['network', 'safety', 'observer'].every(name => operators.some(op => op.role === name)),
        'missing_operator_role', '变更、审查和观察需要各自登记');
      const current = digest(net);
      const identity = digest({ current, promised, operators });
      const preflight = review(net, promised);
      must(preflight.pass, 'unsafe_baseline', '初始基线没有满足通信和隔离承诺');
      return db.write(() => {
        const row = db.first('SELECT identity FROM workspace WHERE singleton=1');
        if (row) {
          must(row.identity === identity, 'already_initialized', '该记录库已绑定其他基线');
          return { current: workspace(db).current, replayed: true };
        }
        const state = { current, active: null, closing: null, promised, operators };
        db.execute('INSERT INTO workspace VALUES (1,?,?)', identity, JSON.stringify(state));
        record(db, current, net);
        writeEvent('initialized', { fingerprint: current, obligations: digest(promised) });
        return { current, replayed: false };
      });
    },
    register(operator, input) {
      const document = normalizePlan(input);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const found = fetchPlan(db, document.id);
        if (found) {
          must(digest(found.document) === digest(document) && found.progress.author === actor,
            'duplicate_plan', '该变更编号已用于其他方案');
          return publicPlan(found);
        }
        must(instance.current === document.base, 'base_mismatch', '变更引用了过期基线');
        const net = loadSnapshot(db, instance.current);
        const preflight = inspectPlan(net, instance.promised, document);
        const progress = { author: actor, status: 'proposed', approver: null, cursor: 0, observations: [] };
        insertPlan(db, { document, preflight, progress });
        writeEvent('proposed', { plan: document.id, actor, base: document.base, digest: digest(document) });
        return publicPlan({ document, preflight, progress });
      });
    },
    approve(operator, name, finalHash) {
      const fingerprint = checkHash(finalHash);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        must(fingerprint === preflight.candidate, 'candidate_mismatch', '审查对象并非本阶段方案');
        if (progress.approver === actor) {
          return publicPlan(plan);
        }
        must(progress.status === 'proposed' && !instance.active && document.base === instance.current,
          'approval_unavailable', '基线已变化、有其他在途方案或此方案已办理');
        must(preflight.allStagesPass, 'unsafe_stage', '有中间阶段不满足通信或隔离承诺');
        progress.approver = actor;
        progress.status = 'approved';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: document.id });
        writeEvent('approved', { plan: document.id, actor, fingerprint });
        return publicPlan(plan);
      });
    },
    observe(operator, name, input) {
      object(input, ['step', 'topology']);
      const observed = normalizeTopology(input.topology);
      const hash = digest(observed);
      const step = number(input.step, 1, 24);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        const prior = progress.observations.find(item => item.step === step);
        if (prior) {
          must(prior.hash === hash && prior.actor === actor, 'observation_conflict', '该阶段已有不同观察');
          return publicPlan(plan);
        }
        must(instance.active === name && ['approved', 'observing'].includes(progress.status)
          && step === progress.cursor + 1 && step <= document.stages.length,
        'unexpected_step', '当前不能登记此阶段');
        const expected = preflight.stages[step - 1];
        const predicted = applyStage(loadSnapshot(db, instance.current), document.stages[step - 1]);
        must(digest(predicted) === expected.after && expected.before === instance.current,
          'stage_integrity', '当前阶段的预计拓扑与审批证据不一致');
        const report = review(observed, instance.promised);
        const accepted = report.pass && hash === expected.after;
        progress.observations.push({ step, hash, actor, expected: expected.after, accepted,
          failures: report.findings.filter(item => !item.pass) });
        record(db, hash, observed);
        if (!accepted) {
          progress.status = 'halted';
        } else {
          progress.cursor = step;
          progress.status = step === document.stages.length ? 'completed' : 'observing';
          patchWorkspace(db, instance, { current: hash, active: progress.status === 'completed' ? null : name });
        }
        updatePlan(db, plan);
        writeEvent(accepted ? 'observed' : 'halted', { plan: name, step, actor, expected: expected.after, actual: hash });
        return publicPlan(plan);
      });
    },
    reconcile(operator, name, input) {
      object(input, ['topology', 'reason']);
      const observed = normalizeTopology(input.topology);
      const descriptionText = description(input.reason);
      const fingerprint = digest(observed);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '只有暂停中的当前变更可以恢复基线');
        must(instance.current === fingerprint, 'restore_required', '现场观察尚未回到最后认可的基线');
        const report = review(observed, instance.promised);
        must(report.pass, 'unsafe_restoration', '恢复后的拓扑没有满足安全承诺');
        plan.progress.status = 'reconciled';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: null });
        writeEvent('reconciled', { plan: name, actor, fingerprint, reason: descriptionText });
        return publicPlan(plan);
      });
    },
    closeAccess(operator, input) {
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const document = closureDocument(input);
        must(document.base === instance.current, 'base_mismatch', '收口引用了过期基线');
        must(!instance.closing, 'closure_unavailable', '已有未经最终核对的收口');
        const existing = fetchClosure(db, document.id);
        if (existing) {
          must(digest(existing.document) === digest(document) && existing.progress.author === actor,
            'duplicate_closure', '该收口编号已用于其他登记');
          return publicClosure(existing);
        }
        const table = preflightClosure(loadSnapshot(db, instance.current), instance.promised, document);
        must(table.pass, 'unsafe_closure', '收口预检未满足：保留会话或新建拒绝不成立');
        const progress = { author: actor, status: 'active', cursor: 0, reports: [], cleared: null };
        insertClosure(db, { document, preflight: table, progress });
        patchWorkspace(db, instance, { closing: document.id });
        writeEvent('closed-access', { closure: document.id, actor, gate: document.gate,
          deadline: document.deadline, digest: digest(document), retained: table.counts.retained });
        return publicClosure({ document, preflight: table, progress });
      });
    },
    observeConnections(name, input) {
      const report = closureReport(input);
      return db.write(() => {
        const instance = workspace(db);
        const closure = needClosure(db, name);
        const { progress, preflight, document } = closure;
        const checkpoint = digest({ report, preflight: digest(preflight) });
        const prior = progress.reports.find(item => item.checkpoint === checkpoint);
        if (prior) {
          return publicClosure(closure);
        }
        must(instance.closing === name && progress.status === 'active',
          'unexpected_closure_observation', '当前没有可核对的收口');
        must(report.snapshot === instance.current, 'observation_snapshot_mismatch',
          '观察不是针对当前认可的拓扑');
        const evaluated = evaluateReport(loadSnapshot(db, instance.current), instance.promised,
          document, preflight, report);
        const entry = {
          checkpoint,
          report,
          snapshot: report.snapshot,
          from: report.from,
          until: report.until,
          pass: evaluated.pass,
          counts: evaluated.counts,
          retained: evaluated.retained,
          released: evaluated.released,
          rejected: evaluated.rejected,
          problems: evaluated.problems
        };
        progress.reports.push(entry);
        if (!evaluated.pass) {
          progress.status = 'halted';
        } else {
          progress.cursor = progress.reports.length;
          const closed = date(report.until) > document.deadlineMillis;
          progress.status = closed ? 'closed' : 'active';
        }
        updateClosure(db, closure);
        writeEvent(evaluated.pass ? 'connection-report' : 'connection-halt',
          { closure: name, report: checkpoint, pass: evaluated.pass, until: report.until });
        return publicClosure(closure);
      });
    },
    approveClosure(operator, name, finalHash) {
      const fingerprint = checkHash(finalHash);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const closure = needClosure(db, name);
        const { progress, preflight, document } = closure;
        must(progress.author !== actor, 'separate_review', '收口登记与核对需要不同职责');
        must(fingerprint === digest({ preflight: digest(preflight), document: digest(document),
          reports: progress.reports.map(row => row.checkpoint) }),
          'candidate_mismatch', '核对对象并非本轮收口记录');
        if (progress.cleared?.actor === actor) {
          return publicClosure(closure);
        }
        must(instance.closing === name && progress.status === 'closed' && progress.cursor > 0,
          'approval_unavailable', '收口尚未到截止时间或没有观察');
        const residueCheck = residue(document, progress.reports.at(-1).report);
        must(residueCheck.pass, 'closure_residue', '截止后仍有未清退的现场状态');
        const cleared = { actor, at: time(), residue: residueCheck };
        progress.cleared = cleared;
        progress.status = 'cleared';
        updateClosure(db, closure);
        patchWorkspace(db, instance, { closing: null });
        writeEvent('closure-cleared', { closure: name, actor, fingerprint,
          deadline: document.deadline, residue: residueCheck.pass });
        return publicClosure(closure);
      });
    },
    status(name) {
      return db.read(() => {
        const instance = workspace(db);
        return { current: instance.current, active: instance.active,
          closing: instance.closing ?? null,
          plan: name === undefined ? null : publicPlan(needPlan(db, name)) };
      });
    },
    closureStatus(name) {
      return db.read(() => {
        const instance = workspace(db);
        return { current: instance.current, closing: instance.closing ?? null,
          closure: name === undefined ? null : publicClosure(needClosure(db, name)) };
      });
    },
    inspect(name) {
      return db.read(() => {
        const instance = workspace(db);
        const key = name === undefined ? instance.current : checkHash(name);
        return { fingerprint: key, report: review(loadSnapshot(db, key), instance.promised) };
      });
    },
    previewRestoration(name) {
      return db.read(() => {
        const instance = workspace(db);
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '没有可核对的暂停方案');
        const observed = plan.progress.observations.at(-1);
        return restorationReport(loadSnapshot(db, instance.current), loadSnapshot(db, observed.hash), instance.promised);
      });
    },
    compareEvidence(raw) {
      return db.read(() => {
        const instance = workspace(db);
        object(raw, ['snapshot', 'from', 'until', 'observations']);
        const fingerprint = checkHash(raw.snapshot);
        return compareObservations(loadSnapshot(db, fingerprint), instance.promised, raw);
      });
    },
    verifyRecords(maximum) {
      return db.read(() => verifyHistory(db, maximum));
    },
    history(cursor) {
      return db.read(() => ledger(db, cursor));
    },
    close() {
      db.close();
    }
  };
}
