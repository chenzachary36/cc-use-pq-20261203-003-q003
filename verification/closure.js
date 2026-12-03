import { contractFlows } from '../policy/contracts.js';
import { sessionKey } from '../policy/closures.js';
import { date, must } from '../policy/values.js';
import { evaluateEstablished, evaluateFlow } from './path.js';

function split(item) {
  return { session: item.id, from: item.client, to: item.server, port: item.port, state: item.state };
}

function endpointFor(net, name) {
  const endpoint = net.endpoints.get(name);
  must(endpoint, 'unknown_session_endpoint', '会话引用了未登记的终端');
  return endpoint;
}

function crossesGate(result, device) {
  return (result.forward?.trace ?? []).some(hop => hop.device === device);
}

/**
 * Finds unregistered connections that would still reach the closing
 * device/port and checks they are refused once the gate stops admitting new
 * sessions. Registered sessions are excluded here; they are evaluated as
 * established connections instead.
 */
function gateAttempts(net, promised, closure) {
  const flows = contractFlows(net, promised);
  const registered = new Set(closure.sessions.map(sessionKey));
  const attempts = [];
  for (const [key, entry] of flows) {
    if (entry.clause.kind !== 'required' || entry.flow.protocol !== 'tcp'
        || entry.flow.port !== closure.gate.port || registered.has(key)) {
      continue;
    }
    const normal = evaluateFlow(net, entry.flow, entry.clause);
    if (!crossesGate(normal, closure.gate.device)) {
      continue;
    }
    const close = evaluateFlow(net, entry.flow, entry.clause, closure.gate);
    attempts.push({
      from: entry.flow.source.id,
      to: entry.flow.destination.id,
      port: entry.flow.port,
      contract: entry.clause.id,
      close: close.forward
    });
  }
  return { attempts, open: attempts.filter(item => item.close.result !== 'blocked') };
}

/**
 * Validates one closure registration: the gate device and port exist, every
 * session was established before the effective time on that same port, and
 * each retained session can still complete through the new boundary without
 * borrowing another boundary's grant. Fresh attempts by the same endpoints on
 * the same port must already be refused by the gate overlay.
 */
export function preflightClosure(net, promised, closure) {
  const flows = contractFlows(net, promised);
  const sessions = [];
  const untracked = [];
  const failed = [];
  for (const item of closure.sessions) {
    endpointFor(net, item.client);
    endpointFor(net, item.server);
    const claim = flows.get(sessionKey(item));
    if (!claim) {
      untracked.push(split(item));
      continue;
    }
    const permit = evaluateEstablished(net, claim.flow, claim.clause, closure.gate.device);
    const row = {
      ...split(item),
      establishedAt: item.establishedAt,
      lastSeen: item.lastSeen,
      note: item.note,
      decision: item.state === 'stopped' ? 'release' : 'retain',
      permit: { contract: claim.clause.id, ...permit }
    };
    sessions.push(row);
    if (item.state === 'stopped') {
      continue;
    }
    if (!permit.pass) {
      failed.push({ ...split(item), outcome: permit.outcome });
    } else if (!permit.gateCrossed) {
      failed.push({ ...split(item), outcome: 'gate_not_on_path' });
    }
  }
  const gate = gateAttempts(net, promised, closure);
  return {
    closure: closure.id,
    at: closure.effectiveAt,
    base: closure.base,
    deadline: closure.deadline,
    gate: { device: closure.gate.device, port: closure.gate.port, admission: 'closed' },
    pass: untracked.length === 0 && failed.length === 0 && gate.open.length === 0,
    sessions,
    untracked,
    failed,
    attempts: gate.attempts,
    openAttempts: gate.open,
    counts: {
      sessions: closure.sessions.length,
      retained: sessions.filter(row => row.decision === 'retain').length,
      released: sessions.filter(row => row.decision === 'release').length,
      attempts: gate.attempts.length
    }
  };
}

function expectAt(closure, stamp) {
  return date(stamp) <= closure.deadlineMillis ? 'delivered' : 'blocked';
}

function sessionEvidence(row) {
  return {
    contract: row.permit.contract,
    outcome: row.permit.outcome,
    boundaries: row.permit.boundaries,
    detours: row.permit.detours
  };
}

/**
 * Compares a synthetic connection report against the registered closure.
 * Retained sessions, released sessions and refused new attempts are bucketed
 * separately. A delivered observation of a session is only accepted while the
 * deadline is open; a fresh attempt is only accepted when the same device and
 * port refuses it. A stopped session is never renewed by a late delivery.
 */
export function evaluateReport(net, promised, closure, table, report) {
  const retained = [];
  const released = [];
  const rejected = [];
  const problems = [];
  const at = date(report.until);
  for (const item of report.observations) {
    const stamp = item.observedAt;
    if (item.session !== null) {
      const row = table.sessions.find(entry => entry.session === item.session);
      if (!row) {
        problems.push({ record: item.id, status: 'unknown_session' });
        continue;
      }
      const expected = row.decision === 'release' ? 'blocked' : expectAt(closure, stamp);
      const evidence = row.decision === 'release' ? [] : [sessionEvidence(row)];
      const entry = {
        record: item.id,
        session: item.session,
        decision: row.decision,
        expected,
        observed: item.signal,
        at: item.signal === 'blocked' ? item.device : null,
        evidence
      };
      if (item.signal === 'no-response') {
        entry.status = 'inconclusive';
      } else if (item.signal === expected && (expected !== 'blocked' || item.device === closure.gate.device)) {
        entry.status = 'confirmed';
      } else {
        entry.status = 'drift';
      }
      (row.decision === 'release' ? released : retained).push(entry);
      if (entry.status === 'drift') {
        problems.push(entry);
      }
      continue;
    }
    const flow = `${item.from}/${item.to}/tcp/${item.port}`;
    const same = table.sessions.some(row =>
      row.from === item.from && row.to === item.to && row.port === item.port);
    const entry = {
      record: item.id,
      session: null,
      flow,
      expected: 'blocked',
      observed: item.signal,
      at: item.device,
      basis: same ? 'registered-without-session' : 'unregistered'
    };
    if (item.signal === 'no-response') {
      entry.status = 'inconclusive';
    } else if (!same && item.signal === 'blocked' && item.device === closure.gate.device) {
      entry.status = 'confirmed';
    } else {
      entry.status = 'drift';
    }
    rejected.push(entry);
    if (entry.status === 'drift') {
      problems.push(entry);
    }
  }
  const gate = gateAttempts(net, promised, closure);
  if (gate.open.length) {
    problems.push({ record: null, status: 'gate_open', attempts: gate.open });
  }
  return {
    closure: closure.id,
    at,
    beforeDeadline: at <= closure.deadlineMillis,
    gate: { device: closure.gate.device, port: closure.gate.port, admission: 'closed' },
    retained,
    released,
    rejected,
    problems,
    counts: {
      retained: table.counts.retained,
      released: table.counts.released,
      refused: rejected.filter(row => row.status === 'confirmed').length
    },
    pass: problems.length === 0
  };
}

/**
 * Residue check at or after the deadline. Each session's latest observation
 * after the deadline must be an explicit block; otherwise it is still present
 * at the site. A stopped session that keeps delivering packets is residue, not
 * a renewal.
 */
export function residue(closure, report) {
  const cleared = [];
  const residueRows = [];
  for (const item of closure.sessions) {
    const seen = report.observations
      .filter(row => row.session === item.id && date(row.observedAt) >= closure.deadlineMillis)
      .sort((a, b) => date(a.observedAt) - date(b.observedAt));
    const latest = seen.at(-1) ?? null;
    if (!latest) {
      residueRows.push({ session: item.id, state: item.state, status: 'unobserved' });
    } else if (latest.signal !== 'blocked') {
      residueRows.push({ session: item.id, state: item.state, status: 'still-present',
        at: latest.observedAt });
    } else {
      cleared.push({ session: item.id, state: item.state, at: latest.observedAt,
        device: latest.device });
    }
  }
  return {
    closure: closure.id,
    deadline: closure.deadline,
    until: report.until,
    cleared,
    residue: residueRows,
    pass: residueRows.length === 0
  };
}