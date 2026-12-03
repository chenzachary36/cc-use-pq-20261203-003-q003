import { claimLabel, contracts, expansion, flowKey } from '../policy/contracts.js';
import { shadowed } from '../policy/filters.js';
import { topology } from '../policy/topology.js';
import { must } from '../policy/values.js';
import { evaluateFlow } from './path.js';
import { summary } from './summary.js';

function rowFor(net, clause, flow) {
  const result = evaluateFlow(net, flow, clause);
  return { contract: clause.id, kind: clause.kind, flow: claimLabel(flow), ...result };
}

export function review(rawNet, rawContracts) {
  const net = topology(rawNet);
  const promised = contracts(rawContracts);
  const findings = [];
  const represented = new Map();
  const warnings = [];
  let checkedCount = 0;
  for (const clause of promised) {
    const flows = expansion(net, clause);
    checkedCount += flows.length;
    must(checkedCount <= 3000, 'review_capacity', '承诺检查总量超过上限');
    if (!flows.length) {
      findings.push({ contract: clause.id, kind: clause.kind, pass: false, outcome: 'endpoint_missing',
        flow: null, forward: null, reverse: null });
      continue;
    }
    for (const flow of flows) {
      const key = flowKey(flow);
      const prior = represented.get(key);
      must(!prior || prior.kind === clause.kind, 'conflicting_expectations',
        `连接承诺相互冲突 ${prior?.id ?? ''} 与 ${clause.id}`);
      represented.set(key, clause);
      findings.push(rowFor(net, clause, flow));
    }
  }
  for (const device of net.devices.values()) {
    for (const item of shadowed(device.rules)) {
      warnings.push({ device: device.id, ...item });
    }
  }
  const pass = findings.every(item => item.pass);
  const normal = findings.filter(item => item.pass).length;
  return { pass, counts: { checked: findings.length, pass: normal, failed: findings.length - normal },
    findings, warnings, summary: summary({ findings }) };
}

function unit(record) {
  const flow = record.flow;
  return JSON.stringify(flow ? [record.contract, flow.from, flow.to, flow.protocol, flow.port] : [record.contract]);
}

function pathKey(trace) {
  return trace?.trace.map(hop => [hop.device, hop.action, hop.rule, hop.mechanism, hop.next ?? null]) ?? [];
}

function signature(record) {
  return JSON.stringify([record.outcome, pathKey(record.forward), pathKey(record.reverse)]);
}

export function compare(before, after) {
  const former = new Map(before.findings.map(row => [unit(row), row]));
  const latest = new Map(after.findings.map(row => [unit(row), row]));
  const changes = [];
  const order = new Set([...former.keys(), ...latest.keys()]);
  for (const key of order) {
    const old = former.get(key);
    const next = latest.get(key);
    if (!old) {
      changes.push({ change: 'added', from: null, to: next });
    } else if (!next) {
      changes.push({ change: 'removed', from: old, to: null });
    } else if (signature(old) !== signature(next)) {
      changes.push({ change: 'changed', from: old, to: next });
    }
  }
  return changes;
}
