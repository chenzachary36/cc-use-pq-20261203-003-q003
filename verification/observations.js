import { contracts } from '../policy/contracts.js';
import { array, checkHash, date, digest, id, indexed, must, number, object, options } from '../policy/values.js';
import { normalizeTopology } from '../policy/topology.js';
import { review } from './review.js';

const signals = ['delivered', 'blocked', 'no-response'];

function observation(raw) {
  object(raw, ['id', 'from', 'to', 'protocol', 'port', 'signal', 'observedAt'], ['device']);
  date(raw.observedAt);
  const signal = options(raw.signal, signals);
  must((signal === 'blocked') === (raw.device !== undefined), 'incomplete_observation',
    '只有确定记录到显式阻断时才填写观察节点');
  return {
    id: id(raw.id),
    from: id(raw.from),
    to: id(raw.to),
    protocol: options(raw.protocol, ['tcp', 'udp']),
    port: number(raw.port, 1, 65535),
    signal,
    observedAt: raw.observedAt,
    device: raw.device === undefined ? null : id(raw.device)
  };
}

export function observationSet(raw) {
  object(raw, ['snapshot', 'from', 'until', 'observations']);
  const snapshot = checkHash(raw.snapshot);
  const from = date(raw.from);
  const until = date(raw.until);
  must(until >= from && until - from <= 48 * 3600 * 1000, 'bad_observation_window', '观察窗口最多 48 小时');
  const records = array(raw.observations, 500, observation, 1);
  indexed(records);
  must(records.every(record => {
    const stamp = date(record.observedAt);
    return stamp >= from && stamp <= until;
  }), 'observation_outside_window', '观察记录不在登记时段内');
  return { snapshot, from: raw.from, until: raw.until, observations: records };
}

function classify(record, predictions) {
  if (predictions.length === 0) return { status: 'outside_contract', evidence: [] };
  if (record.signal === 'no-response') return { status: 'inconclusive', evidence: [] };
  const relevant = [];
  for (const item of predictions) {
    const expected = item.forward.result;
    let agrees = false;
    if (record.signal === 'delivered') {
      agrees = expected === 'delivered' && item.outcome !== 'return_failed';
    } else {
      agrees = expected === 'blocked' && item.forward.at === record.device;
    }
    relevant.push({ contract: item.contract, outcome: item.outcome, agrees, at: item.forward.at });
  }
  return { status: relevant.every(entry => entry.agrees) ? 'confirmed' : 'drift', evidence: relevant };
}

function tuple(row) {
  return [row.from, row.to, row.protocol, row.port].join('/');
}

export function compareObservations(inputNet, inputContracts, raw) {
  const net = normalizeTopology(inputNet);
  const reference = observationSet(raw);
  must(reference.snapshot === digest(net), 'observation_snapshot_mismatch', '观察不是针对该拓扑版本');
  const predictions = review(net, contracts(inputContracts)).findings;
  const byFlow = new Map();
  for (const entry of predictions) {
    if (!entry.flow) continue;
    const key = tuple(entry.flow);
    if (!byFlow.has(key)) byFlow.set(key, []);
    byFlow.get(key).push(entry);
  }
  const results = [];
  const confirmed = new Set();
  for (const entry of reference.observations) {
    const key = tuple(entry);
    const compared = classify(entry, byFlow.get(key) ?? []);
    if (compared.status === 'confirmed') confirmed.add(key);
    results.push({ observation: entry.id, flow: key, ...compared });
  }
  return {
    snapshot: reference.snapshot,
    period: [reference.from, reference.until],
    results,
    missing: [...byFlow.keys()].filter(key => !confirmed.has(key))
  };
}
