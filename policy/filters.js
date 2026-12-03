import { contains, prefix, prefixCovers } from './address.js';
import { array, flag, id, indexed, number, object, options, must } from './values.js';

const protocols = ['tcp', 'udp'];

function subject(raw) {
  object(raw, [], ['zone', 'network']);
  const result = {};
  if (raw.zone !== undefined) {
    result.zone = id(raw.zone);
  }
  if (raw.network !== undefined) {
    result.network = prefix(raw.network);
  }
  return result;
}

function entry(raw) {
  object(raw, ['id', 'action', 'source', 'destination'], ['protocol', 'ports', 'track']);
  const action = options(raw.action, ['allow', 'deny']);
  const rule = {
    id: id(raw.id),
    action,
    source: subject(raw.source),
    destination: subject(raw.destination),
    protocol: raw.protocol === undefined ? null : options(raw.protocol, protocols),
    track: raw.track === undefined ? false : flag(raw.track)
  };
  must(!rule.track || (action === 'allow' && rule.protocol === 'tcp'),
    'invalid_tracking', '只有明确允许的 TCP 规则可以跟踪返回方向');
  if (raw.ports !== undefined) {
    must(Array.isArray(raw.ports) && raw.ports.length === 2, 'invalid_ports', '端口范围由两个整数给出');
    const first = number(raw.ports[0], 1, 65535);
    rule.ports = [first, number(raw.ports[1], first, 65535)];
  } else {
    rule.ports = [1, 65535];
  }
  return rule;
}

export function rules(raw, zones) {
  const list = array(raw, 200, entry);
  indexed(list);
  for (const rule of list) {
    for (const side of [rule.source, rule.destination]) {
      must(!side.zone || zones.has(side.zone), 'unknown_zone', '规则引用了未登记的分区');
    }
  }
  return list;
}

function match(selector, endpoint) {
  return (!selector.zone || selector.zone === endpoint.zone)
    && (!selector.network || contains(selector.network, endpoint.ip));
}

function matchRule(rule, flow) {
  return match(rule.source, flow.source) && match(rule.destination, flow.destination)
    && (!rule.protocol || rule.protocol === flow.protocol)
    && flow.port >= rule.ports[0] && flow.port <= rule.ports[1];
}

export function filter(ruleList, flow, established = false) {
  if (established) {
    return { action: 'allow', rule: null, mechanism: 'session-return', track: false };
  }
  const found = ruleList.find(rule => matchRule(rule, flow));
  return found ? { action: found.action, rule: found.id, mechanism: 'rule', track: found.track }
    : { action: 'deny', rule: null, mechanism: 'default', track: false };
}

function selectorCovers(earlier, later) {
  const zoneCovered = !earlier.zone || earlier.zone === later.zone;
  const networkCovered = !earlier.network || (later.network && prefixCovers(earlier.network, later.network));
  return zoneCovered && networkCovered;
}

export function shadowed(ruleList) {
  const results = [];
  for (let index = 0; index < ruleList.length; index += 1) {
    const current = ruleList[index];
    const cover = ruleList.slice(0, index).find(item => (
      (!item.protocol || item.protocol === current.protocol)
      && item.ports[0] <= current.ports[0] && item.ports[1] >= current.ports[1]
      && selectorCovers(item.source, current.source) && selectorCovers(item.destination, current.destination)
    ));
    if (cover) {
      results.push({ rule: current.id, covering: cover.id, differentAction: cover.action !== current.action });
    }
  }
  return results;
}
