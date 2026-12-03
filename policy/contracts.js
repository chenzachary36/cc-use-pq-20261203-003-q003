import { array, description, id, indexed, must, number, object, options, ordered } from './values.js';

const CATEGORIES = ['required', 'isolated'];

function selection(raw) {
  object(raw, [], ['zone', 'endpoint']);
  must(Object.keys(raw).length === 1, 'bad_selector', '连接范围须指定一个分区或一个终端');
  return raw.zone !== undefined ? { zone: id(raw.zone) } : { endpoint: id(raw.endpoint) };
}

function expectation(raw) {
  object(raw, ['id', 'source', 'destination', 'protocol', 'port', 'kind', 'reason'], ['returnPort']);
  return {
    id: id(raw.id),
    source: selection(raw.source),
    destination: selection(raw.destination),
    protocol: options(raw.protocol, ['tcp', 'udp']),
    port: number(raw.port, 1, 65535),
    returnPort: raw.returnPort === undefined ? 49152 : number(raw.returnPort, 1024, 65535),
    kind: options(raw.kind, CATEGORIES),
    reason: description(raw.reason)
  };
}

export function contracts(raw) {
  const list = array(raw, 150, expectation, 1);
  indexed(list);
  must(CATEGORIES.every(kind => list.some(item => item.kind === kind)),
    'missing_category', '同时需要通信承诺和隔离承诺');
  return ordered(list);
}

export function select(net, selector) {
  if (selector.endpoint !== undefined) {
    const endpoint = net.endpoints.get(selector.endpoint);
    return endpoint ? [endpoint] : [];
  }
  return [...net.endpoints.values()].filter(item => item.zone === selector.zone);
}

export function expansion(net, item) {
  const left = select(net, item.source);
  const right = select(net, item.destination);
  const flows = [];
  for (const source of left) {
    for (const destination of right) {
      if (source.id !== destination.id) {
        flows.push({ source, destination, protocol: item.protocol, port: item.port });
      }
    }
  }
  must(flows.length <= 1500, 'contract_expansion', '单项承诺覆盖过多端点');
  return flows;
}

export function flowKey(flow) {
  return `${flow.source.id}/${flow.destination.id}/${flow.protocol}/${flow.port}`;
}

const normalizedFlows = new WeakMap();

export function contractFlows(net, promised) {
  const known = normalizedFlows.get(net);
  if (known && known.promised === promised) {
    return known.flows;
  }
  const flows = new Map();
  for (const clause of promised) {
    for (const flow of expansion(net, clause)) {
      flows.set(flowKey(flow), { clause, flow });
    }
  }
  normalizedFlows.set(net, { promised, flows });
  return flows;
}

export function claimLabel(flow) {
  return { from: flow.source.id, to: flow.destination.id, protocol: flow.protocol, port: flow.port };
}
