import { expansion, flowKey } from '../policy/contracts.js';
import { topology } from '../policy/topology.js';
import { array, description, id, indexed, must, number, object, options, ordered } from '../policy/values.js';

export function inventory(raw) {
  const entries = array(raw, 150, entry => {
    object(entry, ['id', 'source', 'destination', 'protocol', 'ports', 'owner', 'purpose']);
    const source = id(entry.source);
    const destination = id(entry.destination);
    must(source !== destination, 'same_endpoint', '通信清单必须连接不同端点');
    const ports = array(entry.ports, 64, port => number(port, 1, 65535), 1);
    must(new Set(ports).size === ports.length, 'duplicate_port', '通信清单中的端口重复');
    return {
      id: id(entry.id), source, destination, protocol: options(entry.protocol, ['tcp', 'udp']),
      ports: ports.sort((a, b) => a - b), owner: id(entry.owner), purpose: description(entry.purpose)
    };
  });
  indexed(entries);
  return ordered(entries);
}

export function matchInventory(rawNet, promises, records) {
  const net = topology(rawNet);
  const coverage = new Map();
  for (const service of promises) {
    for (const flow of expansion(net, service)) {
      const key = flowKey(flow);
      if (!coverage.has(key)) coverage.set(key, []);
      coverage.get(key).push({ id: service.id, kind: service.kind });
    }
  }
  const results = [];
  const accounted = new Set();
  for (const entry of records) {
    const source = net.endpoints.get(entry.source);
    const target = net.endpoints.get(entry.destination);
    for (const port of entry.ports) {
      const key = `${entry.source}/${entry.destination}/${entry.protocol}/${port}`;
      const matching = coverage.get(key) ?? [];
      const allowed = matching.filter(contract => contract.kind === 'required');
      let classification = 'declared';
      if (!source || !target) {
        classification = 'unknown_endpoint';
      } else if (!matching.length) {
        classification = 'uncovered';
      } else if (!allowed.length) {
        classification = 'contradicted';
      }
      if (classification === 'declared') accounted.add(key);
      results.push({ inventory: entry.id, owner: entry.owner, from: entry.source, to: entry.destination,
        protocol: entry.protocol, port, classification, contracts: matching.map(item => item.id) });
    }
  }
  const missing = [];
  for (const [key, expected] of coverage) {
    const required = expected.filter(contract => contract.kind === 'required');
    if (required.length && !accounted.has(key)) {
      const [from, to, protocol, port] = key.split('/');
      missing.push({ from, to, protocol, port: Number(port), contracts: required.map(item => item.id) });
    }
  }
  return {
    passed: missing.length === 0 && results.every(item => item.classification === 'declared'),
    results,
    missing
  };
}
