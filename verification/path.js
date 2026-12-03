import { contains } from '../policy/address.js';
import { filter } from '../policy/filters.js';

function choose(device, destination) {
  let best = null;
  let tied = false;
  for (const route of device.routes) {
    if (!contains(route.network, destination)) {
      continue;
    }
    if (!best || route.network.width > best.network.width
        || (route.network.width === best.network.width && route.metric < best.metric)) {
      best = route;
      tied = false;
    } else if (route.network.width === best.network.width && route.metric === best.metric && route.via !== best.via) {
      tied = true;
    }
  }
  return { best, tied };
}

export function walk(net, flow, session = new Set()) {
  let hop = flow.source.edge;
  const visited = new Set();
  const trace = [];
  const tracked = new Set();

  while (hop) {
    if (visited.has(hop)) {
      return { result: 'route_loop', at: hop, trace };
    }
    visited.add(hop);
    const device = net.devices.get(hop);
    if (!device.active) {
      return { result: 'device_unavailable', at: hop, trace };
    }
    const verdict = filter(device.rules, flow, session.has(hop));
    const step = { device: hop, action: verdict.action, rule: verdict.rule, mechanism: verdict.mechanism };
    trace.push(step);
    if (verdict.action === 'deny') {
      return { result: 'blocked', at: hop, trace };
    }
    if (verdict.track) {
      tracked.add(hop);
    }
    if (hop === flow.destination.edge) {
      return { result: 'delivered', at: hop, trace, tracked };
    }
    const { best, tied } = choose(device, flow.destination.ip);
    if (tied) {
      return { result: 'route_ambiguous', at: hop, trace };
    }
    if (!best) {
      return { result: 'route_absent', at: hop, trace };
    }
    step.next = best.via;
    step.network = best.network.raw;
    hop = best.via;
  }
  return { result: 'route_absent', at: null, trace };
}

function publicTrace({ tracked, ...evidence }) {
  return evidence;
}

export function evaluateFlow(net, flow, contract) {
  const forward = walk(net, flow);
  if (contract.kind === 'isolated') {
    return {
      pass: forward.result === 'blocked',
      outcome: forward.result === 'blocked' ? 'policy_denied'
        : forward.result === 'delivered' ? 'overexposed' : 'isolation_unproven',
      forward: publicTrace(forward),
      reverse: null
    };
  }
  if (forward.result !== 'delivered') {
    return { pass: false, outcome: 'forward_failed', forward: publicTrace(forward), reverse: null };
  }
  if (flow.protocol !== 'tcp') {
    return { pass: true, outcome: 'accessible', forward: publicTrace(forward), reverse: null };
  }
  const reverse = walk(net, { ...flow, source: flow.destination, destination: flow.source,
    port: contract.returnPort }, forward.tracked);
  const pass = reverse.result === 'delivered';
  return { pass, outcome: pass ? 'accessible' : 'return_failed',
    forward: publicTrace(forward), reverse: publicTrace(reverse) };
}
