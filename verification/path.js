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

/**
 * Walks one direction of a connection. Three controls stay distinct:
 * - `session` marks boundaries allowed to carry return traffic because they
 *   tracked the forward request there (session-return).
 * - `registered` marks the closing gate where a connection established before
 *   the close is admitted by the registry, not by a rule.
 * - `gate` adds the closure overlay: at that device and port any flow that is
 *   not registered is refused before the rule list is consulted.
 */
function traverse(net, flow, controls = {}) {
  const session = controls.session ?? new Set();
  const registered = controls.registered ?? new Set();
  const gate = controls.gate ?? null;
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
    const closes = gate !== null && hop === gate.device && flow.port === gate.port
      && !registered.has(hop);
    let verdict;
    if (closes) {
      verdict = { action: 'deny', rule: null, mechanism: 'gate-closure', track: false };
    } else if (registered.has(hop) && !session.has(hop)) {
      verdict = { action: 'allow', rule: null, mechanism: 'registered-session', track: false };
    } else {
      verdict = filter(device.rules, flow, session.has(hop));
    }
    trace.push({ device: hop, action: verdict.action, rule: verdict.rule,
      mechanism: verdict.mechanism });
    if (closes) {
      return { result: 'blocked', at: hop, gate: hop, trace };
    }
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
    const last = trace.at(-1);
    last.next = best.via;
    last.network = best.network.raw;
    hop = best.via;
  }
  return { result: 'route_absent', at: null, trace };
}

/** Original single-connection entry: session-return scope plus optional gate. */
export function walk(net, flow, session = new Set(), gate = null) {
  return traverse(net, flow, { session, gate });
}

function publicTrace({ tracked, ...evidence }) {
  return evidence;
}

export function evaluateFlow(net, flow, contract, gate = null) {
  const forward = traverse(net, flow, { gate: gate ?? null });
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
  const reverse = traverse(net, { ...flow, source: flow.destination, destination: flow.source,
    port: contract.returnPort }, { session: forward.tracked });
  const pass = reverse.result === 'delivered';
  return { pass, outcome: pass ? 'accessible' : 'return_failed',
    forward: publicTrace(forward), reverse: publicTrace(reverse) };
}

function forwardHop(step, tracked) {
  return {
    device: step.device,
    action: step.action,
    rule: step.rule,
    mechanism: step.mechanism,
    side: 'forward',
    qualified: tracked.has(step.device) || step.mechanism === 'registered-session'
  };
}

function returnHop(step, tracked, gateDevice) {
  const own = !tracked.has(step.device) && step.device !== gateDevice;
  return {
    device: step.device,
    action: step.action,
    rule: step.rule,
    mechanism: step.mechanism,
    side: 'return',
    qualified: !own,
    detour: own
  };
}

/**
 * Evaluates an connection that was already open through the old access port.
 * The gate boundary admits it because its four-tuple is registered before the
 * close took effect. Every other boundary earns its own permission: forward
 * boundaries by tracking the request, return boundaries by either tracking the
 * request or holding their own rule for the returned flow. A return detour is
 * a boundary that neither tracked the request nor is the registered gate; the
 * result marks whether that boundary has its own qualification, so the caller
 * can show it does not borrow the original boundary's grant.
 */
export function evaluateEstablished(net, flow, contract, gate) {
  const registered = new Set([gate.device]);
  const forward = traverse(net, flow, { registered, gate });
  const boundaries = forward.trace.map(step => forwardHop(step, forward.tracked));
  const crossed = forward.trace.some(step => step.device === gate.device);
  if (forward.result !== 'delivered' || !crossed) {
    return {
      pass: false,
      outcome: forward.result === 'delivered' ? 'gate_not_on_path' : 'forward_failed',
      gateCrossed: crossed,
      forward: publicTrace(forward),
      reverse: null,
      boundaries,
      detours: []
    };
  }
  if (contract.kind !== 'required' || flow.protocol !== 'tcp') {
    return {
      pass: false,
      outcome: 'not_tcp_session',
      gateCrossed: true,
      forward: publicTrace(forward),
      reverse: null,
      boundaries,
      detours: []
    };
  }
  const returning = traverse(net, { ...flow, source: flow.destination, destination: flow.source,
    port: contract.returnPort }, { session: forward.tracked, registered });
  const detours = [];
  for (const step of returning.trace) {
    if (!forward.tracked.has(step.device) && step.device !== gate.device) {
      detours.push({ device: step.device, action: step.action, rule: step.rule,
        mechanism: step.mechanism, qualified: step.action === 'allow' && step.mechanism === 'rule' });
    }
  }
  const pass = returning.result === 'delivered';
  return {
    pass,
    outcome: pass ? 'accessible' : 'return_failed',
    gateCrossed: true,
    forward: publicTrace(forward),
    reverse: publicTrace(returning),
    boundaries: boundaries.concat(returning.trace.map(step =>
      returnHop(step, forward.tracked, gate.device))),
    detours
  };
}
