import { normalizeTopology } from '../policy/topology.js';
import { digest } from '../policy/values.js';

export const zones = [
  { id: 'vehicle', network: '10.40.1.0/24', edge: 'radio' },
  { id: 'public', network: '10.40.2.0/24', edge: 'radio' },
  { id: 'operator', network: '10.40.3.0/24', edge: 'core' },
  { id: 'clinic', network: '10.40.4.0/24', edge: 'clinical-edge' }
];
export const endpoints = [
  { id: 'car-one', zone: 'vehicle', address: '10.40.1.4' },
  { id: 'car-two', zone: 'vehicle', address: '10.40.1.5' },
  { id: 'booking', zone: 'public', address: '10.40.2.9' },
  { id: 'dispatch', zone: 'operator', address: '10.40.3.5' },
  { id: 'handover', zone: 'clinic', address: '10.40.4.8' }
];

export function traffic(id, source, destination, extra = {}) {
  return { id, source: { zone: source }, destination: { zone: destination },
    action: 'allow', protocol: 'tcp', ports: [443, 443], track: true, ...extra };
}

export function topologyModel() {
  return normalizeTopology({
    zones: structuredClone(zones),
    endpoints: structuredClone(endpoints),
    devices: [
      { id: 'radio', active: true, peers: ['core', 'relay'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 }],
        rules: [traffic('vehicle-dispatch', 'vehicle', 'operator'),
          traffic('blocked-portal', 'public', 'clinic', { action: 'deny', track: false })] },
      { id: 'relay', active: true, peers: ['radio', 'core'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 },
          { network: '10.40.1.0/24', via: 'radio', metric: 10 }],
        rules: [traffic('relay-link', 'vehicle', 'operator')] },
      { id: 'core', active: true, peers: ['radio', 'relay', 'clinical-edge'],
        routes: [{ network: '10.40.1.0/24', via: 'radio', metric: 10 },
          { network: '10.40.4.0/24', via: 'clinical-edge', metric: 10 }],
        rules: [traffic('vehicle-admitted', 'vehicle', 'operator'),
          traffic('clinical-notice', 'operator', 'clinic')] },
      { id: 'clinical-edge', active: true, peers: ['core'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 }],
        rules: [traffic('clinical-accepted', 'operator', 'clinic')] }
    ]
  });
}

export const promises = [
  { id: 'vehicle-to-dispatch', source: { zone: 'vehicle' }, destination: { endpoint: 'dispatch' },
    protocol: 'tcp', port: 443, kind: 'required', reason: '车载终端应能连到调度入口' },
  { id: 'dispatch-to-clinic', source: { endpoint: 'dispatch' }, destination: { endpoint: 'handover' },
    protocol: 'tcp', port: 443, kind: 'required', reason: '调度应能联系接收站' },
  { id: 'public-separated', source: { endpoint: 'booking' }, destination: { zone: 'clinic' },
    protocol: 'tcp', port: 443, kind: 'isolated', reason: '预约入口与交接网段隔离' }
];

export const operators = [
  { id: 'net-operator', role: 'network' },
  { id: 'security-reviewer', role: 'safety' },
  { id: 'field-observer', role: 'observer' }
];

export function change(net, name, stages) {
  return { id: name, base: digest(net), reason: '核对配置分阶段更新', stages };
}

export function stage(id, operations) {
  return { id, reason: '操作登记', operations };
}

export function replace(net, target, ruleList) {
  return normalizeTopology({ ...net, devices: net.devices.map(device => device.id === target
    ? { ...device, rules: ruleList } : device) });
}

export function nextRules(net) {
  return net.devices.find(device => device.id === 'radio').rules.map(rule =>
    rule.id === 'vehicle-dispatch' ? { ...rule, id: 'vehicle-dispatch-renamed' } : rule);
}

export function viableChange(net, name = 'safe-plan') {
  return change(net, name, [
    stage('edge-refresh', [{ kind: 'replace-rules', target: 'radio', value: nextRules(net) }]),
    stage('clear-relay', [{ kind: 'set-active', target: 'relay', value: false }])
  ]);
}
