import { contains, ip, overlapping, prefix } from './address.js';
import { rules } from './filters.js';
import { array, flag, id, indexed, must, number, object, ordered } from './values.js';

function zone(raw) {
  object(raw, ['id', 'network', 'edge']);
  return { id: id(raw.id), network: prefix(raw.network), edge: id(raw.edge) };
}

function endpoint(raw, zones) {
  object(raw, ['id', 'zone', 'address']);
  const name = id(raw.id);
  const scope = zones.get(id(raw.zone));
  const address = ip(raw.address);
  must(scope && contains(scope.network, address), 'outside_zone', `终端 ${name} 不在指定分区内`);
  return { id: name, zone: scope.id, address: raw.address, ip: address, edge: scope.edge };
}

function route(raw) {
  object(raw, ['network', 'via', 'metric']);
  return { network: prefix(raw.network), via: id(raw.via), metric: number(raw.metric, 0, 65535) };
}

function firewall(raw, zones) {
  object(raw, ['id', 'active', 'peers', 'routes', 'rules']);
  const peers = array(raw.peers, 24, id);
  must(new Set(peers).size === peers.length, 'duplicate_peer', '相邻节点重复');
  const routes = array(raw.routes, 100, route);
  indexed(routes, item => `${item.network.raw}/${item.metric}/${item.via}`);
  return {
    id: id(raw.id), active: flag(raw.active), peers: new Set(peers),
    routes, rules: rules(raw.rules, zones)
  };
}

export function topology(raw) {
  object(raw, ['zones', 'endpoints', 'devices']);
  const zones = indexed(array(raw.zones, 24, zone, 1));
  const devices = indexed(array(raw.devices, 24, entry => firewall(entry, zones), 1));
  const endpoints = indexed(array(raw.endpoints, 100, item => endpoint(item, zones), 1));
  indexed([...endpoints.values()], item => item.ip);
  const networks = [...zones.values()];
  for (const [index, current] of networks.entries()) {
    must(devices.has(current.edge), 'unknown_edge', '分区连接到了未知设备');
    for (const prior of networks.slice(0, index)) {
      must(!overlapping(current.network, prior.network), 'overlapping_zone', '分区网络重叠');
    }
  }
  for (const device of devices.values()) {
    for (const adjacent of device.peers) {
      must(adjacent !== device.id && devices.get(adjacent)?.peers.has(device.id),
        'invalid_peer', '邻接必须在两个已登记设备上成对出现');
    }
    for (const item of device.routes) {
      must(device.peers.has(item.via), 'unreachable_next_hop', '路由下一跳不在直接邻接中');
    }
  }
  return { zones, devices, endpoints };
}

export function normalizeTopology(raw) {
  const parsed = topology(raw);
  return {
    zones: ordered(parsed.zones.values()).map(z => ({ id: z.id, network: z.network.raw, edge: z.edge })),
    endpoints: ordered(parsed.endpoints.values()).map(e => ({ id: e.id, zone: e.zone, address: e.address })),
    devices: ordered(raw.devices).map(device => ({
      id: device.id,
      active: device.active,
      peers: [...device.peers].sort(),
      routes: [...device.routes].sort((a, b) =>
        a.network.localeCompare(b.network) || a.metric - b.metric || a.via.localeCompare(b.via)),
      rules: device.rules
    }))
  };
}
