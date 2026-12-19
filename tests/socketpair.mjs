// Test processes only. Bridge two local socket pairs through a child so both
// endpoints are real net.Sockets without bind/listen. TCP peer IPs are simulated.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import { isIP, Server } from 'node:net';
import tls from 'node:tls';

const servers = new Map();
const address = '127.0.0.1';
Server.prototype.listen = function (port, host) {
  assert.equal(port, 0);
  assert.equal(host, address);
  port = 40000 + servers.size;
  servers.set(port, this);
  this.address = () => ({ address, port });
  process.nextTick(() => this.emit('listening'));
  return this;
};

const relay = `
  const { Socket } = require('node:net');
  const a = new Socket({ fd: 3 });
  const b = new Socket({ fd: 4 });
  for (const s of [a, b]) s.on('error', () => { a.destroy(); b.destroy(); });
  a.pipe(b).pipe(a);
`;

function pair(options) {
  const server = servers.get(Number(options.port));
  assert(server, 'unknown fixture port');
  if (isIP(options.host)) assert.equal(options.host, address);
  else options.lookup(options.host, {}, (err, ip) => {
    assert.ifError(err);
    assert.equal(ip, address);
  });
  const child = spawn(process.execPath, ['-e', relay], { stdio: ['ignore', 'ignore', 'inherit', 'pipe', 'pipe'] });
  const [, , , client, peer] = child.stdio;
  for (const socket of [client, peer]) {
    Object.defineProperty(socket, 'remoteAddress', { configurable: true, value: address });
  }
  server.emit('connection', peer);
  return client;
}

http.Agent.prototype.createConnection = function (options) {
  const socket = pair(options);
  setImmediate(() => socket.emit('connect'));
  return socket;
};
https.Agent.prototype.createConnection = function (options) {
  const socket = tls.connect({ ...options, socket: pair(options) });
  Object.defineProperty(socket, 'remoteAddress', { value: address });
  return socket;
};
