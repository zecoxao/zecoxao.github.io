#!/usr/bin/env node
const dgram = require('dgram');
const fs = require('fs');
const https = require('https');
const path = require('path');
const { parseArgs } = require('util');

const options = {
  root: { type: 'string', default: '.' },
  ip: { type: 'string' },
  bind: { type: 'string' },
  port: { type: 'string', default: '443' },
  'dns-port': { type: 'string', default: '53' },
  upstream: { type: 'string', default: '192.168.2.1' },
  cert: { type: 'string' },
  log: { type: 'string' },
};
const { values: args } = parseArgs({ options, allowPositionals: false });
if (!args.ip) {
  console.error('missing --ip <host LAN address>');
  process.exit(1);
}
const root = path.resolve(args.root);
const ip = args.ip;
const bind = args.bind || ip;
const port = Number(args.port);
const dnsPort = Number(args['dns-port']);
const upstream = args.upstream;
const certPath = args.cert || path.join(root, 'certs', 'localhost.pem');
const logFile = args.log || null;

const HOST_MATCH = 'manuals.playstation';
const BLOCK_MATCHES = ['playstation', 'sonyentertainmentnetwork', 'scea'];
const QTYPE_A = 1;
const QCLASS_IN = 1;
const RESPONSE_FLAGS = 0x8580;
const NXDOMAIN_FLAGS = 0x8183;

const MIME = {
  '.css': 'text/css; charset=utf-8',
  '.elf': 'application/octet-stream',
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
};

function log(message) {
  const line = `[${new Date().toISOString()}] ${message}`;
  console.log(line);
  if (logFile) {
    fs.appendFileSync(logFile, line + '\n');
  }
}

function readName(message, offset) {
  const labels = [];
  let position = offset;
  let endOffset = null;
  let jumps = 0;
  while (true) {
    if (position >= message.length) {
      throw new Error('truncated name');
    }
    const length = message[position];
    if (length === 0) {
      position += 1;
      break;
    }
    if ((length & 0xc0) === 0xc0) {
      if (position + 1 >= message.length) {
        throw new Error('truncated pointer');
      }
      if (endOffset === null) {
        endOffset = position + 2;
      }
      jumps += 1;
      if (jumps > 16) {
        throw new Error('compression loop');
      }
      position = ((length & 0x3f) << 8) | message[position + 1];
      continue;
    }
    if (length & 0xc0) {
      throw new Error('unsupported label');
    }
    if (position + 1 + length > message.length) {
      throw new Error('truncated label');
    }
    labels.push(message.subarray(position + 1, position + 1 + length).toString('ascii'));
    position += length + 1;
  }
  return { name: labels.join('.'), endOffset: endOffset === null ? position : endOffset };
}

function parseQuestion(message) {
  if (message.length < 12) {
    throw new Error('short header');
  }
  const id = message.subarray(0, 2);
  const flags = message.readUInt16BE(2);
  const qdcount = message.readUInt16BE(4);
  const { name, endOffset } = readName(message, 12);
  if (endOffset + 4 > message.length) {
    throw new Error('truncated question');
  }
  const qtype = message.readUInt16BE(endOffset);
  const qclass = message.readUInt16BE(endOffset + 2);
  return { id, flags, qdcount, name, qtype, qclass, questionEnd: endOffset + 4 };
}

function buildResponse(id, flags, counts, question, answer) {
  const header = Buffer.alloc(12);
  id.copy(header, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(counts[0], 4);
  header.writeUInt16BE(counts[1], 6);
  header.writeUInt16BE(counts[2], 8);
  header.writeUInt16BE(counts[3], 10);
  return Buffer.concat([header, question, answer || Buffer.alloc(0)]);
}

function answerA(id, question, answerIp) {
  const record = Buffer.alloc(16);
  record.writeUInt16BE(0xc00c, 0);
  record.writeUInt16BE(QTYPE_A, 2);
  record.writeUInt16BE(QCLASS_IN, 4);
  record.writeUInt32BE(1, 6);
  record.writeUInt16BE(4, 10);
  answerIp.split('.').forEach((part, index) => record.writeUInt8(Number(part), 12 + index));
  return buildResponse(id, RESPONSE_FLAGS, [1, 1, 0, 0], question, record);
}

function nxdomain(id, question) {
  return buildResponse(id, NXDOMAIN_FLAGS, [1, 0, 0, 0], question);
}

function forward(message) {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => {
      socket.close();
      resolve(null);
    }, 3000);
    socket.once('message', (response) => {
      clearTimeout(timer);
      socket.close();
      resolve(response);
    });
    socket.once('error', () => {
      clearTimeout(timer);
      socket.close();
      resolve(null);
    });
    socket.send(message, 53, upstream, (error) => {
      if (error) {
        clearTimeout(timer);
        socket.close();
        resolve(null);
      }
    });
  });
}

async function handleDnsQuery(message) {
  let query;
  try {
    query = parseQuestion(message);
  } catch (error) {
    return null;
  }
  if (query.flags & 0x8000) {
    return null;
  }
  if (((query.flags >> 11) & 0x0f) !== 0) {
    return null;
  }
  if (query.qdcount !== 1 || query.qclass !== QCLASS_IN) {
    return null;
  }
  const question = message.subarray(12, query.questionEnd);
  const domain = query.name.replace(/\.$/, '').toLowerCase();
  if (domain.includes(HOST_MATCH)) {
    log(`dns match ${query.name} -> ${ip}`);
    return answerA(query.id, question, ip);
  }
  if (BLOCK_MATCHES.some((token) => domain.includes(token))) {
    return nxdomain(query.id, question);
  }
  const response = await forward(message);
  if (!response) {
    log(`dns miss ${query.name}`);
    return nxdomain(query.id, question);
  }
  return response;
}

function resolveFile(pathname) {
  const candidates = [];
  const stripped = pathname.replace(/^\/document\/[^/]+\/ps5/, '/document/en/ps5');
  if (stripped.startsWith('/document/')) {
    candidates.push(path.join(root, stripped));
    candidates.push(path.join(root, stripped.slice('/document/'.length)));
  } else {
    candidates.push(path.join(root, stripped));
  }
  const shortPath = stripped.replace(/^\/document\/en\/ps5(?=\/|$)/, '') || '/';
  candidates.push(path.join(root, shortPath));
  for (const candidate of candidates) {
    const resolved = path.resolve(candidate);
    if (resolved !== root && !resolved.startsWith(root + path.sep)) {
      continue;
    }
    try {
      const stat = fs.statSync(resolved);
      if (stat.isFile()) {
        return resolved;
      }
      if (stat.isDirectory()) {
        const index = path.join(resolved, 'index.html');
        if (fs.existsSync(index) && fs.statSync(index).isFile()) {
          return index;
        }
      }
    } catch (error) {}
  }
  return null;
}

const server = https.createServer(
  { key: fs.readFileSync(certPath), cert: fs.readFileSync(certPath) },
  (req, res) => {
    let pathname;
    try {
      pathname = decodeURIComponent(new URL(req.url, 'https://localhost').pathname);
    } catch (error) {
      log(`${req.method} ${req.url} 400`);
      res.writeHead(400);
      res.end('bad request');
      return;
    }
    if (req.method === 'POST') {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size <= 65536) {
          chunks.push(chunk);
        }
      });
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8').replace(/\s+/g, ' ').slice(0, 800);
        log(`POST ${req.url} ${size} ${body}`);
        res.writeHead(204);
        res.end();
      });
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      log(`${req.method} ${req.url} 405`);
      res.writeHead(405);
      res.end('method not allowed');
      return;
    }
    const file = resolveFile(pathname);
    if (!file) {
      log(`${req.method} ${pathname} 404`);
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }
    const stat = fs.statSync(file);
    log(`${req.method} ${pathname} 200 ${path.relative(root, file)}`);
    res.writeHead(200, {
      'Cache-Control': 'no-store',
      'Content-Length': stat.size,
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(file).pipe(res);
  }
);

server.on('error', (error) => {
  log(`https bind failed on ${bind}:${port}: ${error.message}`);
  process.exit(1);
});

server.listen(port, bind, () => {
  log(`https ${ip}:${port} root=${root}`);
});

const udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
udp.on('message', async (message, rinfo) => {
  try {
    const response = await handleDnsQuery(message);
    if (response) {
      udp.send(response, rinfo.port, rinfo.address);
    }
  } catch (error) {
    log(`dns error ${error.message}`);
  }
});
udp.on('error', (error) => {
  log(`dns bind failed on ${bind}:${dnsPort}: ${error.message}`);
  process.exit(1);
});
udp.bind(dnsPort, bind, () => {
  log(`dns ${bind}:${dnsPort} upstream=${upstream}`);
});
