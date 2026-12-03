// Dependency-free: talks to Postgres by shelling out to psql, because the
// guest has no network and cannot npm-install anything.
const http = require('http');
const { execFileSync } = require('child_process');

const server = http.createServer((req, res) => {
  let db;
  try {
    db = execFileSync(
      'psql',
      ['-h', '127.0.0.1', '-p', '5432', '-U', 'postgres', '-d', 'postgres',
       '-t', '-A', '-c', 'SELECT version()'],
      { encoding: 'utf8' },
    ).trim().split(' ').slice(0, 2).join(' ');
  } catch (error) {
    db = `error: ${error.message}`;
  }
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ hello: 'from rachna', postgres: db }) + '\n');
});

server.listen(3000, '127.0.0.1', () => console.log('listening on 127.0.0.1:3000'));
