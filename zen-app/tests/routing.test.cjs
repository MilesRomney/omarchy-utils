const test = require('node:test');
const assert = require('node:assert/strict');
const policy = require('../extension/routing.js');

test('exact origins prevent lookalike, subdomain and port escapes', () => {
  const app = {origins: ['https://app.example', 'https://login.example']};
  for (const url of ['https://app.example/page', 'https://login.example/oauth', 'https://app.example:443/#hash'])
    assert.equal(policy.external(app, url), false, url);
  for (const url of ['https://app.example.attacker.test', 'https://sub.app.example', 'http://app.example', 'https://app.example:444'])
    assert.equal(policy.external(app, url), true, url);
});

test('only http(s) navigation is routed', () => {
  for (const url of ['about:blank', 'file:///secret', 'javascript:alert(1)', 'mailto:a@example.com', 'invalid'])
    assert.equal(policy.external({origins: []}, url), false);
});

test('launch handshake requires an exact random-token loopback URL', () => {
  const token = 'f'.repeat(64);
  assert.equal(policy.bridgeToken(`http://127.0.0.1:1234/zen-app/${token}`), token);
  for (const url of [`https://127.0.0.1:1234/zen-app/${token}`, `http://attacker.test:1234/zen-app/${token}`,
      `http://127.0.0.1:1234/zen-app/${token}?other=true`, `http://127.0.0.1:1234/zen-app/${token}#extra`,
      'http://127.0.0.1:1234/zen-app/short', `http://127.0.0.1/zen-app/${token}`])
    assert.equal(policy.bridgeToken(url), null, url);
});
