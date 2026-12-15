import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const dockerfile = readFileSync(new URL('../infra/Dockerfile.prod', import.meta.url), 'utf8');

test('public site, Portal, and Hub hostnames are required immutable production build arguments', () => {
  assert.match(dockerfile, /^ARG VIRKI_PUBLIC_SITE_HOSTNAME\s*$/mu);
  assert.match(dockerfile, /^ARG VIRKI_PORTAL_HOSTNAME\s*$/mu);
  assert.match(dockerfile, /^ARG VIRKI_HUB_HOSTNAME\s*$/mu);
  assert.doesNotMatch(dockerfile, /^ARG VIRKI_(?:PUBLIC_SITE|PORTAL|HUB)_HOSTNAME=/mu);
  assert.match(dockerfile, /RUN node -e '[^\n]+' "\$VIRKI_PORTAL_HOSTNAME" "\$VIRKI_HUB_HOSTNAME" "\$VIRKI_PUBLIC_SITE_HOSTNAME"/u,
    'all untrusted build host arguments must be validated before build');
  assert.match(dockerfile, /^RUN PUBLIC_SITE_URL="https:\/\/\$\{VIRKI_PUBLIC_SITE_HOSTNAME\}" VIRKI_PORTAL_HOSTNAME="\$VIRKI_PORTAL_HOSTNAME" VIRKI_HUB_HOSTNAME="\$VIRKI_HUB_HOSTNAME" npm run build\s*$/mu,
    'the validated public origin and surface hostnames must be present during Next build');
  assert.match(dockerfile, /^RUN node scripts\/assert-oidc-build-host\.mjs "\$VIRKI_PORTAL_HOSTNAME" "\$VIRKI_HUB_HOSTNAME"\s*$/mu,
    'the actual built Next routes manifest and configured RP pair must be verified before accepting the image');
});

test('the actual Dockerfile build-arg validator requires a valid public host and distinct surface hosts', () => {
  const validator = /RUN node -e '([^'\r\n]+)' "\$VIRKI_PORTAL_HOSTNAME" "\$VIRKI_HUB_HOSTNAME" "\$VIRKI_PUBLIC_SITE_HOSTNAME"/u.exec(dockerfile)?.[1];
  assert.ok(validator, 'missing executable Dockerfile hostname validator');
  for (const [portal, hub, publicSite, allowed] of [
    ['portal.biel.dev.br', 'hub.biel.dev.br', 'biel.dev.br', true],
    ['portal-pr88-temp-20261102.biel.dev.br', 'hub-pr88-temp-20261102.biel.dev.br', 'biel.dev.br', true],
    ['portal.example.test', 'hub.example.test', 'www.example.test', true],
    ['', 'hub.example.test', 'example.test', false],
    ['portal.example.test', '', 'example.test', false],
    ['portal.example.test', 'hub.example.test', '', false],
    ['portal.example.test', 'portal.example.test', 'example.test', false],
    ['portal.example.test', 'hub.portal.example.test', 'example.test', false],
    ['PORTAL.BIEL.DEV.BR', 'hub.example.test', 'example.test', false],
    ['portal..biel.dev.br', 'hub.example.test', 'example.test', false],
    ['portal.biel.dev.br:443', 'hub.example.test', 'example.test', false],
    ['portal.biel.dev.br/path', 'hub.example.test', 'example.test', false],
    ['localhost', 'hub.example.test', 'example.test', false],
    ['portal.example.test', 'hub.example.test', '192.0.2.1', false],
    ['portal.example.test', 'hub.example.test', 'www..example.test', false],
    ['portal.example.test', 'hub.example.test', 'www.example.test:443', false],
    ['portal.example.test', 'hub.example.test', 'a'.repeat(254), false],
  ]) {
    const actual = spawnSync(process.execPath, ['-e', validator, portal, hub, publicSite], {
      encoding: 'utf8', timeout: 5000, shell: false,
    });
    assert.equal(actual.status === 0, allowed, `unexpected build hostname validator result for ${portal} / ${hub} / ${publicSite}: ${actual.stderr}`);
  }
});

test('OIDC Next rewrites are scoped to the exact configured portal host', async () => {
  const { default: config } = await import('../apps/hub/next.config.mjs');
  const priorPortal = process.env.VIRKI_PORTAL_HOSTNAME;
  const priorHub = process.env.VIRKI_HUB_HOSTNAME;
  const priorProxy = process.env.VIRKI_OIDC_PROXY_URL;
  const priorNodeEnv = process.env.NODE_ENV;
  try {
    delete process.env.VIRKI_OIDC_PROXY_URL;
    process.env.NODE_ENV = 'test';
    process.env.VIRKI_HUB_HOSTNAME = 'hub.example.test';
    for (const host of ['portal.biel.dev.br', 'portal-pr88-temp-20261102.biel.dev.br']) {
      process.env.VIRKI_PORTAL_HOSTNAME = host;
      const routes = await config.rewrites();
      assert.ok(routes.length >= 8);
      for (const route of routes) {
        assert.deepEqual(route.has, [{ type: 'host', value: host.replaceAll('.', String.raw`\.`) }]);
        assert.match(route.destination, /^http:\/\/oidc-issuer:3003\//u);
        const routeHostMatcher = new RegExp(`^${route.has[0].value}$`, 'u');
        assert.equal(routeHostMatcher.test(host), true, 'the exact Portal host must match');
        assert.equal(routeHostMatcher.test(host.replace('.biel.', 'xbiel.')), false,
          'a different host must not match the OIDC rewrite');
      }
      assert.ok(routes.some((route) => route.source === '/.well-known/:path*'));
      assert.ok(routes.some((route) => route.source === '/jwks'));
      assert.ok(routes.some((route) => route.source === '/auth'));
    }
  } finally {
    if (priorPortal === undefined) delete process.env.VIRKI_PORTAL_HOSTNAME;
    else process.env.VIRKI_PORTAL_HOSTNAME = priorPortal;
    if (priorHub === undefined) delete process.env.VIRKI_HUB_HOSTNAME;
    else process.env.VIRKI_HUB_HOSTNAME = priorHub;
    if (priorProxy === undefined) delete process.env.VIRKI_OIDC_PROXY_URL;
    else process.env.VIRKI_OIDC_PROXY_URL = priorProxy;
    if (priorNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = priorNodeEnv;
  }
});
