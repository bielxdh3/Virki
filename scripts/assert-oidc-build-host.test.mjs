import assert from 'node:assert/strict';
import test from 'node:test';
import { assertConfiguredSurfaceHostnames, assertOidcBuildHost } from './assert-oidc-build-host.mjs';

const productionHost = 'portal.biel.dev.br';
const productionHubHost = 'hub.biel.dev.br';
const stagingHost = 'portal-pr88-temp-20261102.biel.dev.br';
const stagingHubHost = 'hub-pr88-temp-20261102.biel.dev.br';
const pinnedRoutes = [
  ['/.well-known/:path*', String.raw`^/\.well-known(?:/((?:[^/]+?)(?:/(?:[^/]+?))*))?(?:/)?$`],
  ['/auth', '^/auth(?:/)?$'],
  ['/auth/:uid', '^/auth(?:/([^/]+?))(?:/)?$'],
  ['/token', '^/token(?:/)?$'],
  ['/token/revocation', '^/token/revocation(?:/)?$'],
  ['/jwks', '^/jwks(?:/)?$'],
  ['/me', '^/me(?:/)?$'],
  ['/session/end', '^/session/end(?:/)?$'],
  ['/session/end/:path*', String.raw`^/session/end(?:/((?:[^/]+?)(?:/(?:[^/]+?))*))?(?:/)?$`],
  ['/interaction/:path*', String.raw`^/interaction(?:/((?:[^/]+?)(?:/(?:[^/]+?))*))?(?:/)?$`],
  ['/resume/:path*', String.raw`^/resume(?:/((?:[^/]+?)(?:/(?:[^/]+?))*))?(?:/)?$`],
];
const routesFor = (host) => pinnedRoutes.map(([source, regex]) => ({
  source, has: [{ type: 'host', value: host.replaceAll('.', String.raw`\.`) }],
  regex,
  destination: `http://oidc-issuer:3003${source}`,
}));
const manifest = (host) => ({
  rewrites: { beforeFiles: [], afterFiles: routesFor(host), fallback: [] },
});

test('built manifest is accepted only for matching configured Portal and Hub hosts', () => {
  assert.equal(assertOidcBuildHost(manifest(productionHost), productionHost, productionHubHost), true);
  assert.equal(assertOidcBuildHost(manifest(stagingHost), stagingHost, stagingHubHost), true);
  assert.throws(() => assertOidcBuildHost(manifest(productionHost), stagingHost, stagingHubHost), /host.*mismatch/u);
  assert.throws(() => assertOidcBuildHost(manifest(stagingHost), productionHost, productionHubHost), /host.*mismatch/u);
});

test('fail closed on missing, repeated, wildcard or cross-host OIDC route', () => {
  const good = routesFor(stagingHost);
  const tryRoutes = (routes) => assertOidcBuildHost({ rewrites: routes }, stagingHost, stagingHubHost);
  assert.throws(() => tryRoutes(good.map((route, index) => index === 0
    ? { ...route, regex: '^/.*$' } : route)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((route, index) => index === 0
    ? { ...route, regex: '^/not-oidc$' } : route)), /mismatch/u);
  assert.throws(() => tryRoutes(good.slice(1)), /unexpected rewrite count/u);
  assert.throws(() => tryRoutes([...good, good[0]]), /unexpected rewrite count/u);
  assert.throws(() => tryRoutes([...good, { source: '/:path*',
    has: [{ type: 'host', value: '.*' }],
    destination: 'http://evil.invalid/:path*' }]), /unexpected rewrite count/u);
  assert.throws(() => assertOidcBuildHost({
    rewrites: { beforeFiles: [{ source: '/:path*',
      has: [{ type: 'host', value: '.*' }],
      destination: 'http://evil.invalid/:path*' }],
      afterFiles: good, fallback: [] },
  }, stagingHost, stagingHubHost), /unexpected rewrite count/u);
  assert.throws(() => assertOidcBuildHost({
    rewrites: { beforeFiles: [], afterFiles: good,
      fallback: [{ source: '/:path*', destination: 'http://evil.invalid/:path*' }] },
  }, stagingHost, stagingHubHost), /unexpected rewrite count/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? { ...r, has: [] } : r)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? { ...r, has: [{ type: 'host', value: 'hub.biel.dev.br' }] } : r)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? { ...r, has: [{ type: 'host', value: stagingHost }] } : r)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? {
    ...r, missing: [{ type: 'header', key: 'x-optional-oidc-header', value: '.*' }],
  } : r)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? { ...r, locale: false } : r)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? {
    ...r, has: [{ type: 'host', value: stagingHost.replaceAll('.', String.raw`\.`), key: 'unexpected' }],
  } : r)), /mismatch/u);
  assert.throws(() => tryRoutes(good.map((r, i) => i === 0 ? { ...r, destination: 'http://evil.test/.well-known/:path*' } : r)), /mismatch/u);
  assert.throws(() => assertOidcBuildHost({}, stagingHost, stagingHubHost), /unavailable/u);
});

test('reject missing or invalid Portal and Hub host arguments and overlapping RP scopes', () => {
  for (const host of ['localhost', 'foo..example.com',
    'Portal.Example.com', '*.example.com', 'foo.example.com:3001',
    'foo.example.com/path', 'a'.repeat(254)]) {
    assert.throws(() => assertOidcBuildHost(manifest(stagingHost), host, stagingHubHost), /invalid portal hostname/u);
    assert.throws(() => assertOidcBuildHost(manifest(stagingHost), stagingHost, host), /invalid hub hostname/u);
  }
  assert.throws(() => assertOidcBuildHost(manifest(stagingHost), '', stagingHubHost), /VIRKI_PORTAL_HOSTNAME is required/u);
  assert.throws(() => assertOidcBuildHost(manifest(stagingHost), stagingHost), /VIRKI_HUB_HOSTNAME is required/u);
  assert.throws(() => assertConfiguredSurfaceHostnames('portal.example.test', undefined), /VIRKI_HUB_HOSTNAME is required/u);
  assert.throws(() => assertConfiguredSurfaceHostnames('auth.example.test', 'hub.auth.example.test'), /non-overlapping/u);
  assert.doesNotThrow(() => assertConfiguredSurfaceHostnames('portal.example.test', 'hub.example.test'));
});
