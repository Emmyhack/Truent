"use strict";

/**
 * The proxy to route release downloads through, from the standard
 * environment variables, or `undefined` for a direct connection.
 *
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {string | undefined}
 */
function proxyUrl(env = process.env) {
  return env.HTTPS_PROXY || env.HTTP_PROXY || undefined;
}

/**
 * An `https.Agent` that tunnels through the configured proxy, or `undefined`
 * when no proxy is set.
 *
 * `https-proxy-agent` is ESM-only from v8 on, so it is loaded with a dynamic
 * `import()`, which works from CommonJS. It is loaded only when a proxy is
 * actually configured, so direct installs never touch it.
 *
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {Promise<import("https").Agent | undefined>}
 */
async function proxyAgent(env = process.env) {
  const url = proxyUrl(env);
  if (!url) return undefined;
  const { HttpsProxyAgent } = await import("https-proxy-agent");
  return new HttpsProxyAgent(url);
}

module.exports = { proxyUrl, proxyAgent };
