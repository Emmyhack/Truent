const http = require("http");
const { proxyUrl, proxyAgent } = require("../lib/proxy");

describe("proxy", () => {
  test("no proxy variables means a direct connection", async () => {
    expect(proxyUrl({})).toBeUndefined();
    await expect(proxyAgent({})).resolves.toBeUndefined();
  });

  test("HTTPS_PROXY wins over HTTP_PROXY", () => {
    expect(
      proxyUrl({ HTTPS_PROXY: "http://secure:8443", HTTP_PROXY: "http://plain:8080" })
    ).toBe("http://secure:8443");
    expect(proxyUrl({ HTTP_PROXY: "http://plain:8080" })).toBe("http://plain:8080");
  });

  test("a configured proxy yields an agent that targets it", async () => {
    const agent = await proxyAgent({ HTTPS_PROXY: "http://proxy.internal:3128" });
    expect(agent).toBeInstanceOf(http.Agent);
    expect(agent.proxy.hostname).toBe("proxy.internal");
    expect(agent.proxy.port).toBe("3128");
  });
});
