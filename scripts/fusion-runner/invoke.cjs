// Mounted read-only. The client may only select a precompiled literal call by number.
const http = require("node:http");
const calls = require("./calls.json");
const stable = (_, obj) =>
  obj && typeof obj === "object" && !Array.isArray(obj)
    ? Object.fromEntries(
        Object.keys(obj)
          .sort()
          .map((k) => [k, obj[k]]),
      )
    : obj;
http
  .createServer(async (request, response) => {
    function send(code, body) {
      const data = JSON.stringify(body);
      response.writeHead(code, { "Content-Type": "application/json" });
      response.end(data);
    }
    if (request.method !== "POST" || request.url !== "/invoke")
      return send(request.url === "/" ? 200 : 404, {});
    try {
      let raw = "";
      for await (const part of request) {
        raw += part;
        if (raw.length > 1024) throw Error();
      }
      const { id } = JSON.parse(raw);
      if (!Number.isInteger(id) || id < 0 || id >= calls.length) throw Error();
      const call = calls[id];
      let lib;
      try {
        lib = require("/source");
      } catch (err) {
        if (err.code !== "ERR_REQUIRE_ESM") throw err;
        lib = await import(require.resolve("/source"));
      }
      const fn = call.callable ? (typeof lib === "function" ? lib : lib.default)
        : Object.hasOwn(lib, call.method) ? lib[call.method] : undefined;
      if (typeof fn !== "function") throw TypeError();
      const result = await fn.apply(call.callable ? undefined : lib, call.args);
      send(200, {
        value: call.canonical ? JSON.stringify(result, stable) : result,
      });
    } catch (err) {
      response.setHeader("X-YZ-Invocation-Error", "1");
      send(422, { error: err.name });
    }
  })
  .listen(8080, "0.0.0.0");
