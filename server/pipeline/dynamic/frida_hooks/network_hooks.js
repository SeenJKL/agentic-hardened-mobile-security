// pipeline/dynamic/frida_hooks/network_hooks.js
// Intercepts all HTTP traffic from OkHttp/Retrofit in the Android app.
// Works for any app using OkHttp3 — no hardcoded class names.
//
// Captures:
//   - Request: method, URL, headers, body
//   - Response: status code, body
//   - TLS: certificate info, pinning bypass attempts
//
// Usage:
//   frida -U -f com.vulnlab.client -l network_hooks.js --no-pause

"use strict";

Java.perform(function () {
  // ── SSL bypass — trust all certs ──────────────────────────────────────
  // Bypasses certificate validation so the app can connect even if
  // the server cert doesn't match. Required when cert.pem is self-signed.
  try {
    var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");

    var TrustAll = Java.registerClass({
      name: "com.research.TrustAll",
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function (chain, authType) {},
        checkServerTrusted: function (chain, authType) {},
        getAcceptedIssuers: function () {
          return [];
        },
      },
    });

    var tm = TrustAll.$new();
    var sslCtx = SSLContext.getInstance("TLS");
    sslCtx.init(null, [tm], null);

    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "SSL.bypass_installed",
        payload: {},
        ts: Date.now(),
      }),
    );
  } catch (e) {
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "SSL.bypass_failed",
        payload: { error: e.toString() },
        ts: Date.now(),
      }),
    );
  }

  // ── Certificate pinning bypass ────────────────────────────────────────
  try {
    var CertificatePinner = Java.use("okhttp3.CertificatePinner");
    CertificatePinner.check.overload(
      "java.lang.String",
      "java.util.List",
    ).implementation = function (host, certs) {
      send(
        JSON.stringify({
          hook_type: "tls",
          api_name: "CertPin.bypassed",
          payload: { host: host },
          ts: Date.now(),
        }),
      );
      // return without throwing = bypass
    };
  } catch (e) {}

  // ── HostnameVerifier bypass ───────────────────────────────────────────
  try {
    var OkHostnameVerifier = Java.use(
      "okhttp3.internal.tls.OkHostnameVerifier",
    );
    OkHostnameVerifier.verify.overload(
      "java.lang.String",
      "javax.net.ssl.SSLSession",
    ).implementation = function (host, session) {
      return true;
    };
  } catch (e) {}

  // ── OkHttp3 interceptor chain — catches ALL requests sync+async ──────
  // Hook at the chain level — more reliable than RealCall for Retrofit
  try {
    var Chain = Java.use("okhttp3.internal.http.RealInterceptorChain");
    Chain.proceed.overload("okhttp3.Request").implementation = function (req) {
      var url = req.url().toString();
      var method = req.method();
      var body = _readBody(req.body());
      var hdrs = _headersToObj(req.headers());

      // Only log app→server traffic (skip internal OkHttp calls)
      if (
        url.indexOf("10.0.2.2") >= 0 ||
        url.indexOf("localhost") >= 0 ||
        url.indexOf("192.168") >= 0
      ) {
        send(
          JSON.stringify({
            hook_type: "network",
            api_name: "request",
            payload: { method: method, url: url, body: body, headers: hdrs },
            ts: Date.now(),
          }),
        );
      }

      var resp = this.proceed(req);

      if (
        url.indexOf("10.0.2.2") >= 0 ||
        url.indexOf("localhost") >= 0 ||
        url.indexOf("192.168") >= 0
      ) {
        try {
          var rb = resp.peekBody(10000);
          send(
            JSON.stringify({
              hook_type: "network",
              api_name: "response",
              payload: {
                method: method,
                url: url,
                status: resp.code(),
                body: rb ? rb.string().substring(0, 2000) : "",
              },
              ts: Date.now(),
            }),
          );
        } catch (e) {}
      }

      return resp;
    };
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "InterceptorChain hooked",
        payload: {},
        ts: Date.now(),
      }),
    );
  } catch (e) {
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "InterceptorChain.failed",
        payload: { error: e.toString() },
        ts: Date.now(),
      }),
    );
  }

  // ── OkHttp3 RealCall.execute (sync fallback) ──────────────────────────
  try {
    var RealCall = Java.use("okhttp3.RealCall");
    RealCall.execute.implementation = function () {
      var req = this.request();
      var url = req.url().toString();
      var method = req.method();
      var body = _readBody(req.body());

      send(
        JSON.stringify({
          hook_type: "network",
          api_name: "request",
          payload: {
            method: method,
            url: url,
            body: body,
            headers: _headersToObj(req.headers()),
          },
          ts: Date.now(),
        }),
      );

      var resp = this.execute();

      try {
        var rb = resp.peekBody(10000);
        send(
          JSON.stringify({
            hook_type: "network",
            api_name: "response",
            payload: {
              method: method,
              url: url,
              status: resp.code(),
              body: rb ? rb.string().substring(0, 2000) : "",
            },
            ts: Date.now(),
          }),
        );
      } catch (e) {}

      return resp;
    };
  } catch (e) {
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "RealCall.execute.failed",
        payload: { error: e.toString() },
        ts: Date.now(),
      }),
    );
  }

  // ── OkHttp3 RealCall.enqueue (async — used by Retrofit) ──────────────
  try {
    var RealCall2 = Java.use("okhttp3.RealCall");
    var Callback = Java.use("okhttp3.Callback");

    RealCall2.enqueue.implementation = function (callback) {
      var req = this.request();
      var url = req.url().toString();
      var method = req.method();
      var body = _readBody(req.body());

      send(
        JSON.stringify({
          hook_type: "network",
          api_name: "request",
          payload: {
            method: method,
            url: url,
            body: body,
            headers: _headersToObj(req.headers()),
          },
          ts: Date.now(),
        }),
      );

      var wrapped = Java.implement(Callback, {
        onFailure: function (call, e) {
          send(
            JSON.stringify({
              hook_type: "network",
              api_name: "response_error",
              payload: { url: url, error: e.getMessage() },
              ts: Date.now(),
            }),
          );
          callback.onFailure(call, e);
        },
        onResponse: function (call, resp) {
          try {
            var rb2 = resp.peekBody(10000);
            send(
              JSON.stringify({
                hook_type: "network",
                api_name: "response",
                payload: {
                  method: method,
                  url: url,
                  status: resp.code(),
                  body: rb2 ? rb2.string().substring(0, 2000) : "",
                },
                ts: Date.now(),
              }),
            );
          } catch (e2) {}
          callback.onResponse(call, resp);
        },
      });
      this.enqueue(wrapped);
    };
  } catch (e) {
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "RealCall.enqueue.failed",
        payload: { error: e.toString() },
        ts: Date.now(),
      }),
    );
  }

  // ── Helpers ───────────────────────────────────────────────────────────
  function _readBody(body) {
    if (!body) return "";
    try {
      var buf = Java.use("okio.Buffer").$new();
      body.writeTo(buf);
      return buf.readUtf8().substring(0, 2000);
    } catch (e) {
      return "";
    }
  }

  function _headersToObj(headers) {
    var obj = {};
    try {
      var names = headers.names();
      var it = names.iterator();
      while (it.hasNext()) {
        var name = it.next().toString();
        var val = headers.get(name);
        if (name.toLowerCase() === "authorization" && val && val.length > 20) {
          val = val.substring(0, 20) + "...";
        }
        obj[name] = val;
      }
    } catch (e) {}
    return obj;
  }

  send(
    JSON.stringify({
      hook_type: "system",
      api_name: "network_hooks_loaded",
      payload: { status: "ok" },
      ts: Date.now(),
    }),
  );
});

Java.perform(function () {
  // ── OkHttp3: RealCall.execute() ───────────────────────────────────────
  // Intercepts synchronous HTTP calls
  try {
    var RealCall = Java.use("okhttp3.RealCall");
    RealCall.execute.implementation = function () {
      var req = this.request();
      var url = req.url().toString();
      var method = req.method();
      var body = "";

      try {
        var reqBody = req.body();
        if (reqBody) {
          var buf = Java.use("okio.Buffer").$new();
          reqBody.writeTo(buf);
          body = buf.readUtf8();
        }
      } catch (e) {}

      send(
        JSON.stringify({
          hook_type: "network",
          api_name: "OkHttp.request",
          payload: {
            method: method,
            url: url,
            body: body.substring(0, 1000),
            headers: _headersToObj(req.headers()),
          },
          ts: Date.now(),
        }),
      );

      var resp = this.execute();

      try {
        var respBody = resp.peekBody(10000);
        send(
          JSON.stringify({
            hook_type: "network",
            api_name: "OkHttp.response",
            payload: {
              url: url,
              status: resp.code(),
              body: respBody ? respBody.string().substring(0, 1000) : "",
            },
            ts: Date.now(),
          }),
        );
      } catch (e) {}

      return resp;
    };
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "OkHttp.RealCall hooked",
        payload: {},
        ts: Date.now(),
      }),
    );
  } catch (e) {
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "OkHttp.RealCall.hook_failed",
        payload: { error: e.toString() },
        ts: Date.now(),
      }),
    );
  }

  // ── OkHttp3: RealCall.enqueue() ───────────────────────────────────────
  // Intercepts async HTTP calls (Retrofit uses these)
  try {
    var RealCall2 = Java.use("okhttp3.RealCall");
    var Callback = Java.use("okhttp3.Callback");
    RealCall2.enqueue.implementation = function (callback) {
      var req = this.request();
      var url = req.url().toString();
      var method = req.method();
      var body = "";
      try {
        var reqBody = req.body();
        if (reqBody) {
          var buf2 = Java.use("okio.Buffer").$new();
          reqBody.writeTo(buf2);
          body = buf2.readUtf8();
        }
      } catch (e) {}

      send(
        JSON.stringify({
          hook_type: "network",
          api_name: "OkHttp.async_request",
          payload: {
            method: method,
            url: url,
            body: body.substring(0, 1000),
            headers: _headersToObj(req.headers()),
          },
          ts: Date.now(),
        }),
      );

      // Wrap callback to capture response
      var wrappedCallback = Java.implement(Callback, {
        onFailure: function (call, e) {
          send(
            JSON.stringify({
              hook_type: "network",
              api_name: "OkHttp.async_failure",
              payload: { url: url, error: e.getMessage() },
              ts: Date.now(),
            }),
          );
          callback.onFailure(call, e);
        },
        onResponse: function (call, resp) {
          try {
            var respBody2 = resp.peekBody(10000);
            send(
              JSON.stringify({
                hook_type: "network",
                api_name: "OkHttp.async_response",
                payload: {
                  url: url,
                  status: resp.code(),
                  body: respBody2 ? respBody2.string().substring(0, 1000) : "",
                },
                ts: Date.now(),
              }),
            );
          } catch (e2) {}
          callback.onResponse(call, resp);
        },
      });
      this.enqueue(wrappedCallback);
    };
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "OkHttp.enqueue hooked",
        payload: {},
        ts: Date.now(),
      }),
    );
  } catch (e) {
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "OkHttp.enqueue.hook_failed",
        payload: { error: e.toString() },
        ts: Date.now(),
      }),
    );
  }

  // ── Certificate pinning bypass ────────────────────────────────────────
  // Logs when pinning is checked and bypasses if needed for research
  try {
    var CertificatePinner = Java.use("okhttp3.CertificatePinner");
    CertificatePinner.check.overload(
      "java.lang.String",
      "java.util.List",
    ).implementation = function (host, certs) {
      send(
        JSON.stringify({
          hook_type: "tls",
          api_name: "CertificatePinner.check",
          payload: { host: host, cert_count: certs.size() },
          ts: Date.now(),
        }),
      );
      // Remove next line to enforce pinning; keep to bypass for research
      return; // bypass cert pinning
    };
    send(
      JSON.stringify({
        hook_type: "system",
        api_name: "CertPinner bypassed",
        payload: {},
        ts: Date.now(),
      }),
    );
  } catch (e) {
    // App may not use CertificatePinner — not an error
  }

  // ── HostnameVerifier bypass ───────────────────────────────────────────
  try {
    var OkHostnameVerifier = Java.use(
      "okhttp3.internal.tls.OkHostnameVerifier",
    );
    OkHostnameVerifier.verify.overload(
      "java.lang.String",
      "javax.net.ssl.SSLSession",
    ).implementation = function (host, session) {
      send(
        JSON.stringify({
          hook_type: "tls",
          api_name: "HostnameVerifier.verify",
          payload: { host: host },
          ts: Date.now(),
        }),
      );
      return true; // bypass for research
    };
  } catch (e) {}

  // ── Helper: headers → plain object ───────────────────────────────────
  function _headersToObj(headers) {
    var obj = {};
    try {
      var names = headers.names();
      var it = names.iterator();
      while (it.hasNext()) {
        var name = it.next().toString();
        // Redact auth tokens in logs (keep first 10 chars)
        var val = headers.get(name);
        if (name.toLowerCase() === "authorization" && val && val.length > 15) {
          val = val.substring(0, 15) + "...";
        }
        obj[name] = val;
      }
    } catch (e) {}
    return obj;
  }

  send(
    JSON.stringify({
      hook_type: "system",
      api_name: "network_hooks_loaded",
      payload: {},
      ts: Date.now(),
    }),
  );
});
