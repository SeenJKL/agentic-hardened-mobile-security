/**
 * VulnLab Frida Hooks — Phase D
 *
 * 1. SSL unpinning       — bypass OkHttp CertificatePinner
 * 2. Activity discovery  — track foreground Activity per request
 * 3. Method hooks        — capture args/return on VulnLab Kotlin methods
 * 4. OkHttp hook         — capture request/response at Kotlin layer
 * 5. Neo4j writer        — send ExecutionNode via HTTP to a local relay
 *
 * Usage:
 *   frida -U -f com.vulnlab.client -l injection_hooks.js --no-pause
 *
 * Neo4j relay must be running:
 *   python frida_relay.py --neo4j bolt://localhost:7687
 */

"use strict";

// ── Config ────────────────────────────────────────────────────────────────────

const APP_PKG = "com.vulnlab.client";
// Change to 'classrename' when running against obfuscated APK
const OBFUSC_TECH = "original";
// SERVER_HOST resolved dynamically from app traffic

// ── Helpers ───────────────────────────────────────────────────────────────────

function ts() {
  return Date.now();
}

function sendExecution(data) {
  data.obfuscTech = OBFUSC_TECH;
  data.timestamp = ts();
  send(data); // Frida built-in — received by the Python host script
}

function safeStr(val) {
  try {
    if (val === null || val === undefined) return "null";
    return val.toString().substring(0, 200);
  } catch (e) {
    return "<unreadable>";
  }
}

// ── 1. SSL unpinning ──────────────────────────────────────────────────────────

function unpinSSL() {
  // Layer 1: OkHttp CertificatePinner
  try {
    var CertificatePinner = Java.use("com.android.okhttp.CertificatePinner");
    CertificatePinner.check.overload(
      "java.lang.String",
      "java.util.List",
    ).implementation = function (hostname, certs) {
      sendExecution({
        type: "ssl_unpin",
        className: "CertificatePinner",
        method: "check",
        args: [hostname],
        result: "bypassed",
      });
    };
  } catch (e) {}

  // Layer 2: Conscrypt TrustManagerImpl - the actual validator on Android
  try {
    var TrustManagerImpl = Java.use(
      "com.android.org.conscrypt.TrustManagerImpl",
    );
    TrustManagerImpl.checkTrusted.overloads.forEach(function (overload) {
      overload.implementation = function () {
        return Java.use("java.util.ArrayList").$new();
      };
    });
  } catch (e) {}

  // Layer 3: verifyChain (older Android versions)
  try {
    var TrustManagerImpl2 = Java.use(
      "com.android.org.conscrypt.TrustManagerImpl",
    );
    TrustManagerImpl2.verifyChain.implementation = function (
      untrustedChain,
      trustAnchorChain,
      host,
      clientAuth,
      ocspData,
      tlsSctData,
    ) {
      return untrustedChain;
    };
  } catch (e) {}

  // Layer 4: X509TrustManagerExtensions
  try {
    var X509Ext = Java.use("android.net.http.X509TrustManagerExtensions");
    X509Ext.checkServerTrusted.implementation = function (
      chain,
      authType,
      host,
    ) {
      return Java.use("java.util.ArrayList").$new();
    };
  } catch (e) {}

  // Layer 5: Enumerate and patch all loaded TrustManager instances
  try {
    Java.choose("com.android.org.conscrypt.TrustManagerImpl", {
      onMatch: function (instance) {
        try {
          instance.checkServerTrusted.overloads.forEach(function (o) {
            o.implementation = function () {};
          });
        } catch (e) {}
      },
      onComplete: function () {},
    });
  } catch (e) {}

  // Layer 6: OkHttp HostnameVerifier
  try {
    var OkHostnameVerifier = Java.use(
      "com.android.okhttp.internal.tls.OkHostnameVerifier",
    );
    OkHostnameVerifier.verify.overload(
      "java.lang.String",
      "javax.net.ssl.SSLSession",
    ).implementation = function (hostname, session) {
      return true;
    };
  } catch (e) {}
}

// ── 2. Activity discovery ─────────────────────────────────────────────────────

var currentActivity = "unknown";

function hookActivityLifecycle() {
  try {
    var Activity = Java.use("android.app.Activity");

    Activity.onResume.implementation = function () {
      currentActivity = this.getClass().getName();
      sendExecution({
        type: "activity_resume",
        className: currentActivity,
        method: "onResume",
        args: [],
        result: "foreground",
      });
      this.onResume();
    };

    Activity.onPause.implementation = function () {
      sendExecution({
        type: "activity_pause",
        className: this.getClass().getName(),
        method: "onPause",
        args: [],
        result: "background",
      });
      this.onPause();
    };
  } catch (e) {}
}

// ── 3. MainActivity method hooks ──────────────────────────────────────────────

function hookMainActivity() {
  try {
    var MainActivity = Java.use("com.vulnlab.client.ui.MainActivity");

    // Hook all methods dynamically
    var methods = MainActivity.class.getDeclaredMethods();
    methods.forEach(function (method) {
      var methodName = method.getName();
      try {
        MainActivity[methodName].overloads.forEach(function (overload) {
          overload.implementation = function () {
            var args = Array.prototype.slice.call(arguments).map(safeStr);

            var result = this[methodName].apply(this, arguments);

            sendExecution({
              type: "method_call",
              className: "MainActivity",
              method: methodName,
              args: args,
              result: safeStr(result),
              activity: currentActivity,
            });

            return result;
          };
        });
      } catch (e) {
        // Some methods can't be hooked — skip silently
      }
    });
  } catch (e) {}
}

// ── 4. OkHttp hook via Interceptor (added after NetworkClient.init) ───────────
// The app bundles okhttp3 inside the APK. We add a logging interceptor
// via reflection after NetworkClient.init() sets up the OkHttpClient.

function hookOkHttp() {
  // Try hooking okhttp3 classes — they may be loaded lazily after init()
  // We try multiple times with a delay
  var attempts = 0;
  function tryHook() {
    attempts++;
    try {
      var RealCall = Java.use("okhttp3.RealCall");
      RealCall.execute.implementation = function () {
        var req = this.request();
        var url = req.url().toString();
        var method = req.method();
        var body = "";
        try {
          var rb = req.body();
          if (rb) {
            var buf = Java.use("okio.Buffer").$new();
            rb.writeTo(buf);
            body = buf.readUtf8().substring(0, 500);
          }
        } catch (e) {}
        var resp = this.execute();
        var status = resp.code();
        var respBody = "";
        try {
          var pb = resp.peekBody(2000);
          if (pb) respBody = pb.string();
        } catch (e) {}
        sendExecution({
          type: "http_request",
          className: "RealCall",
          method: "execute",
          args: [method, url, body],
          result: status.toString(),
          respBody: respBody.substring(0, 500),
          activity: currentActivity,
        });
        return resp;
      };
    } catch (e) {
      if (attempts < 5) {
        setTimeout(tryHook, 2000);
      } else {
        hookHttpsURLConnection();
      }
    }
  }
  tryHook();
}

function hookHttpsURLConnection() {
  // Fallback: hook javax.net.ssl.HttpsURLConnection
  try {
    var URL = Java.use("java.net.URL");
    URL.openConnection.overload().implementation = function () {
      var url = this.toString();
      var conn = this.openConnection();
      sendExecution({
        type: "http_request",
        className: "URL",
        method: "openConnection",
        args: ["?", url, ""],
        result: "connecting",
        respBody: "",
        activity: currentActivity,
      });
      return conn;
    };
  } catch (e) {}
}

// ── 5. NetworkClient hooks ────────────────────────────────────────────────────

function hookNetworkClient() {
  try {
    var NetworkClient = Java.use("com.vulnlab.client.api.NetworkClient");

    NetworkClient.init.implementation = function (context) {
      // Call original init first — sets up Retrofit + OkHttpClient
      this.init(context);

      // After init, try to hook okhttp3 which is now loaded
      try {
        var RealCall = Java.use("okhttp3.RealCall");
        RealCall.execute.implementation = function () {
          var req = this.request();
          var url = req.url().toString();
          var method = req.method();
          var body = "";
          try {
            var rb = req.body();
            if (rb) {
              var buf = Java.use("okio.Buffer").$new();
              rb.writeTo(buf);
              body = buf.readUtf8().substring(0, 500);
            }
          } catch (e) {}
          var resp = this.execute();
          var status = resp.code();
          var respBody = "";
          try {
            var pb = resp.peekBody(2000);
            if (pb) respBody = pb.string();
          } catch (e) {}
          sendExecution({
            type: "http_request",
            className: "RealCall",
            method: "execute",
            args: [method, url, body],
            result: status.toString(),
            respBody: respBody.substring(0, 500),
            activity: currentActivity,
          });
          return resp;
        };
      } catch (e2) {}

      // Also hook enqueue (async calls used by Retrofit coroutines)
      try {
        var RealCall2 = Java.use("okhttp3.RealCall");
        var Callback = Java.use("okhttp3.Callback");
        RealCall2.enqueue.implementation = function (callback) {
          var req = this.request();
          var url = req.url().toString();
          var method = req.method();
          var body = "";
          try {
            var rb2 = req.body();
            if (rb2) {
              var buf2 = Java.use("okio.Buffer").$new();
              rb2.writeTo(buf2);
              body = buf2.readUtf8().substring(0, 500);
            }
          } catch (e) {}
          sendExecution({
            type: "http_request",
            className: "RealCall",
            method: "enqueue",
            args: [method, url, body],
            result: "async",
            respBody: "",
            activity: currentActivity,
          });
          // Wrap callback to capture response
          var wrapped = Java.implement(Callback, {
            onFailure: function (call, e) {
              sendExecution({
                type: "http_request",
                className: "RealCall",
                method: "enqueue_error",
                args: [method, url, ""],
                result: "error: " + e.getMessage(),
                respBody: "",
                activity: currentActivity,
              });
              callback.onFailure(call, e);
            },
            onResponse: function (call, resp) {
              var respBody2 = "";
              var status2 = resp.code();
              try {
                var pb2 = resp.peekBody(2000);
                if (pb2) respBody2 = pb2.string();
              } catch (e) {}
              sendExecution({
                type: "http_request",
                className: "RealCall",
                method: "enqueue_response",
                args: [method, url, body],
                result: status2.toString(),
                respBody: respBody2.substring(0, 500),
                activity: currentActivity,
              });
              callback.onResponse(call, resp);
            },
          });
          this.enqueue(wrapped);
        };
      } catch (e3) {}

      sendExecution({
        type: "network_client_init",
        className: "NetworkClient",
        method: "init",
        args: ["hooks installed"],
        result: "success",
      });
    };
  } catch (e) {}
}

// ── Entry point ───────────────────────────────────────────────────────────────

Java.perform(function () {
  unpinSSL();
  hookActivityLifecycle();
  hookMainActivity();
  hookOkHttp();
  hookNetworkClient();
});

// ── RPC exports — required by auto_dynamic_runner.py ─────────────────────────
// These are called via script.exports_sync.inject_activity(className, payload)

// INJECTIONS registry — populated by generated_{app_id}_{tech}.js
// which is loaded BEFORE this file. Do not overwrite existing entries.
if (typeof INJECTIONS === "undefined") {
  var INJECTIONS = {};
}
// Signal whether we have app-specific hooks
var _hasGeneratedHooks = Object.keys(INJECTIONS).length > 0;
send(
  JSON.stringify({
    hook_type: "system",
    api_name: "injections_registered",
    payload: {
      count: Object.keys(INJECTIONS).length,
      keys: Object.keys(INJECTIONS),
    },
    ts: Date.now(),
  }),
);

rpc.exports = {
  injectActivity: function (className, payload) {
    return new Promise(function (resolve) {
      Java.perform(function () {
        var shortName = className.split(".").pop();

        if (INJECTIONS[shortName]) {
          // Run INJECTIONS handler on UI thread to allow View operations
          try {
            Java.choose(className, {
              onMatch: function (activity) {
                try {
                  var Handler = Java.use("android.os.Handler");
                  var Looper = Java.use("android.os.Looper");
                  var handler = Handler.$new(Looper.getMainLooper());
                  var InjRunClass = Java.registerClass({
                    name: "com.research.IR_" + shortName + "_" + Date.now(),
                    implements: [Java.use("java.lang.Runnable")],
                    methods: {
                      run: function () {
                        try {
                          INJECTIONS[shortName](payload);
                          send(
                            JSON.stringify({
                              hook_type: "injection",
                              api_name: shortName + ".injected",
                              payload: { payload: payload.substring(0, 80) },
                              ts: Date.now(),
                            }),
                          );
                        } catch (e) {
                          send(
                            JSON.stringify({
                              hook_type: "injection",
                              api_name: shortName + ".inject_error",
                              payload: { error: e.toString() },
                              ts: Date.now(),
                            }),
                          );
                        }
                      },
                    },
                  });
                  handler.post(InjRunClass.$new());
                } catch (e) {
                  // Fallback: direct call without UI thread
                  INJECTIONS[shortName](payload);
                }
              },
              onComplete: function () {},
            });
          } catch (e) {
            // Direct fallback if Java.choose fails
            INJECTIONS[shortName](payload);
          }
        } else {
          // Generic: Log.d fallback
          var injected = false;
          var tryInject = function (cls) {
            try {
              Java.choose(cls, {
                onMatch: function (instance) {
                  if (injected) return;
                  try {
                    Java.use("android.util.Log").d("VulnLab", payload);
                    injected = true;
                    send(
                      JSON.stringify({
                        hook_type: "injection",
                        api_name: shortName + ".generic_inject",
                        payload: { payload: payload.substring(0, 80) },
                        ts: Date.now(),
                      }),
                    );
                  } catch (e) {}
                },
                onComplete: function () {},
              });
            } catch (e) {}
          };

          tryInject(className);

          if (!injected) {
            // ClassRename fallback
            try {
              var classes = Java.enumerateLoadedClassesSync();
              for (var i = 0; i < classes.length; i++) {
                if (
                  classes[i].indexOf("android.") === 0 ||
                  classes[i].indexOf("androidx.") === 0
                )
                  continue;
                if (classes[i].split(".").pop() === shortName) {
                  tryInject(classes[i]);
                  if (injected) break;
                }
              }
            } catch (e) {}
          }
        }
        resolve(true);
      });
    });
  },

  inject_all: function (payloads) {
    return new Promise(function (resolve) {
      Java.perform(function () {
        var results = [];
        Object.keys(INJECTIONS).forEach(function (name) {
          payloads.forEach(function (p) {
            try {
              INJECTIONS[name](p);
              results.push(name);
            } catch (e) {}
          });
        });
        resolve(results);
      });
    });
  },

  listTargets: function () {
    return Object.keys(INJECTIONS);
  },
  clearFields: function () {
    return true;
  },

  // Set EditText field value on UI thread using confirmed working pattern
  setField: function (activityClass, fieldName, value) {
    return new Promise(function (resolve) {
      Java.perform(function () {
        Java.choose(activityClass, {
          onMatch: function (activity) {
            try {
              var Handler = Java.use("android.os.Handler");
              var Looper = Java.use("android.os.Looper");
              var EditText = Java.use("android.widget.EditText");
              var String_ = Java.use("java.lang.String");
              var handler = Handler.$new(Looper.getMainLooper());
              var safeName = fieldName.replace(/[^a-zA-Z0-9]/g, "");
              var RunClass = Java.registerClass({
                name: "com.research.SF_" + safeName + "_" + Date.now(),
                implements: [Java.use("java.lang.Runnable")],
                methods: {
                  run: function () {
                    try {
                      var cls = activity.getClass();
                      var f = cls.getDeclaredField(fieldName);
                      f.setAccessible(true);
                      var et = Java.cast(f.get(activity), EditText);
                      et.getText().clear();
                      et.getText().insert(0, String_.$new(value));
                      send(
                        JSON.stringify({
                          hook_type: "injection",
                          api_name: "setField." + fieldName,
                          payload: { v: value.substring(0, 50) },
                          ts: Date.now(),
                        }),
                      );
                    } catch (e) {
                      send(
                        JSON.stringify({
                          hook_type: "injection",
                          api_name: "setField.error",
                          payload: { e: e.toString() },
                          ts: Date.now(),
                        }),
                      );
                    }
                  },
                },
              });
              handler.post(RunClass.$new());
            } catch (e) {}
          },
          onComplete: function () {
            resolve(true);
          },
        });
      });
    });
  },

  // Click button field on UI thread
  clickButton: function (activityClass, btnFieldName) {
    return new Promise(function (resolve) {
      Java.perform(function () {
        Java.choose(activityClass, {
          onMatch: function (activity) {
            try {
              var Handler = Java.use("android.os.Handler");
              var Looper = Java.use("android.os.Looper");
              var Button = Java.use("android.widget.Button");
              var handler = Handler.$new(Looper.getMainLooper());
              var safeName = btnFieldName.replace(/[^a-zA-Z0-9]/g, "");
              var ClickClass = Java.registerClass({
                name: "com.research.CB_" + safeName + "_" + Date.now(),
                implements: [Java.use("java.lang.Runnable")],
                methods: {
                  run: function () {
                    try {
                      var cls = activity.getClass();
                      var f = cls.getDeclaredField(btnFieldName);
                      f.setAccessible(true);
                      Java.cast(f.get(activity), Button).performClick();
                      send(
                        JSON.stringify({
                          hook_type: "injection",
                          api_name: "clickButton." + btnFieldName,
                          payload: {},
                          ts: Date.now(),
                        }),
                      );
                    } catch (e) {}
                  },
                },
              });
              handler.post(ClickClass.$new());
            } catch (e) {}
          },
          onComplete: function () {
            resolve(true);
          },
        });
      });
    });
  },

  setAllFields: function (values) {
    return 0;
  },
};

send(
  JSON.stringify({
    hook_type: "system",
    api_name: "injection_hooks_loaded",
    payload: { targets: Object.keys(INJECTIONS).length },
    ts: Date.now(),
  }),
);
