// pipeline/dynamic/frida_hooks/bypass_hooks.js
// Hooks anti-analysis defences: SSL pinning, root detection, emulator detection.
// Load FIRST so defences are neutralised before other hooks fire.

"use strict";

Java.perform(function () {

  // ── SSL Pinning bypass ──────────────────────────────────────────────────
  // Hook the most common TrustManager implementations that do certificate
  // pinning — replace checkServerTrusted with a no-op so HTTPS interception
  // works and we can observe plaintext traffic.

  var TrustManager = Java.use("javax.net.ssl.X509TrustManager");

  // OkHttp / custom TrustManager subclasses
  try {
    var classes = Java.enumerateLoadedClassesSync();
    classes.forEach(function (cls) {
      if (
        cls.indexOf("TrustManager") >= 0 ||
        cls.indexOf("PinningTrustManager") >= 0 ||
        cls.indexOf("CertificatePinner") >= 0
      ) {
        try {
          var C = Java.use(cls);
          if (C.checkServerTrusted) {
            C.checkServerTrusted.overload(
              "[Ljava.security.cert.X509Certificate;",
              "java.lang.String"
            ).implementation = function (chain, authType) {
              send(
                JSON.stringify({
                  hook_type: "bypass",
                  api_name: "ssl_pinning_checkServerTrusted",
                  payload: { class: cls },
                  ts: Date.now(),
                })
              );
            };
          }
        } catch (e) {}
      }
    });
  } catch (e) {}

  // OkHttp3 CertificatePinner
  try {
    var CertPinner = Java.use("okhttp3.CertificatePinner");
    CertPinner.check.overload(
      "java.lang.String",
      "java.util.List"
    ).implementation = function (hostname, peerCertificates) {
      send(
        JSON.stringify({
          hook_type: "bypass",
          api_name: "ssl_pinning_okhttp3_check",
          payload: { hostname: hostname },
          ts: Date.now(),
        })
      );
    };
  } catch (e) {}

  // ── Root detection bypass ───────────────────────────────────────────────
  try {
    var Runtime = Java.use("java.lang.Runtime");
    var origExec = Runtime.exec.overload("java.lang.String");
    origExec.implementation = function (cmd) {
      if (
        cmd.indexOf("su") >= 0 ||
        cmd.indexOf("which") >= 0 ||
        cmd.indexOf("busybox") >= 0
      ) {
        send(
          JSON.stringify({
            hook_type: "bypass",
            api_name: "root_detection_exec",
            payload: { cmd: cmd.substring(0, 80) },
            ts: Date.now(),
          })
        );
        // Return a process that exits non-zero to fool root checks
        return this.exec.overload("java.lang.String").call(this, "true");
      }
      return origExec.call(this, cmd);
    };
  } catch (e) {}

  // ── Emulator / debugger detection bypass ───────────────────────────────
  try {
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function () {
      return false;
    };
  } catch (e) {}

  send(
    JSON.stringify({
      hook_type: "system",
      api_name: "bypass_hooks_loaded",
      payload: { status: "ok" },
      ts: Date.now(),
    })
  );
});
