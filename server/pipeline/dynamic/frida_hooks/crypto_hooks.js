// pipeline/dynamic/frida_hooks/crypto_hooks.js
// Hooks Java crypto APIs to detect weak algorithms and extract keys at runtime.
//
// Events emitted (hook_type = "crypto"):
//   Cipher.getInstance      payload: { algorithm, mode, weak }
//   SecretKeySpec           payload: { algorithm, key_hex, key_len }
//   MessageDigest.getInstance payload: { algorithm, weak }

"use strict";

Java.perform(function () {

  // ── Cipher.getInstance ─────────────────────────────────────────────────
  try {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload("java.lang.String").implementation =
      function (transformation) {
        var upper = transformation ? transformation.toUpperCase() : "";
        // ECB mode, no padding, DES/RC2/RC4 are all weak
        var weak =
          upper.indexOf("ECB") >= 0 ||
          upper.indexOf("DES") >= 0 ||
          upper.indexOf("RC2") >= 0 ||
          upper.indexOf("RC4") >= 0 ||
          upper.indexOf("NOPADDING") >= 0;

        send(
          JSON.stringify({
            hook_type: "crypto",
            api_name: "Cipher.getInstance",
            payload: {
              algorithm: transformation || "",
              weak: weak,
            },
            ts: Date.now(),
          })
        );
        return this.getInstance(transformation);
      };
  } catch (e) {}

  // ── SecretKeySpec — key material extraction ────────────────────────────
  try {
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload("[B", "java.lang.String").implementation =
      function (keyBytes, algorithm) {
        var hex = "";
        try {
          for (var i = 0; i < keyBytes.length; i++) {
            var b = (keyBytes[i] & 0xff).toString(16);
            hex += b.length === 1 ? "0" + b : b;
          }
        } catch (e) {}
        send(
          JSON.stringify({
            hook_type: "crypto",
            api_name: "SecretKeySpec",
            payload: {
              algorithm: algorithm || "",
              key_hex: hex,
              key_len: keyBytes ? keyBytes.length : 0,
            },
            ts: Date.now(),
          })
        );
        return this.$init(keyBytes, algorithm);
      };
  } catch (e) {}

  // ── MessageDigest.getInstance ─────────────────────────────────────────
  try {
    var MessageDigest = Java.use("java.security.MessageDigest");
    MessageDigest.getInstance.overload("java.lang.String").implementation =
      function (algorithm) {
        var upper = algorithm ? algorithm.toUpperCase() : "";
        var weak = upper === "MD5" || upper === "SHA" || upper === "SHA-1";
        send(
          JSON.stringify({
            hook_type: "crypto",
            api_name: "MessageDigest.getInstance",
            payload: {
              algorithm: algorithm || "",
              weak: weak,
            },
            ts: Date.now(),
          })
        );
        return this.getInstance(algorithm);
      };
  } catch (e) {}

  send(
    JSON.stringify({
      hook_type: "system",
      api_name: "crypto_hooks_loaded",
      payload: { status: "ok" },
      ts: Date.now(),
    })
  );
});
