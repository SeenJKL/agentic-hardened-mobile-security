// pipeline/dynamic/frida_hooks/ipc_hooks.js
// Hooks IPC / UI APIs: WebView, Activity, Intents.
//
// Events emitted (hook_type = "ipc"):
//   WebView.addJavascriptInterface  payload: { name }
//   WebView.loadUrl                 payload: { url, is_cleartext }
//   Activity.startActivityForResult payload: { action, is_implicit }

"use strict";

Java.perform(function () {

  // ── WebView.addJavascriptInterface ────────────────────────────────────
  // Exposes a Java object to JavaScript — allows JS to call arbitrary Java
  // methods on API < 17; dangerous even on newer APIs with @JavascriptInterface.
  try {
    var WebView = Java.use("android.webkit.WebView");
    WebView.addJavascriptInterface.implementation = function (obj, name) {
      send(
        JSON.stringify({
          hook_type: "ipc",
          api_name: "WebView.addJavascriptInterface",
          payload: { name: name || "", obj_class: obj ? obj.getClass().getName() : "null" },
          ts: Date.now(),
        })
      );
      return this.addJavascriptInterface(obj, name);
    };
  } catch (e) {}

  // ── WebView.loadUrl ───────────────────────────────────────────────────
  try {
    var WebView2 = Java.use("android.webkit.WebView");
    WebView2.loadUrl.overload("java.lang.String").implementation = function (url) {
      var urlStr = url ? url.toString() : "";
      send(
        JSON.stringify({
          hook_type: "ipc",
          api_name: "WebView.loadUrl",
          payload: {
            url: urlStr.substring(0, 300),
            is_cleartext: urlStr.toLowerCase().indexOf("http://") === 0,
          },
          ts: Date.now(),
        })
      );
      return this.loadUrl(url);
    };
  } catch (e) {}

  // ── Activity.startActivityForResult ──────────────────────────────────
  // Detects implicit intents — they can be intercepted by any app.
  try {
    var Activity = Java.use("android.app.Activity");
    Activity.startActivityForResult.overload(
      "android.content.Intent",
      "int"
    ).implementation = function (intent, requestCode) {
      var action = "";
      var isImplicit = false;
      try {
        action = intent.getAction() ? intent.getAction().toString() : "";
        // Implicit: has action but no component
        isImplicit = action.length > 0 && intent.getComponent() === null;
      } catch (e) {}
      send(
        JSON.stringify({
          hook_type: "ipc",
          api_name: "Activity.startActivityForResult",
          payload: { action: action, is_implicit: isImplicit, request_code: requestCode },
          ts: Date.now(),
        })
      );
      return this.startActivityForResult(intent, requestCode);
    };
  } catch (e) {}

  // ── startActivity (implicit too) ──────────────────────────────────────
  try {
    var Activity2 = Java.use("android.app.Activity");
    Activity2.startActivity.overload(
      "android.content.Intent"
    ).implementation = function (intent) {
      var action = "";
      try {
        action = intent.getAction() ? intent.getAction().toString() : "";
      } catch (e) {}
      // Only report implicit intents to reduce noise
      var isImplicit = action.length > 0;
      try {
        isImplicit = action.length > 0 && intent.getComponent() === null;
      } catch (e) {}
      if (isImplicit) {
        send(
          JSON.stringify({
            hook_type: "ipc",
            api_name: "Activity.startActivityForResult",
            payload: { action: action, is_implicit: true, request_code: -1 },
            ts: Date.now(),
          })
        );
      }
      return this.startActivity(intent);
    };
  } catch (e) {}

  send(
    JSON.stringify({
      hook_type: "system",
      api_name: "ipc_hooks_loaded",
      payload: { status: "ok" },
      ts: Date.now(),
    })
  );
});
