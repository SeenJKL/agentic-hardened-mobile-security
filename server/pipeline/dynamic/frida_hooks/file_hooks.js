// pipeline/dynamic/frida_hooks/file_hooks.js
// Hooks storage APIs: SQLite, SharedPreferences, FileOutputStream.
//
// Events emitted (hook_type = "storage"):
//   SQLiteDatabase.rawQuery    payload: { sql, has_injection_risk }
//   SQLiteDatabase.execSQL     payload: { sql }
//   SharedPreferences.putString payload: { key, value_len, sensitive }
//   SharedPreferences.getString payload: { key, sensitive }
//   FileOutputStream.open      payload: { path, is_external }

"use strict";

// Keywords that suggest SQL injection risk in a raw query
var _SQL_INJECTION_PATTERNS = [
  "' OR ",
  "' or ",
  "OR '1'",
  "1=1",
  "' --",
  "';",
  "UNION SELECT",
  "union select",
  "DROP TABLE",
  "INSERT INTO",
];

function _hasSqlInjectionRisk(sql) {
  if (!sql) return false;
  for (var i = 0; i < _SQL_INJECTION_PATTERNS.length; i++) {
    if (sql.indexOf(_SQL_INJECTION_PATTERNS[i]) >= 0) return true;
  }
  // Unbalanced quotes also suggest injection
  var singleQuotes = (sql.match(/'/g) || []).length;
  return singleQuotes > 2;
}

// Keys that commonly hold sensitive data
var _SENSITIVE_KEYS = [
  "password",
  "pass",
  "passwd",
  "token",
  "secret",
  "key",
  "pin",
  "credit",
  "card",
  "ssn",
  "user",
  "email",
  "auth",
  "session",
  "vendor_key",
];

function _isSensitiveKey(key) {
  if (!key) return false;
  var lower = key.toLowerCase();
  for (var i = 0; i < _SENSITIVE_KEYS.length; i++) {
    if (lower.indexOf(_SENSITIVE_KEYS[i]) >= 0) return true;
  }
  return false;
}

Java.perform(function () {

  // ── SQLiteDatabase.rawQuery ────────────────────────────────────────────
  try {
    var SQLiteDatabase = Java.use(
      "android.database.sqlite.SQLiteDatabase"
    );
    SQLiteDatabase.rawQuery.overload(
      "java.lang.String",
      "[Ljava.lang.String;"
    ).implementation = function (sql, selectionArgs) {
      var sqlStr = sql ? sql.toString() : "";
      var risk = _hasSqlInjectionRisk(sqlStr);
      send(
        JSON.stringify({
          hook_type: "storage",
          api_name: "SQLiteDatabase.rawQuery",
          payload: {
            sql: sqlStr.substring(0, 200),
            has_injection_risk: risk,
          },
          ts: Date.now(),
        })
      );
      return this.rawQuery(sql, selectionArgs);
    };
  } catch (e) {}

  // ── SQLiteDatabase.execSQL ────────────────────────────────────────────
  try {
    var SQLiteDatabase2 = Java.use(
      "android.database.sqlite.SQLiteDatabase"
    );
    SQLiteDatabase2.execSQL.overload("java.lang.String").implementation =
      function (sql) {
        var sqlStr = sql ? sql.toString() : "";
        send(
          JSON.stringify({
            hook_type: "storage",
            api_name: "SQLiteDatabase.execSQL",
            payload: { sql: sqlStr.substring(0, 200) },
            ts: Date.now(),
          })
        );
        return this.execSQL(sql);
      };
  } catch (e) {}

  // ── SharedPreferences.Editor.putString ───────────────────────────────
  try {
    var SharedPrefsEditor = Java.use(
      "android.app.SharedPreferencesImpl$EditorImpl"
    );
    SharedPrefsEditor.putString.implementation = function (key, value) {
      var keyStr = key ? key.toString() : "";
      var sensitive = _isSensitiveKey(keyStr);
      send(
        JSON.stringify({
          hook_type: "storage",
          api_name: "SharedPreferences.putString",
          payload: {
            key: keyStr,
            value_len: value ? value.length : 0,
            sensitive: sensitive,
          },
          ts: Date.now(),
        })
      );
      return this.putString(key, value);
    };
  } catch (e) {
    // Some ROMs use a different inner class name
    try {
      var EditorImpl = Java.use(
        "android.content.SharedPreferences$Editor"
      );
      EditorImpl.putString.implementation = function (key, value) {
        var keyStr = key ? key.toString() : "";
        var sensitive = _isSensitiveKey(keyStr);
        send(
          JSON.stringify({
            hook_type: "storage",
            api_name: "SharedPreferences.putString",
            payload: { key: keyStr, sensitive: sensitive },
            ts: Date.now(),
          })
        );
        return this.putString(key, value);
      };
    } catch (e2) {}
  }

  // ── SharedPreferences.getString ──────────────────────────────────────
  try {
    var SharedPrefsImpl = Java.use(
      "android.app.SharedPreferencesImpl"
    );
    SharedPrefsImpl.getString.implementation = function (key, defValue) {
      var keyStr = key ? key.toString() : "";
      var sensitive = _isSensitiveKey(keyStr);
      if (sensitive) {
        send(
          JSON.stringify({
            hook_type: "storage",
            api_name: "SharedPreferences.getString",
            payload: { key: keyStr, sensitive: true },
            ts: Date.now(),
          })
        );
      }
      return this.getString(key, defValue);
    };
  } catch (e) {}

  // ── FileOutputStream — detect writes to external storage ──────────────
  // External storage paths: /sdcard, /mnt/sdcard, /storage/emulated
  try {
    var FileOutputStream = Java.use("java.io.FileOutputStream");
    FileOutputStream.$init.overload("java.io.File").implementation =
      function (file) {
        var pathStr = "";
        try {
          pathStr = file.getAbsolutePath();
        } catch (e) {}
        var isExternal =
          pathStr.indexOf("/sdcard") >= 0 ||
          pathStr.indexOf("/mnt/sdcard") >= 0 ||
          pathStr.indexOf("/storage/emulated") >= 0 ||
          pathStr.indexOf("/external") >= 0;
        send(
          JSON.stringify({
            hook_type: "storage",
            api_name: "FileOutputStream.open",
            payload: {
              path: pathStr.substring(0, 200),
              is_external: isExternal,
            },
            ts: Date.now(),
          })
        );
        return this.$init(file);
      };
  } catch (e) {}

  send(
    JSON.stringify({
      hook_type: "system",
      api_name: "file_hooks_loaded",
      payload: { status: "ok" },
      ts: Date.now(),
    })
  );
});
