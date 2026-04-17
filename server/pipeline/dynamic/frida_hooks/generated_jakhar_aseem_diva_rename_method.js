var INJECTIONS = {
    'APICreds2Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.APICreds2Activity', {
            onMatch: function(instance) {
                try {
                    var fields = instance.getClass().getDeclaredFields();
                    for (var i = 0; i < fields.length; i++) {
                        var field = fields[i];
                        field.setAccessible(true);
                        var fieldType = field.getType().getName();
                        if (fieldType === 'android.content.SharedPreferences') {
                            var prefs = Java.cast(field.get(instance), Java.use('android.content.SharedPreferences'));
                            var editor = prefs.edit();
                            editor.putString('vendor_key', payload);
                            editor.commit();
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'APICreds2Activity.sharedprefs',
                                payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                            break;
                        }
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'APICreds2Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'APICredsActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.APICredsActivity', {
            onMatch: function(instance) {
                try {
                    var fields = instance.getClass().getDeclaredFields();
                    for (var i = 0; i < fields.length; i++) {
                        var field = fields[i];
                        field.setAccessible(true);
                        var fieldType = field.getType().getName();
                        if (fieldType === 'android.content.SharedPreferences') {
                            var prefs = Java.cast(field.get(instance), Java.use('android.content.SharedPreferences'));
                            var editor = prefs.edit();
                            editor.putString('vendor_key', payload);
                            editor.commit();
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'APICredsActivity.sharedprefs',
                                payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                            break;
                        }
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'APICredsActivity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'Hardcode2Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.Hardcode2Activity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'access' && method.getParameterTypes().length === 0) {
                            method.setAccessible(true);
                            method.invoke(instance, null);
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'Hardcode2Activity.access',
                                payload:{},ts:Date.now()}));
                            break;
                        }
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'Hardcode2Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'HardcodeActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.HardcodeActivity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'access' && method.getParameterTypes().length === 0) {
                            method.setAccessible(true);
                            method.invoke(instance, null);
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'HardcodeActivity.access',
                                payload:{},ts:Date.now()}));
                            break;
                        }
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'HardcodeActivity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InputValidation3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation3Activity', {
            onMatch: function(instance) {
                try {
                    var fields = instance.getClass().getDeclaredFields();
                    for (var i = 0; i < fields.length; i++) {
                        var field = fields[i];
                        field.setAccessible(true);
                        var fieldType = field.getType().getName();
                        if (fieldType === 'android.database.sqlite.SQLiteDatabase') {
                            var db = Java.cast(field.get(instance), Java.use('android.database.sqlite.SQLiteDatabase'));
                            db.rawQuery("SELECT * FROM sqliuser WHERE user='" + payload + "'", null);
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'InputValidation3Activity.rawQuery',
                                payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                            break;
                        }
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InputValidation3Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage1Activity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'saveCredentials' || method.getName().indexOf('save') !== -1) {
                            method.setAccessible(true);
                            if (method.getParameterTypes().length === 0) {
                                method.invoke(instance, null);
                                send(JSON.stringify({hook_type:'injection',
                                    api_name:'InsecureDataStorage1Activity.' + method.getName(),
                                    payload:{},ts:Date.now()}));
                                break;
                            }
                        }
                    }
                    var File = Java.use('java.io.File');
                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                    var file = File.$new(instance.getFilesDir(), 'creds_' + Date.now() + '.txt');
                    var fos = FileOutputStream.$new(file);
                    fos.write(Java.use('java.lang.String').$new(payload).getBytes());
                    fos.close();
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InsecureDataStorage1Activity.filewrite',
                        payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InsecureDataStorage1Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage3Activity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'saveCredentials' || method.getName().indexOf('save') !== -1) {
                            method.setAccessible(true);
                            if (method.getParameterTypes().length === 0) {
                                method.invoke(instance, null);
                                send(JSON.stringify({hook_type:'injection',
                                    api_name:'InsecureDataStorage3Activity.' + method.getName(),
                                    payload:{},ts:Date.now()}));
                                break;
                            }
                        }
                    }
                    var File = Java.use('java.io.File');
                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                    var context = instance.getApplicationContext();
                    var file = File.$new(context.getExternalFilesDir(null), 'creds_' + Date.now() + '.txt');
                    var fos = FileOutputStream.$new(file);
                    fos.write(Java.use('java.lang.String').$new(payload).getBytes());
                    fos.close();
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InsecureDataStorage3Activity.filewrite',
                        payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InsecureDataStorage3Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage4Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage4Activity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'saveCredentials' || method.getName().indexOf('save') !== -1) {
                            method.setAccessible(true);
                            if (method.getParameterTypes().length === 0) {
                                method.invoke(instance, null);
                                send(JSON.stringify({hook_type:'injection',
                                    api_name:'InsecureDataStorage4Activity.' + method.getName(),
                                    payload:{},ts:Date.now()}));
                                break;
                            }
                        }
                    }
                    var File = Java.use('java.io.File');
                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                    var file = File.$new('/sdcard/jakhar_diva_creds_' + Date.now() + '.txt');
                    var fos = FileOutputStream.$new(file);
                    fos.write(Java.use('java.lang.String').$new(payload).getBytes());
                    fos.close();
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InsecureDataStorage4Activity.filewrite',
                        payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InsecureDataStorage4Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InputValidation2URISchemeActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation2URISchemeActivity', {
            onMatch: function(instance) {
                try {
                    var fields = instance.getClass().getDeclaredFields();
                    for (var i = 0; i < fields.length; i++) {
                        var field = fields[i];
                        field.setAccessible(true);
                        var fieldType = field.getType().getName();
                        if (fieldType === 'android.webkit.WebView') {
                            var webView = Java.cast(field.get(instance), Java.use('android.webkit.WebView'));
                            var settings = webView.getSettings();
                            settings.setJavaScriptEnabled(true);
                            webView.loadUrl(payload);
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'InputValidation2URISchemeActivity.webview',
                                payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                            break;
                        }
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'InputValidation2URISchemeActivity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'SQLInjectionActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.SQLInjectionActivity', {
            onMatch: function(instance) {
                try {
                    var fields = instance.getClass().getDeclaredFields();
                    for (var i = 0; i < fields.length; i++) {
                        var field = fields[i];
                        field.setAccessible(true);
                        var fieldType = field.getType().getName();
                        if (fieldType === 'android.database.sqlite.SQLiteDatabase') {
                            var db = Java.cast(field.get(instance), Java.use('android.database.sqlite.SQLiteDatabase'));
                            db.rawQuery("SELECT * FROM sqliuser WHERE user='" + payload + "'", null);
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'SQLInjectionActivity.rawQuery',
                                payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                            break;
                        }
                    }
                    var Log = Java.use('android.util.Log');
                    Log.d('DIVA-SQLI', 'Injected payload: ' + payload);
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'SQLInjectionActivity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'LogActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.LogActivity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'checkout' || method.getName() === 'processCC') {
                            method.setAccessible(true);
                            if (method.getParameterTypes().length === 0) {
                                method.invoke(instance, null);
                                send(JSON.stringify({hook_type:'injection',
                                    api_name:'LogActivity.' + method.getName(),
                                    payload:{},ts:Date.now()}));
                                break;
                            }
                        }
                    }
                    var Log = Java.use('android.util.Log');
                    Log.d('DIVA-LOG', 'Sensitive data: ' + payload);
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'LogActivity.log',
                        payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'LogActivity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'AccessControl1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.AccessControl1Activity', {
            onMatch: function(instance) {
                try {
                    var methods = instance.getClass().getDeclaredMethods();
                    for (var i = 0; i < methods.length; i++) {
                        var method = methods[i];
                        if (method.getName() === 'access' && method.getParameterTypes().length === 0) {
                            method.setAccessible(true);
                            method.invoke(instance, null);
                            send(JSON.stringify({hook_type:'injection',
                                api_name:'AccessControl1Activity.access',
                                payload:{},ts:Date.now()}));
                            break;
                        }
                    }
                    var Log = Java.use('android.util.Log');
                    Log.d('DIVA-ACCESS', 'Access payload: ' + payload);
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'AccessControl1Activity.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    }
};

function injectGeneric(className, payload) {
    Java.choose(className, {
        onMatch: function(instance) {
            try {
                send(JSON.stringify({hook_type:'injection',
                    api_name:className.split('.').pop()+'.generic',
                    payload:{p:payload.substring(0,80)},ts:Date.now()}));
            } catch(e) {}
        },
        onComplete: function() {}
    });
}

rpc.exports = {
    injectActivity: function(className, payload) {
        Java.perform(function() {
            var shortName = className.split('.').pop();
            if (INJECTIONS[shortName]) {
                try {
                    INJECTIONS[shortName](payload);
                    send(JSON.stringify({hook_type:'injection',
                        api_name:shortName+'.injected',
                        payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:shortName+'.inject_error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            } else { injectGeneric(className, payload); }
        });
    },
    injectAll: function(payloads) {
        Java.perform(function() {
            Object.keys(INJECTIONS).forEach(function(name) {
                payloads.forEach(function(p) {
                    try { INJECTIONS[name](p); } catch(e) {}
                });
            });
        });
        return Object.keys(INJECTIONS);
    },
    listTargets: function() { return Object.keys(INJECTIONS); },
    clearFields: function() { return true; }
};