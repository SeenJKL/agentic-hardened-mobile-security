var INJECTIONS = {
    'InputValidation3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation3Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIV3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var ctx = activity.getApplicationContext();
                                    var dbHelper = ctx.openOrCreateDatabase('ids2', 0, null);
                                    dbHelper.execSQL("SELECT * FROM myuser WHERE name='" + payload + "'");
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.sql_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'SQLInjectionActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.SQLInjectionActivity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjSQL_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var ctx = activity.getApplicationContext();
                                    var dbHelper = ctx.openOrCreateDatabase('ids2', 0, null);
                                    dbHelper.execSQL("SELECT * FROM sqliuser WHERE user='" + payload + "'");
                                    send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.sql_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage2Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage2Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS2_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var ctx = activity.getApplicationContext();
                                    var dbHelper = ctx.openOrCreateDatabase('ids2', 0, null);
                                    dbHelper.execSQL("INSERT INTO myuser VALUES('" + payload + "','injected')");
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.db_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage1Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                    var File = Java.use('java.io.File');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var ctx = activity.getApplicationContext();
                                    var fos = ctx.openFileOutput('uinfo-' + Date.now() + '.txt', 0);
                                    var data = Java.array('byte', Java.use('java.lang.String').$new(payload).getBytes());
                                    fos.write(data);
                                    fos.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.file_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage4Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage4Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                    var File = Java.use('java.io.File');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS4_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var ctx = activity.getApplicationContext();
                                    var extDir = ctx.getExternalFilesDir(null);
                                    if (extDir !== null) {
                                        var file = File.$new(extDir, 'uinfo-ext-' + Date.now() + '.txt');
                                        var fos = FileOutputStream.$new(file);
                                        var data = Java.array('byte', Java.use('java.lang.String').$new(payload).getBytes());
                                        fos.write(data);
                                        fos.close();
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.ext_file_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage3Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                    var File = Java.use('java.io.File');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var ctx = activity.getApplicationContext();
                                    var tempDir = ctx.getCacheDir();
                                    var file = File.$new(tempDir, 'uinfo-temp-' + Date.now() + '.txt');
                                    var fos = FileOutputStream.$new(file);
                                    var data = Java.array('byte', Java.use('java.lang.String').$new(payload).getBytes());
                                    fos.write(data);
                                    fos.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.temp_file_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'InputValidation2URISchemeActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation2URISchemeActivity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var Intent = Java.use('android.content.Intent');
                    var Uri = Java.use('android.net.Uri');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIV2_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var intent = Intent.$new();
                                    intent.setData(Uri.parse(payload));
                                    activity.onNewIntent(intent);
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.uri_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'LogActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.LogActivity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var Log = Java.use('android.util.Log');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjLog_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    Log.e('diva-log', 'Error while processing transaction with credit card: ' + payload);
                                    send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.log_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'AccessControl1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.AccessControl1Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var Log = Java.use('android.util.Log');
                    var Intent = Java.use('android.content.Intent');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjAC1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var intent = Intent.$new(activity, Java.use('jakhar.aseem.diva.APICredsActivity').class);
                                    intent.putExtra('creds', payload);
                                    activity.startActivity(intent);
                                    send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.access_injected',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                } catch(e) {
                                    send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                                }
                            }
                        }
                    });
                    handler.post(RunClass.$new());
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    }
};