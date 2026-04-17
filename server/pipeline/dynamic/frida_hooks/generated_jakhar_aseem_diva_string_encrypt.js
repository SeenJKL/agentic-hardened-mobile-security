var INJECTIONS = {
    'InputValidation3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation3Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIV3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
                                    var dbPath = '/data/data/jakhar.aseem.diva/databases/ids2';
                                    var db = SQLiteDatabase.openOrCreateDatabase(dbPath, null);
                                    db.execSQL(String_.$new('SELECT * FROM myuser WHERE pin=' + payload));
                                    db.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.sql_exec',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjSQL_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
                                    var dbPath = '/data/data/jakhar.aseem.diva/databases/ids2';
                                    var db = SQLiteDatabase.openOrCreateDatabase(dbPath, null);
                                    db.rawQuery(String_.$new('SELECT * FROM sqli WHERE user="' + payload + '"'), null);
                                    db.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.sql_exec',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS2_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
                                    var dbPath = '/data/data/jakhar.aseem.diva/databases/ids2';
                                    var db = SQLiteDatabase.openOrCreateDatabase(dbPath, null);
                                    db.execSQL(String_.$new('INSERT INTO myuser VALUES ("' + payload + '")'));
                                    db.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.sql_exec',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                                    var File = Java.use('java.io.File');
                                    var filePath = '/data/data/jakhar.aseem.diva/' + payload;
                                    var file = File.$new(filePath);
                                    var fos = FileOutputStream.$new(file);
                                    fos.write(String_.$new('injected_data').getBytes());
                                    fos.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.file_write',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
    'InsecureDataStorage3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage3Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var FileOutputStream = Java.use('java.io.FileOutputStream');
                                    var File = Java.use('java.io.File');
                                    var filePath = '/sdcard/' + payload;
                                    var file = File.$new(filePath);
                                    var fos = FileOutputStream.$new(file);
                                    fos.write(String_.$new('injected_temp_data').getBytes());
                                    fos.close();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.file_write',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
    'InsecureDataStorage4Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage4Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIDS4_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var Context = Java.use('android.content.Context');
                                    var SharedPreferences = Java.use('android.content.SharedPreferences');
                                    var sp = activity.getSharedPreferences(String_.$new('myprefs'), Context.MODE_PRIVATE.value);
                                    var editor = sp.edit();
                                    editor.putString(String_.$new('credentials'), String_.$new(payload));
                                    editor.commit();
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.prefs_write',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
    'InputValidation2URISchemeActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation2URISchemeActivity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var String_ = Java.use('java.lang.String');
                    var Intent = Java.use('android.content.Intent');
                    var Uri = Java.use('android.net.Uri');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjIV2_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var uri = Uri.parse(String_.$new(payload));
                                    var intent = Intent.$new(String_.$new('android.intent.action.VIEW'), uri);
                                    activity.startActivity(intent);
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.uri_inject',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
                    var String_ = Java.use('java.lang.String');
                    var Log = Java.use('android.util.Log');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjLog_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    Log.e(String_.$new('diva-log'), String_.$new('Sensitive data: ' + payload));
                                    send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.log_inject',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
                    var String_ = Java.use('java.lang.String');
                    var Log = Java.use('android.util.Log');
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjAC1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    Log.d(String_.$new('diva-ac'), String_.$new('Access control bypass with: ' + payload));
                                    send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.log_inject',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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