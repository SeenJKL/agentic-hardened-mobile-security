var INJECTIONS = {
    'InputValidation3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation3Activity', {
            onMatch: function(activity) {
                try {
                    var LocalBroadcastManager = Java.use('androidx.localbroadcastmanager.content.LocalBroadcastManager');
                    var Intent = Java.use('android.content.Intent');
                    var intent = Intent.$new('jakhar.aseem.diva.action.VALIDATE_INPUT3');
                    intent.putExtra('input_data', payload);
                    var lbm = LocalBroadcastManager.getInstance(activity.getApplicationContext());
                    lbm.sendBroadcast(intent);
                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.broadcast',payload:{p:payload.substring(0,80)},ts:Date.now()}));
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjSQL_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('search') !== -1 || mname.indexOf('query') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                methods[i].invoke(activity, [payload]);
                                                send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.method_invoked',payload:{method:mname,p:payload.substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_sql', e.toString());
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS2_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('save') !== -1 || mname.indexOf('store') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                methods[i].invoke(activity, [payload]);
                                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.saved',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_ds2', e.toString());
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('save') !== -1 || mname.indexOf('write') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                methods[i].invoke(activity, [payload]);
                                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.written',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_ds1', e.toString());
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('save') !== -1 || mname.indexOf('create') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                methods[i].invoke(activity, [payload]);
                                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.created',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_ds3', e.toString());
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS4_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('save') !== -1 || mname.indexOf('store') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                methods[i].invoke(activity, [payload]);
                                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.stored',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_ds4', e.toString());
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
                    var Intent = Java.use('android.content.Intent');
                    var Uri = Java.use('android.net.Uri');
                    var intent = Intent.$new('android.intent.action.VIEW');
                    intent.setData(Uri.parse(payload));
                    activity.startActivity(intent);
                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.uri_launched',payload:{uri:payload.substring(0,80)},ts:Date.now()}));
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjLog_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('checkout') !== -1 || mname.indexOf('log') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                methods[i].invoke(activity, [payload]);
                                                send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.logged',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                    var Log = Java.use('android.util.Log');
                                    Log.d('DIVA-LOG', 'Injected: ' + payload);
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_log', e.toString());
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
                    var handler = Handler.$new(Looper.getMainLooper());
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjAC1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var methods = cls.getDeclaredMethods();
                                    for(var i=0; i<methods.length; i++) {
                                        var mname = methods[i].getName();
                                        if(mname.indexOf('access') !== -1 || mname.indexOf('view') !== -1 || mname.indexOf('get') !== -1) {
                                            methods[i].setAccessible(true);
                                            try {
                                                var result = methods[i].invoke(activity, []);
                                                send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.accessed',payload:{method:mname,result:String(result).substring(0,80)},ts:Date.now()}));
                                            } catch(ie) {}
                                        }
                                    }
                                    var Intent = Java.use('android.content.Intent');
                                    var intent = Intent.$new(activity, Java.use('jakhar.aseem.diva.APICredsActivity').class);
                                    activity.startActivity(intent);
                                } catch(e) {
                                    Java.use('android.util.Log').e('inject_ac1', e.toString());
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