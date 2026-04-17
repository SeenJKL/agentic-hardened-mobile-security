var INJECTIONS = {
    'InputValidation3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation3Activity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'SQLInjectionActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.SQLInjectionActivity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage2Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage2Activity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage1Activity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage3Activity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'InsecureDataStorage4Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InsecureDataStorage4Activity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'InputValidation2URISchemeActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation2URISchemeActivity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'LogActivity': function(payload) {
        Java.choose('jakhar.aseem.diva.LogActivity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    },
    'AccessControl1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.AccessControl1Activity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var f = cls.getDeclaredField('fdd825820PfXiDYpI');
                                f.setAccessible(true);
                                var et = Java.cast(f.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.field_set',payload:{p:payload.substring(0,80)},ts:Date.now()}));
                            } catch(e) {
                                send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    }
};