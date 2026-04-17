var INJECTIONS = {
    'InputValidation3Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.InputValidation3Activity', {
            onMatch: function(activity) {
                try {
                    var Handler = Java.use('android.os.Handler');
                    var Looper = Java.use('android.os.Looper');
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.Inj3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['editText2'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['button'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation3Activity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjSQL_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['srch'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['go'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'SQLInjectionActivity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS2_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['usr', 'pwd'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['save'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage2Activity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS1_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['usr', 'pwd'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['save'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage1Activity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS4_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['usr', 'pwd'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['save'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage4Activity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjDS3_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['usr', 'pwd'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['save'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'InsecureDataStorage3Activity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
                    var Intent = Java.use('android.content.Intent');
                    var Uri = Java.use('android.net.Uri');
                    var intent = Intent.$new();
                    intent.setData(Uri.parse(payload));
                    try {
                        activity.onNewIntent(intent);
                        send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                    } catch(e) {
                        send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                    }
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'InputValidation2URISchemeActivity.error',payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    'AccessControl1Activity': function(payload) {
        Java.choose('jakhar.aseem.diva.AccessControl1Activity', {
            onMatch: function(activity) {
                try {
                    var Log = Java.use('android.util.Log');
                    Log.d('DIVA', payload);
                    send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',api_name:'AccessControl1Activity.error',payload:{error:e.toString()},ts:Date.now()}));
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
                    var EditText = Java.use('android.widget.EditText');
                    var Button = Java.use('android.widget.Button');
                    var String_ = Java.use('java.lang.String');
                    var handler = Handler.$new(Looper.getMainLooper());
                    
                    var RunClass = Java.registerClass({
                        name: 'com.research.InjLog_' + Math.floor(Math.random()*1000000),
                        implements: [Java.use('java.lang.Runnable')],
                        methods: {
                            run: function() {
                                try {
                                    var cls = activity.getClass();
                                    var viewFields = ['text'];
                                    for (var i = 0; i < viewFields.length; i++) {
                                        try {
                                            var f = cls.getDeclaredField(viewFields[i]);
                                            f.setAccessible(true);
                                            var et = Java.cast(f.get(activity), EditText);
                                            et.getText().clear();
                                            et.getText().insert(0, String_.$new(payload));
                                        } catch(e) {}
                                    }
                                    var buttonFields = ['checkout'];
                                    for (var j = 0; j < buttonFields.length; j++) {
                                        try {
                                            var bf = cls.getDeclaredField(buttonFields[j]);
                                            bf.setAccessible(true);
                                            Java.cast(bf.get(activity), Button).performClick();
                                        } catch(e) {}
                                    }
                                    send(JSON.stringify({hook_type:'injection',api_name:'LogActivity.injected',payload:{payload:payload.substring(0,80)},ts:Date.now()}));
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
    }
};