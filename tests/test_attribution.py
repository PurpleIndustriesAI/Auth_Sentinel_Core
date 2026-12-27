from types import SimpleNamespace
import time
from auth_sentinel.monitor import WebAuthnTracker, ProcessPromptWatcher

def event(number, event_id, tid='', **data):
    return {'record_id':number, 'event_id':event_id, 'data':dict(data, TransactionId=tid)}

def test_interleaved_requests_do_not_borrow_each_others_identity():
    tracker=WebAuthnTracker(); tracker.prime([])
    tracker.feed([event(1,2106,'first',Application='browser-one.exe'),event(2,2106,'second',Application='browser-two.exe')])
    alerts=tracker.feed([event(3,1023,'first'),event(4,1023,'second'),event(5,1023,'unknown')]) + tracker._flush(float('inf'))
    assert [a['app'] for a in alerts] == ['browser-one.exe','browser-two.exe','Unknown requester']

def test_unrelated_unidentified_request_never_reuses_prior_site():
    tracker=WebAuthnTracker();tracker.prime([])
    tracker.feed([event(1,2106,'old',Application='old.exe')])
    assert (tracker.feed([event(2,1023)]) + tracker._flush(float('inf')))[0]['app']=='Unknown requester'

def test_foreground_is_only_a_hint_and_command_line_is_never_read():
    watcher=ProcessPromptWatcher()
    watcher.fg_history=[{'time':time.time(),'name':'innocent.exe','exe':'C:/innocent.exe','title':'secret'}]
    process=SimpleNamespace(cmdline=lambda: (_ for _ in ()).throw(AssertionError('command line read')))
    alert=watcher._prompt_alert(process,'uac','Administrator approval')
    assert alert['app']=='Unlabeled request'
    assert alert['foreground_candidate']=='innocent.exe'
    assert 'secret' not in str(alert)
