import pytest
from auth_sentinel import store, notifier

@pytest.fixture(autouse=True)
def isolate_app_state(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'data_dir', lambda:tmp_path)
    monkeypatch.setattr(notifier, 'play_chime', lambda:None)
    monkeypatch.setattr(notifier, 'send_windows_toast', lambda **kwargs:None)
    monkeypatch.setattr(notifier, 'send_unix_toast', lambda *args:None)
