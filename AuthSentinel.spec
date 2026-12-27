# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('assets', 'assets')]
binaries = []
hiddenimports = [
    'pystray',
    'PIL',
    'psutil',
    'tkinter',
    'auth_sentinel.app',
    'auth_sentinel.crew',
    'auth_sentinel.tray',
    'auth_sentinel.monitor',
    'auth_sentinel.display_utils',
    'auth_sentinel.autostart',
    'auth_sentinel.store',
    'auth_sentinel.winevents',
    'auth_sentinel.cbor',
    'auth_sentinel.sanitize',
]

for pkg in ['pystray', 'PIL']:
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

a = Analysis(
    ['AuthSentinel.pyw'],
    pathex=['.'],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='AuthSentinel',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon='assets/auth-sentinel.ico',
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='AuthSentinel',
)
