# PyInstaller: one windowed AmneziaControl.exe. Build from the repository root:
#   pyinstaller --noconfirm --clean desktop/amnezia_panel.spec
import os

from PyInstaller.utils.hooks import collect_submodules, copy_metadata

HERE = os.path.dirname(os.path.abspath(SPEC))  # noqa: F821 (defined by PyInstaller)

analysis = Analysis(  # noqa: F821
    [os.path.join(HERE, "run_panel.py")],
    pathex=[HERE],
    datas=copy_metadata("keyring") + [(os.path.join(HERE, "amnezia_panel", "assets", "icon.png"),
                                       os.path.join("amnezia_panel", "assets"))],
    # paramiko imports its key crypto lazily: Ed25519 needs PyNaCl, OpenSSH key files bcrypt.
    hiddenimports=["keyring.backends.Windows", "win32ctypes.core", "_cffi_backend", "bcrypt",
                   *collect_submodules("nacl"), *collect_submodules("paramiko")],
    excludes=["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.Qt3DCore",
              "PySide6.QtMultimedia", "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtPdf"],
    noarchive=False,
)
pyz = PYZ(analysis.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="AmneziaControl",
    icon=os.path.join(HERE, "amnezia_panel", "assets", "icon.ico"),
    console=False,
    upx=False,
    disable_windowed_traceback=True,
)
