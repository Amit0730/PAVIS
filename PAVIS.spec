# PyInstaller build entry point for the existing Tk desktop application.
from pathlib import Path

root = Path(SPECPATH)
icon = root / "pavis.ico"
if not icon.is_file():
    raise FileNotFoundError("Run Build-PavisIcon.ps1 with the original logo first.")

analysis = Analysis(
    [str(root / "pavis_desktop.py")],
    pathex=[str(root)],
    datas=[(str(icon), "."), (str(root / "pavis_logo.png"), "."),
           (str(root / "PavisStartup.ps1"), ".")],
)
python_archive = PYZ(analysis.pure)
exe = EXE(python_archive, analysis.scripts, [], exclude_binaries=True,
          name="PAVIS", console=False, icon=str(icon))
distribution = COLLECT(exe, analysis.binaries, analysis.datas, name="PAVIS")
