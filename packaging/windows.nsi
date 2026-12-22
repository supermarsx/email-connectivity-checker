Unicode true
Name "Email Connectivity Checker"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\Email Connectivity Checker"
RequestExecutionLevel user
SetCompressor /SOLID lzma

Section
  ; Refuse to overwrite any existing names, including a previous installation.
  IfFileExists "$INSTDIR\ectool.exe" occupied
  IfFileExists "$INSTDIR\ecc-gui.exe" occupied
  IfFileExists "$INSTDIR\license.md" occupied
  IfFileExists "$INSTDIR\Uninstall.exe" occupied
  IfFileExists "$INSTDIR\.ecc-setup-owner" occupied
  SetOutPath "$INSTDIR"
  ClearErrors
  FileOpen $0 "$INSTDIR\.ecc-setup-owner" w
  IfErrors marker_failed
  FileWrite $0 "ECC-Setup-8b28150d-fad0-465e-963f-c92113037acb"
  FileClose $0
  SetOverwrite off
  File "${PAYLOAD}\ectool.exe"
  File "${PAYLOAD}\ecc-gui.exe"
  File "${PAYLOAD}\license.md"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  Goto done
marker_failed:
  SetErrorLevel 1
  Goto done
occupied:
  SetErrorLevel 1
  IfSilent +2
  MessageBox MB_OK|MB_ICONSTOP "The destination already has an ECC file. Use a fresh folder or uninstall ECC first."
done:
SectionEnd

Section "Uninstall"
  ClearErrors
  FileOpen $0 "$INSTDIR\.ecc-setup-owner" r
  IfErrors foreign
  FileRead $0 $1
  FileClose $0
  StrCmp $1 "ECC-Setup-8b28150d-fad0-465e-963f-c92113037acb" +1 foreign
  Delete "$INSTDIR\ectool.exe"
  Delete "$INSTDIR\ecc-gui.exe"
  Delete "$INSTDIR\license.md"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$INSTDIR\.ecc-setup-owner"
  RMDir "$INSTDIR"
  Goto done
foreign:
  SetErrorLevel 1
done:
SectionEnd
