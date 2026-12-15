#define MyAppName "AttachmentGuard"
#ifndef MyAppVersion
  #define MyAppVersion "0.3.0"
#endif
#define RepoRoot ExtractFileDir(SourcePath) + "\.."
#define AppSourceDir RepoRoot + "\dist\release\AttachmentGuard"

[Setup]
AppId={{55B4B6D7-5BA5-482F-875D-30D170ACAC38}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=AttachmentGuard
DefaultDirName={localappdata}\Programs\AttachmentGuard
DefaultGroupName=AttachmentGuard
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#RepoRoot}\dist\installer
OutputBaseFilename=AttachmentGuard-Setup-{#MyAppVersion}-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\AttachmentGuard.exe
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductVersion={#MyAppVersion}
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#AppSourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\AttachmentGuard"; Filename: "{app}\AttachmentGuard.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\AttachmentGuard"; Filename: "{app}\AttachmentGuard.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\AttachmentGuard.exe"; Description: "Launch AttachmentGuard"; Flags: postinstall nowait skipifsilent
