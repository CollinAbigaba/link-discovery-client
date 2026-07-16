; Inno Setup script for the Link Discovery Client
; Built automatically by GitHub Actions; can also be compiled locally with
; Inno Setup 6 (https://jrsoftware.org/isinfo.php): iscc LinkDiscovery.iss

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

[Setup]
AppId={{9C4A7E31-5D2B-4F8A-9E67-3B1C8A0D4F55}
AppName=Link Discovery Client
AppVersion={#MyAppVersion}
AppPublisher=Collin
DefaultDirName={autopf}\Link Discovery Client
DefaultGroupName=Link Discovery Client
UninstallDisplayIcon={app}\LinkDiscovery.exe
OutputDir=..\dist
OutputBaseFilename=LinkDiscoveryClient-Setup-{#MyAppVersion}
SetupIconFile=..\assets\icon.ico
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
LicenseFile=..\LICENSE

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\LinkDiscovery.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Link Discovery Client"; Filename: "{app}\LinkDiscovery.exe"
Name: "{group}\Usage notes"; Filename: "{app}\README.txt"
Name: "{autodesktop}\Link Discovery Client"; Filename: "{app}\LinkDiscovery.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\LinkDiscovery.exe"; Description: "{cm:LaunchProgram,Link Discovery Client}"; Flags: nowait postinstall skipifsilent shellexec
