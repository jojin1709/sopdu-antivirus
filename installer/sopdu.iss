; Sopdu Antivirus — Inno Setup Installer Script
; "Guardian of your frontier."
; Build binaries first:
;   cargo build --release --workspace

#define MyAppName "Sopdu Antivirus"
#define MyAppVersion "0.1.1"
#define MyAppPublisher "JOJIN JOHN"
#define MyAppExeName "sopdu-ui.exe"
#define MyServiceExeName "sopdu-service.exe"

[Setup]
AppId={{8D4F6A2E-1B9C-4E7A-9F22-5E10C8B3A104}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Sopdu
DefaultGroupName=Sopdu
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\target\installer
OutputBaseFilename=SopduSetup-{#MyAppVersion}-x64
SetupIconFile=..\docs\assets\sopdu.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\sopdu-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sopdu-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sopdu-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\rules\sopdu_base.yar"; DestDir: "{commonappdata}\Sopdu\rules"; Flags: ignoreversion
Source: "..\crates\sopdu-engine\data\sample_signatures.db"; DestDir: "{commonappdata}\Sopdu"; DestName: "signatures.db"; Flags: onlyifdoesntexist

[Dirs]
Name: "{commonappdata}\Sopdu"
Name: "{commonappdata}\Sopdu\logs"
Name: "{commonappdata}\Sopdu\quarantine"
Name: "{commonappdata}\Sopdu\rules"

[Icons]
Name: "{group}\Sopdu"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Sopdu"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "sc.exe"; Parameters: "stop SopduService"; Flags: runhidden
Filename: "sc.exe"; Parameters: "delete SopduService"; Flags: runhidden
Filename: "icacls.exe"; Parameters: """{commonappdata}\Sopdu"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F /grant:r *S-1-5-32-544:(OI)(CI)F"; Flags: runhidden
Filename: "sc.exe"; Parameters: "create SopduService binPath= ""{app}\{#MyServiceExeName}"" start= auto DisplayName= ""Sopdu Antivirus Service"""; Flags: runhidden
Filename: "sc.exe"; Parameters: "sdset SopduService D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)"; Flags: runhidden
Filename: "sc.exe"; Parameters: "start SopduService"; Flags: runhidden
Filename: "{app}\{#MyAppExeName}"; Description: "{#StringChange(MyAppName, '&', '&&')}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop SopduService"; Flags: runhidden; RunOnceId: "StopSopduService"
Filename: "sc.exe"; Parameters: "delete SopduService"; Flags: runhidden; RunOnceId: "DeleteSopduService"
