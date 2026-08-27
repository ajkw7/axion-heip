; Windows-native wizard front end for scripts/setup.sh. This installs
; nothing on the Windows side (Uninstallable=no, no [Files]) — the actual
; work (build tools, optional Tauri GUI deps, building OpenFHE from
; source, starting heip-server, building heip-gui) happens in
; CurStepChanged(ssPostInstall) below, which is the normal Inno Setup way
; to run custom work during installation: it fires while the standard
; "Installing" page is already showing, same place file-copying progress
; would appear. The Finished page's checkbox is a normal stock [Run]
; entry that just launches the already-built heip-gui.exe - fast, like
; any installer's "launch the app now" option. Compile with Inno Setup
; 6's ISCC.exe; output lands in dist\.
#define MyAppName "Axion (HEIP) Dev Setup"
#define MyAppVersion "0.1.0"
#define RepoRoot ExtractFileDir(RemoveBackslashUnlessRoot(SourcePath))

[Setup]
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Axion (HEIP) project
DefaultDirName={#RepoRoot}
DisableProgramGroupPage=yes
Uninstallable=no
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
SetupIconFile=..\crates\heip-gui\icons\icon.ico
WizardImageFile=wizard-large.bmp
WizardSmallImageFile=wizard-small.bmp
OutputDir=dist
OutputBaseFilename=Axion-Setup
Compression=lzma
SolidCompression=yes

[Messages]
WelcomeLabel2=This wizard configures the WSL build environment for the Axion (HEIP) project: base build tools (git/gcc/g++/make/cmake/pkg-config), optionally the Tauri GUI's GTK3/WebKitGTK dev headers, and building + installing OpenFHE from source. It can then start heip-server inside WSL and build heip-gui natively on Windows.%n%nThis only supports Debian/Ubuntu-based WSL. This can take a while the first time (building OpenFHE from source alone can take 10-20 minutes) - progress shows on the Installing page.
WizardSelectDir=Axion Project Location
SelectDirDesc=Where is your Axion (HEIP) checkout?
SelectDirLabel3=Setup will configure the WSL dev environment for the Axion checkout in the folder below. This must be the root of your git clone (it should contain Cargo.toml and scripts\setup.sh).
SelectDirBrowseLabel=To continue, click Next. If you'd like to select a different folder, click Browse.
FinishedLabel=Setup has finished configuring the Axion (HEIP) build environment.%n%nUse the desktop shortcut below (if created) to launch the app, or see README.md for the manual commands.

[Types]
Name: "full"; Description: "Full setup (recommended)"
Name: "compact"; Description: "Base build tools only"
Name: "custom"; Description: "Custom"; Flags: iscustom

[Components]
Name: "tools"; Description: "Base build tools (git, gcc/g++, make, cmake, pkg-config) inside WSL"; Types: full compact custom; Flags: fixed
Name: "gui"; Description: "Tauri GUI dependencies (GTK3 / WebKitGTK dev headers) inside WSL - needed for heip-gui and examples\glass-tauri; skip if you only need heip-server"; Types: full
Name: "openfhe"; Description: "Build and install OpenFHE from source into ~/.local/openfhe inside WSL - required by every crate except heip-gui; takes roughly 10-20 minutes"; Types: full
Name: "build"; Description: "Run 'cargo build --workspace' in WSL once setup finishes, to confirm everything builds"; Types: full
Name: "launch"; Description: "Start heip-server in WSL and build heip-gui natively on Windows (WebView2) once setup finishes"; Types: full

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked; Check: ShouldOfferLaunch

[Icons]
Name: "{autodesktop}\HEIP"; Filename: "powershell.exe"; Parameters: "{code:BuildGuiLaunchParameters}"; IconFilename: "{app}\crates\heip-gui\icons\icon.ico"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "{code:BuildGuiLaunchParameters}"; Description: "Launch HEIP now"; Flags: postinstall skipifsilent nowait; Check: ShouldOfferLaunch

[Code]
type
  TMsg = record
    hWnd: LongWord;
    message: LongWord;
    wParam: LongWord;
    lParam: LongWord;
    time: LongWord;
    ptX: LongWord;
    ptY: LongWord;
  end;

// Inno's built-in Sleep() blocks the UI thread like the raw Win32 Sleep -
// it does NOT pump window messages. Sitting in a Sleep() loop below would
// otherwise make Windows mark this window "Not Responding" for the whole
// run. PeekMessage/TranslateMessage/DispatchMessage is the standard Inno
// Setup workaround - a hand-rolled message pump - called every tick.
function PeekMessage(var lpMsg: TMsg; hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg: LongWord): Boolean;
  external 'PeekMessageA@user32.dll stdcall';
function TranslateMessage(const lpMsg: TMsg): Boolean;
  external 'TranslateMessage@user32.dll stdcall';
function DispatchMessage(const lpMsg: TMsg): LongInt;
  external 'DispatchMessageA@user32.dll stdcall';

procedure PumpMessages;
var
  Msg: TMsg;
begin
  while PeekMessage(Msg, 0, 0, 0, 1) do
  begin
    TranslateMessage(Msg);
    DispatchMessage(Msg);
  end;
end;

// --- System Check page ---------------------------------------------------
// A custom page right after Welcome, so a missing prerequisite (WSL isn't
// installed at all) surfaces immediately instead of after the user has
// already picked a folder and components and started ssPostInstall. WSL
// itself is a hard requirement (Result stays False in NextButtonClick
// below); a missing distro or low disk space are shown as warnings but
// don't block Next — scripts/setup.sh already reports those clearly on
// its own, this is just an earlier heads-up.
var
  SysCheckPage: TWizardPage;
  WslLabel, DistroLabel, DiskLabel, HintLabel: TNewStaticText;
  WslInstalled: Boolean;
  StageLabels: array[0..5] of TNewStaticText;
  StageNames: array[0..5] of String;

function CheckWslInstalled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\wsl.exe'));
end;

// wsl --status exits 0 when the WSL service itself is functional (default
// distro set, virtualization working). It says nothing about *which*
// distro is registered or whether it's Debian/Ubuntu-based - that's left
// to scripts/setup.sh's own apt-get check to report precisely, since
// parsing `wsl -l` output here would mean handling its UTF-16 console
// encoding in Pascal Script for no real gain.
function CheckWslStatusOk(): Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  if not WslInstalled then
    Exit;
  if Exec(ExpandConstant('{sys}\wsl.exe'), '--status', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := (ResultCode = 0);
end;

function GetDiskFreeGB(var FreeGB: Extended): Boolean;
var
  Free, Total: Int64;
begin
  Result := GetSpaceOnDisk64(ExpandConstant('{sd}'), Free, Total);
  if Result then
    FreeGB := Free / 1073741824.0
  else
    FreeGB := 0;
end;

procedure RunSystemChecks();
var
  FreeGB: Extended;
  DiskQueried: Boolean;
begin
  WslInstalled := CheckWslInstalled();
  if WslInstalled then
  begin
    WslLabel.Caption := '  OK    WSL is installed';
    WslLabel.Font.Color := clGreen;
    if CheckWslStatusOk() then
    begin
      DistroLabel.Caption := '  OK    WSL reports it''s ready (wsl --status)';
      DistroLabel.Font.Color := clGreen;
    end
    else
    begin
      DistroLabel.Caption := '  !     No ready WSL distro detected yet';
      DistroLabel.Font.Color := clOlive;
    end;
  end
  else
  begin
    WslLabel.Caption := '  X     WSL was not found on this machine';
    WslLabel.Font.Color := clRed;
    DistroLabel.Caption := '  -     (skipped - WSL itself is missing)';
    DistroLabel.Font.Color := clGray;
  end;

  DiskQueried := GetDiskFreeGB(FreeGB);
  if not DiskQueried then
  begin
    DiskLabel.Caption := '  ?     Could not determine free disk space';
    DiskLabel.Font.Color := clGray;
  end
  else if FreeGB >= 8 then
  begin
    DiskLabel.Caption := Format('  OK    %.0f GB free on %s', [FreeGB, ExpandConstant('{sd}')]);
    DiskLabel.Font.Color := clGreen;
  end
  else
  begin
    DiskLabel.Caption := Format('  !     Only %.1f GB free on %s - OpenFHE + Rust builds want ~8 GB+', [FreeGB, ExpandConstant('{sd}')]);
    DiskLabel.Font.Color := clOlive;
  end;

  if not WslInstalled then
    HintLabel.Caption := 'Install WSL first: open PowerShell as Administrator, run "wsl --install", restart Windows, then re-run this setup.'
  else
    HintLabel.Caption := 'You can continue - any warnings above just mean a later step may need extra time, or scripts\setup.sh will explain exactly what''s missing when it gets there.';
end;

procedure RecheckButtonClick(Sender: TObject);
begin
  RunSystemChecks();
end;

// --- Step checklist on the Installing page --------------------------------
// CurStepChanged below already shows the last log line as a rotating
// status caption; this adds a persistent checklist above it so progress
// during the (up to ~20-minute) OpenFHE build reads as "here's where we
// are out of N steps" instead of one line of text that could just as
// easily be stuck as slow. Markers are plain substrings of the log
// scripts/setup.sh and scripts/launch.ps1 already print - see those
// files' say()/Write-Log calls.
function StageGlyph(Started, Done: Boolean): String;
begin
  if Done then Result := '  v  '
  else if Started then Result := '  >  '
  else Result := '  .  ';
end;

procedure SetStageLabel(Idx: Integer; Started, Done: Boolean; const Suffix: String);
begin
  StageLabels[Idx].Caption := StageGlyph(Started, Done) + StageNames[Idx] + Suffix;
  if Done then
  begin
    StageLabels[Idx].Font.Color := clGreen;
    StageLabels[Idx].Font.Style := [];
  end
  else if Started then
  begin
    StageLabels[Idx].Font.Color := clNavy;
    StageLabels[Idx].Font.Style := [fsBold];
  end
  else
  begin
    StageLabels[Idx].Font.Color := clGray;
    StageLabels[Idx].Font.Style := [];
  end;
end;

procedure UpdateStageChecklist(const LogContent: String);
var
  Started, Done: Boolean;
  Suffix: String;
begin
  Started := Pos('Checking base build tools', LogContent) > 0;
  Done := Pos('Tauri GUI dependencies', LogContent) > 0;
  SetStageLabel(0, Started, Done, '');

  Started := Done;
  Done := Pos('==> OpenFHE', LogContent) > 0;
  Suffix := '';
  if not WizardIsComponentSelected('gui') then Suffix := ' (skipped)';
  SetStageLabel(1, Started, Done, Suffix);

  Started := Done;
  Done := Pos('==> Build', LogContent) > 0;
  Suffix := '';
  if not WizardIsComponentSelected('openfhe') then Suffix := ' (skipped)';
  SetStageLabel(2, Started, Done, Suffix);

  Started := Done;
  Done := Pos('==> Done', LogContent) > 0;
  Suffix := '';
  if not WizardIsComponentSelected('build') then Suffix := ' (skipped)';
  SetStageLabel(3, Started, Done, Suffix);

  Started := (Pos('Starting heip-server', LogContent) > 0) or (Pos('heip-server already running', LogContent) > 0);
  Done := (Pos('heip-server is listening', LogContent) > 0) or (Pos('heip-server already running', LogContent) > 0);
  Suffix := '';
  if not WizardIsComponentSelected('launch') then Suffix := ' (skipped)';
  SetStageLabel(4, Started, Done, Suffix);

  Started := Pos('Building heip-gui natively', LogContent) > 0;
  Done := Pos('heip-gui built', LogContent) > 0;
  Suffix := '';
  if not WizardIsComponentSelected('launch') then Suffix := ' (skipped)';
  SetStageLabel(5, Started, Done, Suffix);
end;

procedure InitializeWizard();
var
  RecheckBtn: TNewButton;
  I: Integer;
  StageTop: Integer;
begin
  SysCheckPage := CreateCustomPage(wpWelcome, 'System Check', 'A quick look at your environment before we begin');

  WslLabel := TNewStaticText.Create(SysCheckPage);
  WslLabel.Parent := SysCheckPage.Surface;
  WslLabel.Left := 0;
  WslLabel.Top := 8;
  WslLabel.Width := SysCheckPage.SurfaceWidth;
  WslLabel.AutoSize := False;
  WslLabel.Caption := 'Checking...';

  DistroLabel := TNewStaticText.Create(SysCheckPage);
  DistroLabel.Parent := SysCheckPage.Surface;
  DistroLabel.Left := 0;
  DistroLabel.Top := WslLabel.Top + 22;
  DistroLabel.Width := SysCheckPage.SurfaceWidth;
  DistroLabel.AutoSize := False;
  DistroLabel.Caption := 'Checking...';

  DiskLabel := TNewStaticText.Create(SysCheckPage);
  DiskLabel.Parent := SysCheckPage.Surface;
  DiskLabel.Left := 0;
  DiskLabel.Top := DistroLabel.Top + 22;
  DiskLabel.Width := SysCheckPage.SurfaceWidth;
  DiskLabel.AutoSize := False;
  DiskLabel.Caption := 'Checking...';

  HintLabel := TNewStaticText.Create(SysCheckPage);
  HintLabel.Parent := SysCheckPage.Surface;
  HintLabel.Left := 0;
  HintLabel.Top := DiskLabel.Top + 34;
  HintLabel.Width := SysCheckPage.SurfaceWidth;
  HintLabel.AutoSize := False;
  HintLabel.WordWrap := True;
  HintLabel.Height := 48;
  HintLabel.Caption := '';

  RecheckBtn := TNewButton.Create(SysCheckPage);
  RecheckBtn.Parent := SysCheckPage.Surface;
  RecheckBtn.Left := 0;
  RecheckBtn.Top := HintLabel.Top + 52;
  RecheckBtn.Width := 100;
  RecheckBtn.Height := 24;
  RecheckBtn.Caption := 'Recheck';
  RecheckBtn.OnClick := @RecheckButtonClick;

  RunSystemChecks();

  StageNames[0] := 'Base build tools';
  StageNames[1] := 'GUI dependencies';
  StageNames[2] := 'OpenFHE (can take 10-20 min)';
  StageNames[3] := 'Workspace build';
  StageNames[4] := 'Start heip-server';
  StageNames[5] := 'Build heip-gui';

  StageTop := WizardForm.ProgressGauge.Top + WizardForm.ProgressGauge.Height + 20;
  for I := 0 to 5 do
  begin
    StageLabels[I] := TNewStaticText.Create(WizardForm);
    StageLabels[I].Parent := WizardForm.InstallingPage;
    StageLabels[I].Left := WizardForm.StatusLabel.Left;
    StageLabels[I].Width := WizardForm.StatusLabel.Width;
    StageLabels[I].Top := StageTop + I * 18;
    StageLabels[I].AutoSize := False;
    SetStageLabel(I, False, False, '');
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = SysCheckPage.ID then
  begin
    if not WslInstalled then
    begin
      MsgBox('WSL was not found on this machine, and this project''s Windows setup depends on it. Open PowerShell as Administrator, run "wsl --install", restart Windows, then re-run this setup.', mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = wpSelectDir then
  begin
    if not FileExists(ExpandConstant('{app}\scripts\setup.sh')) then
    begin
      MsgBox('This folder does not look like an Axion checkout (scripts\setup.sh was not found there). Please Browse to the root of your Axion git clone.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

// Mirrors the selected [Components] onto scripts/launch.ps1's -Skip*
// switches, so it runs non-interactively with exactly what was picked
// here instead of doing everything by default.
function BuildLaunchArgs(Param: String): String;
var
  Args: String;
begin
  Args := '';
  if not WizardIsComponentSelected('gui') then
    Args := Args + ' -SkipGui';
  if not WizardIsComponentSelected('openfhe') then
    Args := Args + ' -SkipOpenfhe';
  if not WizardIsComponentSelected('build') then
    Args := Args + ' -SkipBuild';
  if not WizardIsComponentSelected('launch') then
    Args := Args + ' -SkipLaunch';
  Result := Args;
end;

// Only offer the "Launch HEIP now" checkbox if this run actually built
// it (the "launch" component); otherwise the exe won't exist.
function ShouldOfferLaunch(): Boolean;
begin
  Result := WizardIsComponentSelected('launch');
end;

// heip-gui.exe is a debug build (Tauri's template only applies
// windows_subsystem="windows" in release builds - see main.rs), so it's a
// console-mode executable and Windows pops up a console for it on launch
// regardless of any show-state hint passed to CreateProcess itself.
// Routing the launch through Start-Process -WindowStyle Hidden (which
// hides it after the fact, confirmed empirically - EnumWindows still
// finds the console window, just with IsWindowVisible false) actually
// suppresses it, unlike Exec's ShowCmd parameter.
function BuildGuiLaunchParameters(Param: String): String;
var
  Quote: String;
begin
  Quote := #39;
  Result := '-WindowStyle Hidden -NoProfile -Command "Start-Process -FilePath ' + Quote +
    ExpandConstant('{app}\target\debug\heip-gui.exe') + Quote + ' -WindowStyle Hidden"';
end;

// Returns the last non-blank line of the log file, to show as live
// status text on the Installing page (e.g. "Building heip-gui
// natively...") instead of a static message for the whole run.
function GetLastLogLine(LogFilePath: String): String;
var
  Content: AnsiString;
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  if not LoadStringFromFile(LogFilePath, Content) then
    Exit;
  Lines := StringSplit(Content, [#13#10], stExcludeEmpty);
  for I := GetArrayLength(Lines) - 1 downto 0 do
  begin
    if Trim(Lines[I]) <> '' then
    begin
      Result := Trim(Lines[I]);
      Exit;
    end;
  end;
end;

// Runs scripts/launch.ps1 (WSL setup, then - unless skipped - starting
// heip-server and building heip-gui) hidden in the background, while this
// runs during the normal Installing page: poll for its completion marker
// instead of blocking on ewWaitUntilTerminated, so the status text and
// progress bar can keep animating and the window stays responsive.
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  ExeParams: String;
  LogFilePath, DoneMarkerPath: String;
  ExitCodeStr: AnsiString;
  FullLogContent: AnsiString;
  Elapsed, SinceRefresh: Integer;
  StatusText: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  LogFilePath := ExpandConstant('{%TEMP}\axion-launch.log');
  DoneMarkerPath := ExpandConstant('{%TEMP}\axion-launch.done');
  DeleteFile(LogFilePath);
  DeleteFile(DoneMarkerPath);

  WizardForm.StatusLabel.Caption := 'Configuring the WSL build environment for Axion...';
  WizardForm.ProgressGauge.Style := npbstMarquee;

  // SW_HIDE below only reliably hides GUI programs - console-mode ones
  // like powershell.exe get a console window from conhost.exe that
  // typically ignores it. -WindowStyle Hidden tells PowerShell's own host
  // to hide its window itself once it starts, which is the part that
  // actually works.
  ExeParams := '-WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File "' +
    ExpandConstant('{app}\scripts\launch.ps1') + '"' + BuildLaunchArgs('');
  Exec('powershell.exe', ExeParams, '', SW_HIDE, ewNoWait, ResultCode);

  // A 100ms tick was fine for the marker-file poll itself, but far too
  // coarse for window dragging: moving the title bar needs WM_MOUSEMOVE
  // pumped continuously, not once every 100ms, or Windows' hang detector
  // flags the window "Not Responding" mid-drag even though it's not
  // actually stuck - it's just not draining the queue fast enough to look
  // interactive. 15ms (~66Hz) keeps dragging smooth; SinceRefresh tracks
  // the slower "re-read the log" cadence separately so that doesn't need
  // to change too.
  Elapsed := 0;
  SinceRefresh := 0;
  while not FileExists(DoneMarkerPath) do
  begin
    Sleep(15);
    PumpMessages;
    Elapsed := Elapsed + 15;
    SinceRefresh := SinceRefresh + 15;
    if SinceRefresh >= 500 then
    begin
      SinceRefresh := 0;
      StatusText := GetLastLogLine(LogFilePath);
      if StatusText <> '' then
        WizardForm.StatusLabel.Caption := StatusText;
      if LoadStringFromFile(LogFilePath, FullLogContent) then
        UpdateStageChecklist(FullLogContent);
    end;
    // Safety cap so a genuinely stuck run doesn't lock the wizard forever
    // (OpenFHE alone can legitimately take ~20 min; give real headroom).
    if Elapsed > 2700000 then // 45 minutes
      Break;
  end;

  // One last read after the loop exits, so a stage that finished right as
  // the done-marker appeared (same log flush) still shows as complete
  // instead of frozen mid-way at whatever the last 500ms tick saw.
  if LoadStringFromFile(LogFilePath, FullLogContent) then
    UpdateStageChecklist(FullLogContent);

  WizardForm.ProgressGauge.Style := npbstNormal;

  if not (LoadStringFromFile(DoneMarkerPath, ExitCodeStr) and (Trim(ExitCodeStr) = '0')) then
    MsgBox('Axion setup did not finish cleanly - check the log for details:' + #13#10 + LogFilePath, mbError, MB_OK);
end;
