"""capa 방식의 기능 탐지 규칙.

규칙 하나는 '조건 그룹'의 목록이다. 모든 그룹이 충족되어야 규칙이 매치되고,
그룹 안의 특징(feature)은 하나만 있으면 그 그룹이 충족된다 (AND of ORs).

특징 문법
    api:Name   Import(또는 동적 로딩용 문자열)에 Name, NameA, NameW 가 있으면 매치
    str:regex  추출된 문자열 중 하나가 정규식(대소문자 무시)에 매치

severity: 1 = 정보(정상 프로그램도 흔함), 2 = 주의, 3 = 높음
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    attack: str  # MITRE ATT&CK 기법 ID
    severity: int
    groups: tuple[tuple[str, ...], ...]
    description: str = ""


def _r(name, category, attack, severity, *groups, description=""):
    return Rule(name, category, attack, severity, tuple(tuple(g) for g in groups), description)


INJECTION = "프로세스 인젝션"
EVASION = "방어 회피 / 분석 방해"
PERSISTENCE = "지속성"
PRIVILEGE = "권한 상승"
CREDENTIAL = "자격 증명 접근"
DISCOVERY = "정보 수집"
COLLECTION = "데이터 수집"
C2 = "네트워크 / C2"
EXECUTION = "실행"
IMPACT = "파괴 / 랜섬웨어"
PAYLOAD = "페이로드 처리"

RULES: list[Rule] = [
    # ---------------- 프로세스 인젝션 ----------------
    _r("원격 프로세스에 메모리 할당 및 쓰기", INJECTION, "T1055", 3,
       ["api:VirtualAllocEx", "api:NtAllocateVirtualMemory", "api:ZwAllocateVirtualMemory"],
       ["api:WriteProcessMemory", "api:NtWriteVirtualMemory", "api:ZwWriteVirtualMemory"]),
    _r("원격 스레드 생성", INJECTION, "T1055", 3,
       ["api:CreateRemoteThread", "api:CreateRemoteThreadEx", "api:NtCreateThreadEx", "api:RtlCreateUserThread"]),
    _r("APC 큐를 이용한 인젝션", INJECTION, "T1055.004", 3,
       ["api:QueueUserAPC", "api:NtQueueApcThread", "api:NtQueueApcThreadEx"],
       ["api:OpenThread", "api:CreateProcess", "api:NtOpenThread"]),
    _r("스레드 컨텍스트 하이재킹", INJECTION, "T1055.003", 3,
       ["api:SetThreadContext", "api:NtSetContextThread", "api:Wow64SetThreadContext"],
       ["api:GetThreadContext", "api:NtGetContextThread", "api:Wow64GetThreadContext"]),
    _r("프로세스 할로잉 (Process Hollowing)", INJECTION, "T1055.012", 3,
       ["api:CreateProcess", "api:CreateProcessInternal"],
       ["api:NtUnmapViewOfSection", "api:ZwUnmapViewOfSection"],
       ["api:WriteProcessMemory", "api:NtWriteVirtualMemory"]),
    _r("섹션 매핑을 이용한 인젝션", INJECTION, "T1055", 2,
       ["api:NtCreateSection", "api:ZwCreateSection"],
       ["api:NtMapViewOfSection", "api:ZwMapViewOfSection"]),
    _r("다른 프로세스 핸들 획득", INJECTION, "T1055", 1,
       ["api:OpenProcess", "api:NtOpenProcess"]),
    _r("실행 가능한 메모리 할당/권한 변경", INJECTION, "T1055", 1,
       ["api:VirtualAlloc", "api:VirtualProtect", "api:NtProtectVirtualMemory", "api:VirtualProtectEx"]),

    # ---------------- 방어 회피 / 분석 방해 ----------------
    _r("디버거 탐지", EVASION, "T1622", 1,
       ["api:IsDebuggerPresent", "api:CheckRemoteDebuggerPresent", "api:NtQueryInformationProcess",
        "api:OutputDebugString", "api:NtSetInformationThread"]),
    _r("가상 머신 / 샌드박스 탐지 문자열", EVASION, "T1497.001", 2,
       [r"str:\b(vmware|vbox|virtualbox|qemu|xen|sandboxie|sbiedll|vmtoolsd|vboxservice|vboxtray|cuckoo|"
        r"joebox|wine_get_unix_file_name|prl_tools|vmsrvc)"]),
    _r("분석 도구 탐지 문자열", EVASION, "T1622", 2,
       [r"str:\b(ollydbg|x64dbg|x32dbg|windbg|idaq|ida64|immunity|wireshark|fiddler|procmon|procexp|"
        r"processhacker|tcpview|autoruns|regmon|filemon|pestudio|dnspy)"]),
    _r("동적 API 해석 (LoadLibrary + GetProcAddress)", EVASION, "T1106", 1,
       ["api:LoadLibrary", "api:LoadLibraryEx", "api:LdrLoadDll", "api:GetModuleHandle"],
       ["api:GetProcAddress", "api:LdrGetProcedureAddress"]),
    _r("이벤트 로그 삭제", EVASION, "T1070.001", 3,
       ["api:ClearEventLog", "api:EvtClearLog", r"str:wevtutil(\.exe)?\s+(cl|clear-log)", r"str:Clear-EventLog"]),
    _r("Windows Defender / 보안 기능 비활성화", EVASION, "T1562.001", 3,
       [r"str:DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|Set-MpPreference|"
        r"Add-MpPreference\s+-Exclusion|DisableIOAVProtection|netsh\s+(advfirewall|firewall)\s+set"]),
    _r("자기 삭제", EVASION, "T1070.004", 2,
       [r"str:(cmd(\.exe)?\s+/c\s+(ping|timeout|choice)[^&]*&\s*del)|(:Repeat\s+del)|(del\s+%0)"]),
    _r("파일 숨김 속성 설정", EVASION, "T1564.001", 1,
       [r"str:attrib(\.exe)?\s+\+[hs]"]),
    _r("커널 드라이버 로드", EVASION, "T1014", 2,
       ["api:NtLoadDriver", "api:ZwLoadDriver"]),

    # ---------------- 지속성 ----------------
    _r("Run 레지스트리 키 등록", PERSISTENCE, "T1547.001", 2,
       [r"str:\\CurrentVersion\\(Run|RunOnce|RunServices|Policies\\Explorer\\Run)\b"]),
    _r("Winlogon Shell / Userinit 변조", PERSISTENCE, "T1547.004", 3,
       [r"str:\\Winlogon\\?$"], [r"str:^(Userinit|Shell)$"],
       ["api:RegSetValueEx", "api:RegSetKeyValue", r"str:reg(\.exe)?\s+add"]),
    _r("IFEO 디버거 등록 (실행 가로채기)", PERSISTENCE, "T1546.012", 3,
       [r"str:Image File Execution Options"], [r"str:^Debugger$"],
       ["api:RegSetValueEx", "api:RegSetKeyValue", "api:RegCreateKeyEx", r"str:reg(\.exe)?\s+add"]),
    _r("AppInit_DLLs 등록", PERSISTENCE, "T1546.010", 3,
       [r"str:^AppInit_DLLs$"], ["api:RegSetValueEx", "api:RegSetKeyValue", r"str:reg(\.exe)?\s+add"]),
    _r("서비스 생성", PERSISTENCE, "T1543.003", 2,
       ["api:CreateService", r"str:\bsc(\.exe)?\s+create\b"]),
    _r("예약 작업 등록", PERSISTENCE, "T1053.005", 2,
       [r"str:schtasks(\.exe)?\s+/create|ITaskScheduler|Register-ScheduledTask|\\Microsoft\\Windows\\Task"]),
    _r("시작 프로그램 폴더 사용", PERSISTENCE, "T1547.001", 2,
       [r"str:\\Start Menu\\Programs\\Startup|shell:startup"]),
    _r("WMI 이벤트 구독", PERSISTENCE, "T1546.003", 3,
       [r"str:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer"]),

    # ---------------- 권한 상승 ----------------
    _r("토큰 권한 조정", PRIVILEGE, "T1134", 2,
       ["api:AdjustTokenPrivileges", "api:RtlAdjustPrivilege"],
       ["api:OpenProcessToken", "api:LookupPrivilegeValue", "api:RtlAdjustPrivilege"]),
    _r("SeDebugPrivilege 요청", PRIVILEGE, "T1134", 2,
       [r"str:SeDebugPrivilege"]),
    _r("토큰 탈취 / 사칭", PRIVILEGE, "T1134.001", 2,
       ["api:DuplicateTokenEx", "api:ImpersonateLoggedOnUser", "api:SetThreadToken", "api:CreateProcessWithToken"]),
    _r("UAC 우회 정황", PRIVILEGE, "T1548.002", 3,
       [r"str:ms-settings\\shell\\open\\command|\\mscfile\\shell\\open\\command|fodhelper\.exe|"
        r"computerdefaults\.exe|sdclt\.exe|eventvwr\.exe|cmstp\.exe"]),

    # ---------------- 자격 증명 접근 ----------------
    _r("LSASS 메모리 덤프", CREDENTIAL, "T1003.001", 3,
       [r"str:\blsass(\.exe)?\b"],
       ["api:MiniDumpWriteDump", "api:OpenProcess", "api:NtReadVirtualMemory", "api:ReadProcessMemory"]),
    _r("Mimikatz 관련 문자열", CREDENTIAL, "T1003", 3,
       [r"str:mimikatz|sekurlsa|kerberos::|lsadump::|gentilkiwi"]),
    _r("브라우저 저장 자격 증명 접근", CREDENTIAL, "T1555.003", 3,
       [r"str:\\(Google\\Chrome|Microsoft\\Edge|BraveSoftware|Mozilla\\Firefox)\\|Login Data|logins\.json|"
        r"key4\.db|signons\.sqlite|cookies\.sqlite"],
       ["api:CryptUnprotectData", "api:BCryptDecrypt", r"str:sqlite|encrypted_key|os_crypt"]),
    _r("DPAPI로 보호된 데이터 복호화", CREDENTIAL, "T1555", 1,
       ["api:CryptUnprotectData"]),
    _r("키 입력 가로채기 (키로깅)", CREDENTIAL, "T1056.001", 2,
       ["api:SetWindowsHookEx", "api:GetAsyncKeyState", "api:GetKeyboardState", "api:RegisterRawInputDevices"],
       ["api:GetForegroundWindow", "api:GetWindowText", "api:CallNextHookEx", "api:GetRawInputData",
        "api:MapVirtualKey", "api:ToUnicode", "api:GetKeyState"]),
    _r("SAM / SECURITY 하이브 접근", CREDENTIAL, "T1003.002", 3,
       [r"str:\\(SAM|SECURITY)\\(Domains|Policy)|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)"]),

    # ---------------- 정보 수집 ----------------
    _r("프로세스 목록 조회", DISCOVERY, "T1057", 1,
       ["api:CreateToolhelp32Snapshot", "api:EnumProcesses", "api:NtQuerySystemInformation",
        "api:WTSEnumerateProcesses"]),
    _r("시스템 / 사용자 정보 수집", DISCOVERY, "T1082", 1,
       ["api:GetComputerName", "api:GetComputerNameEx", "api:GetUserName", "api:GetVersionEx", "api:RtlGetVersion",
        "api:GetNativeSystemInfo", "api:NetWkstaGetInfo"]),
    _r("파일 / 디렉터리 탐색", DISCOVERY, "T1083", 1,
       ["api:FindFirstFile", "api:FindFirstFileEx", "api:NtQueryDirectoryFile"],
       ["api:FindNextFile", "api:NtQueryDirectoryFile"]),
    _r("드라이브 열거", DISCOVERY, "T1083", 1,
       ["api:GetLogicalDrives", "api:GetLogicalDriveStrings"],
       ["api:GetDriveType"]),
    _r("네트워크 설정 / 공유 조회", DISCOVERY, "T1016", 1,
       ["api:GetAdaptersInfo", "api:GetAdaptersAddresses", "api:NetShareEnum", "api:WNetEnumResource",
        "api:GetIpNetTable"]),
    _r("보안 제품 탐지 문자열", DISCOVERY, "T1518.001", 2,
       [r"str:\b(avp\.exe|avgui|avastui|msmpeng|mbam|bdagent|ekrn\.exe|egui\.exe|kav|norton|mcafee|"
        r"kaspersky|bitdefender|eset|sophos|crowdstrike|sentinelone|carbonblack)"]),

    # ---------------- 데이터 수집 ----------------
    _r("화면 캡처", COLLECTION, "T1113", 1,
       ["api:BitBlt", "api:StretchBlt", "api:PrintWindow"],
       ["api:GetDC", "api:GetWindowDC", "api:CreateCompatibleDC"],
       ["api:GetDesktopWindow", "api:GetSystemMetrics", "api:CreateCompatibleBitmap"]),
    _r("클립보드 읽기", COLLECTION, "T1115", 1,
       ["api:GetClipboardData"], ["api:OpenClipboard"]),
    _r("오디오 / 웹캠 녹화", COLLECTION, "T1123", 2,
       ["api:waveInOpen", "api:mciSendString", "api:capCreateCaptureWindow", "api:MFEnumDeviceSources"]),

    # ---------------- 네트워크 / C2 ----------------
    _r("소켓 통신", C2, "T1095", 1,
       ["api:WSAStartup", "api:socket", "api:WSASocket"],
       ["api:connect", "api:send", "api:recv", "api:WSAConnect", "api:WSASend", "api:WSARecv", "api:sendto"]),
    _r("HTTP 통신 (WinINet / WinHTTP)", C2, "T1071.001", 1,
       ["api:InternetOpen", "api:InternetConnect", "api:HttpOpenRequest", "api:HttpSendRequest",
        "api:WinHttpOpen", "api:WinHttpConnect", "api:WinHttpSendRequest", "api:InternetOpenUrl"]),
    _r("파일 다운로드", C2, "T1105", 2,
       ["api:URLDownloadToFile", "api:URLDownloadToCacheFile",
        r"str:DownloadFile|DownloadString|Invoke-WebRequest|certutil(\.exe)?\s+-urlcache|bitsadmin(\.exe)?\s+/transfer"]),
    _r("외부 IP 확인 서비스 접근", C2, "T1016", 2,
       [r"str:(api\.ipify\.org|checkip\.dyndns|ipinfo\.io|icanhazip|ip-api\.com|myexternalip|wtfismyip)"]),
    _r("Tor / 익명 네트워크 사용 정황", C2, "T1090.003", 2,
       [r"str:\.onion\b|tor2web|torproject"]),
    _r("메신저 / 클라우드 서비스를 이용한 통신", C2, "T1102", 2,
       [r"str:api\.telegram\.org|discord(app)?\.com/api/webhooks|pastebin\.com/raw|hastebin|transfer\.sh"]),
    _r("하드코딩된 User-Agent", C2, "T1071.001", 1,
       [r"str:Mozilla/\d\.\d \("]),

    # ---------------- 실행 ----------------
    _r("새 프로세스 실행", EXECUTION, "T1106", 1,
       ["api:CreateProcess", "api:CreateProcessAsUser", "api:WinExec", "api:ShellExecute", "api:ShellExecuteEx",
        "api:NtCreateUserProcess"]),
    _r("명령 셸 / 스크립트 엔진 실행", EXECUTION, "T1059", 2,
       [r"str:\bcmd(\.exe)?\s+/[ck]\b|\bpowershell(\.exe)?\b|\bwscript(\.exe)?\b|\bcscript(\.exe)?\b|\bmshta(\.exe)?\b"]),
    _r("인코딩 / 숨김 PowerShell 실행", EXECUTION, "T1059.001", 3,
       [r"str:powershell[^\n]{0,80}(-e(nc(odedcommand)?)?\s|-w(indowstyle)?\s+hidden|-nop\b|bypass)|"
        r"FromBase64String|Invoke-Expression|\bIEX\s*[(\[]"]),
    _r("LOLBin을 이용한 실행", EXECUTION, "T1218", 2,
       [r"str:\b(rundll32|regsvr32|mshta|installutil|regasm|regsvcs|msbuild|cmstp)(\.exe)?\b"]),
    _r("WMI를 이용한 실행 / 조회", EXECUTION, "T1047", 2,
       [r"str:\bwmic(\.exe)?\b|Win32_Process|IWbemServices|ExecQuery|root\\cimv2"]),

    # ---------------- 파괴 / 랜섬웨어 ----------------
    _r("볼륨 섀도 복사본 / 백업 삭제", IMPACT, "T1490", 3,
       [r"str:vssadmin(\.exe)?\s+(delete|resize)|shadowcopy\s+delete|wbadmin(\.exe)?\s+delete|"
        r"bcdedit(\.exe)?[^\n]{0,40}(recoveryenabled|bootstatuspolicy)|Win32_ShadowCopy"]),
    _r("랜섬 노트 / 결제 관련 문자열", IMPACT, "T1486", 3,
       [r"str:your (files|documents|network)[^\n]{0,40}(encrypted|locked)|ransom|decrypt(ion)?\s+(key|tool|software)|"
        r"\bbitcoin\b|\bbtc\b wallet|\bmonero\b|how[_ -]to[_ -](decrypt|restore)|readme[^\n]{0,10}\.txt"]),
    _r("파일 암호화 정황 (암호화 API + 파일 탐색)", IMPACT, "T1486", 2,
       ["api:CryptEncrypt", "api:BCryptEncrypt", "api:CryptGenKey", "api:BCryptGenerateSymmetricKey"],
       ["api:FindFirstFile", "api:FindFirstFileEx"],
       ["api:MoveFile", "api:MoveFileEx", "api:WriteFile", "api:SetFileAttributes"]),
    _r("물리 디스크 / MBR 직접 접근", IMPACT, "T1561.002", 2,
       [r"str:\\\\\.\\PhysicalDrive"], ["api:WriteFile", "api:DeviceIoControl"]),
    _r("시스템 종료 / 재부팅", IMPACT, "T1529", 1,
       ["api:ExitWindowsEx", "api:InitiateSystemShutdown", "api:InitiateSystemShutdownEx", "api:NtShutdownSystem",
        "api:NtRaiseHardError"]),
    _r("암호화 API 사용", IMPACT, "T1027", 1,
       ["api:CryptAcquireContext", "api:CryptEncrypt", "api:CryptDecrypt", "api:BCryptOpenAlgorithmProvider",
        "api:CryptImportKey", "api:CryptDeriveKey"]),

    # ---------------- 페이로드 처리 ----------------
    _r("리소스에 포함된 데이터 추출", PAYLOAD, "T1027.009", 1,
       ["api:FindResource", "api:FindResourceEx"], ["api:LoadResource"], ["api:LockResource", "api:SizeofResource"]),
    _r("리소스 데이터를 파일로 드롭", PAYLOAD, "T1105", 1,
       ["api:FindResource", "api:FindResourceEx"], ["api:LoadResource"],
       ["api:CreateFile"], ["api:WriteFile"]),
    _r("임시 폴더에 파일 생성", PAYLOAD, "T1074.001", 1,
       ["api:GetTempPath", "api:GetTempFileName", r"str:%te?mp%\\"]),
    _r("Base64 디코딩", PAYLOAD, "T1140", 1,
       ["api:CryptStringToBinary", r"str:FromBase64String"]),
]
