# PE-Analyzer-GUI 구현 상세

이 문서는 **코드를 보지 않고도 같은 프로그램을 다시 만들 수 있도록** 각 모듈이 무엇을, 어떤 순서로, 어떤 기준값으로 하는지
적은 것입니다. 숫자(임계값, 점수, 상한)는 실제 코드 값 그대로입니다. 마지막의 [재구현 순서](#20-재구현-순서-체크리스트)를 따라
아래에서 위로 쌓아 가면 됩니다.

목차

1. [설계 원칙](#1-설계-원칙)
2. [개발 환경과 의존성](#2-개발-환경과-의존성)
3. [전체 구조와 데이터 흐름](#3-전체-구조와-데이터-흐름)
4. [PE 파싱 — analyzer.py](#4-pe-파싱--analyzerpy)
5. [문자열 추출과 IOC 분류 — strings.py](#5-문자열-추출과-ioc-분류--stringspy)
6. [기능 탐지 규칙 — rules.py / capabilities.py](#6-기능-탐지-규칙--rulespy--capabilitiespy)
7. [패커·컴파일러 식별 — packers.py](#7-패커컴파일러-식별--packerspy)
8. [서명 검증 — signature.py](#8-서명-검증--signaturepy)
9. [숨겨진 페이로드 — payloads.py / ciphers.py](#9-숨겨진-페이로드--payloadspy--cipherspy)
10. [에뮬레이션 언패킹 — emulate.py](#10-에뮬레이션-언패킹--emulatepy)
11. [행위 요약 — behavior.py](#11-행위-요약--behaviorpy)
12. [위험도 — risk.py](#12-위험도--riskpy)
13. [capa / FLOSS 연동 — external.py](#13-capa--floss-연동--externalpy)
14. [GUI — pe_analyzer/gui](#14-gui--pe_analyzergui)
15. [CLI와 JSON 보고서 — main.py](#15-cli와-json-보고서--mainpy)
16. [패키징 — pe_analyzer.spec](#16-패키징--pe_analyzerspec)
17. [오프라인 ISO — scripts/make_iso.ps1](#17-오프라인-iso--scriptsmake_isops1)
18. [테스트 — 테스트용 PE를 코드로 만들기](#18-테스트--테스트용-pe를-코드로-만들기)
19. [만들면서 겪은 문제와 해결](#19-만들면서-겪은-문제와-해결)
20. [재구현 순서 체크리스트](#20-재구현-순서-체크리스트)

---

## 1. 설계 원칙

- **엔진과 GUI 분리**: `pe_analyzer/core`는 Qt를 import하지 않습니다. 분석 결과는 `PEReport` dataclass 하나에 모두 담기고,
  GUI·CLI·테스트는 이 객체만 읽습니다. 덕분에 CLI(`--cli`)와 단위 테스트가 GUI 없이 돌아갑니다.
- **보고서는 dataclass 트리**: `dataclasses.asdict()`로 그대로 JSON이 됩니다. 페이로드 원본 바이트(`bytes` 필드)만 JSON에서 뺍니다.
- **판정이 아니라 근거**: 모든 탐지는 "무엇을 보고 그렇게 판단했는가"(근거 목록)를 함께 남깁니다. 위험도도 점수와 함께
  점수를 만든 요인 목록을 보여 줍니다.
- **느린 작업은 전부 백그라운드**: 파싱, capa/FLOSS, 에뮬레이션은 `QThreadPool` 작업으로 돌리고 결과만 시그널로 받습니다.
  에뮬레이션은 한 단계 더 나아가 **별도 프로세스**에서 돌립니다(죽거나 멈춰도 GUI 무사).
- **샘플을 실제로 실행하지 않음**: 동적 분석은 CPU 에뮬레이터(Unicorn)와 Windows API 흉내(speakeasy)로만 합니다.

## 2. 개발 환경과 의존성

| 구성 요소 | 버전(개발 시) | 용도 |
|---|---|---|
| Python | 3.12 (x64) | |
| pefile | 2024.8.26 | PE 파싱, 체크섬, imphash, 메모리 매핑 이미지 생성, 재배치 |
| PySide6 | 6.12 | GUI (Qt 6) |
| speakeasy-emulator | 2.1.0 | Windows 사용자 모드 에뮬레이터 (Mandiant). Unicorn 2.1.4, Capstone 5.0.9, pydantic을 함께 설치 |
| PyInstaller | 6.x | 배포용 실행 파일 (선택) |
| capa / FLOSS | v10.0.0 / v3.2.0 | 외부 실행 파일. 파이썬 의존성 아님. `tools/`에 둠 |

`requirements.txt`

```
pefile>=2024.8.26
PySide6>=6.6
speakeasy-emulator>=2.1
```

## 3. 전체 구조와 데이터 흐름

```
파일 열기 ─▶ AnalyzeTask(QRunnable, 백그라운드)
              └─ analyze_bytes(data, path, check_signature=True)
                   ├─ pefile.PE(data=..., fast_load=True) + 필요한 디렉터리만 파싱
                   │     └─ 실패하면 payloads.decode_xor_pe() → 인코딩된 PE면 EncodedPEError
                   ├─ _build_report()
                   │     ├─ 헤더/섹션/Import/Export/리소스/버전/PDB/오버레이/관찰 사항
                   │     ├─ strings.extract_strings()
                   │     ├─ capabilities.detect()  ← rules.RULES
                   │     ├─ packers.detect()
                   │     └─ payloads.scan()        (엔트로피 프로파일, 블롭, XOR 내장 PE)
                   ├─ signature.verify()            (PowerShell)
                   ├─ behavior.build(report)        ← 위험도가 행위 요약을 참고하므로 먼저
                   └─ risk.assess(report)
         ◀─ signals.finished(job_id, report, data) ─ GUI가 탭을 채움

[capa 실행] / [FLOSS 실행] ─▶ FuncTask ─▶ external.run_tool() ─▶ parse_capa / parse_floss
                                         └─ report.capa / report.floss 채우고 refresh_with_external(report)

[에뮬레이션 실행] ─▶ FuncTask ─▶ emulate.emulate()  (spawn 프로세스 안에서 speakeasy)
                                └─ report.emulation 채우고, PE·코드 페이로드를 payload_scan에 합친 뒤
                                   refresh_with_external(report)
```

`refresh_with_external(report)`는 새로 들어온 정보로 **기능 탐지 → 행위 요약 → 위험도**를 다시 계산하는 공통 함수입니다.
FLOSS가 복원한 문자열도 이때 기능 탐지 입력에 더해집니다.

---

## 4. PE 파싱 — analyzer.py

### 4.1 데이터 모델

`PEReport`(dataclass)의 주요 필드:

| 그룹 | 필드 |
|---|---|
| 파일 | `path`, `file_name`, `file_size`, `md5`, `sha1`, `sha256`, `imphash` |
| 헤더 요약 | `is_pe_plus`, `machine`, `file_type`(EXE/DLL/Driver), `subsystem`, `timestamp`, `timestamp_utc`, `image_base`, `entry_point`, `entry_section`, `linker_version`, `os_version`, `checksum_declared`, `checksum_actual`, `characteristics`, `dll_characteristics`, `is_dotnet`, `has_signature`, `has_tls`, `pdb_path`, `overlay_offset`, `overlay_size` |
| 세부 | `header_groups`(필드명·파일 오프셋·값), `data_directories`, `sections`, `imports`, `export_name`, `exports`, `resources`, `version_info`, `observations`, `parser_warnings` |
| 분석 | `strings`, `strings_total`, `capabilities`, `packers`, `risk`, `payload_scan`, `origin`, `signature` |
| 나중에 채움 | `capa`, `floss`, `emulation`, `behavior` |

하위 dataclass: `Section(name, virtual_address, virtual_size, raw_offset, raw_size, entropy, characteristics, flags)`,
`ImportedDll(dll, delay_loaded, functions)`, `ImportedFunction(name, ordinal, hint, iat_va)`,
`ExportedFunction(ordinal, name, rva, forwarder)`, `Resource(type, name, language, rva, size, entropy, magic)`.

`origin`은 "디스크의 파일이 아니라 어딘가에서 꺼낸 데이터"일 때 그 출처 설명입니다(예: `XOR 인코딩 파일 ...`,
`sample.dll 내부 0x50000에서 복원 (에뮬레이션)`). origin이 있으면 `path`는 실제 경로가 아니라 **표시용 이름**이므로
`os.path.abspath()`를 적용하지 않습니다.

### 4.2 파싱 순서

1. `pefile.PE(data=data, fast_load=True)` 후 `parse_data_directories(directories=[EXPORT, IMPORT, RESOURCE, DEBUG, TLS, DELAY_IMPORT])`.
   전부 파싱하면(특히 재배치) 큰 파일에서 느리므로 필요한 것만 파싱합니다.
2. `PEFormatError`가 나면 → `payloads.decode_xor_pe(data)`로 "XOR로 인코딩된 PE인가"를 확인합니다. 맞으면
   `EncodedPEError(message, payload)`(NotPEError의 하위 클래스)를 던져 GUI가 "복원해서 분석할까요?"를 묻게 하고, 아니면 `NotPEError`.
3. `_build_report()`가 아래 항목을 채우고, 끝나면 `pe.close()`.

### 4.3 항목별 계산 방법

- **파일 형식**: `Subsystem == NATIVE(1)` 이고 DLL 플래그가 없으면 Driver, `Characteristics & 0x2000`이면 DLL, 아니면 EXE.
- **PE32+ 여부**: `OptionalHeader.Magic == 0x20B`.
- **컴파일 시간**: `TimeDateStamp`를 UTC로. 변환 실패(범위 밖)는 "(변환 불가)". 현재보다 하루 이상 미래면 관찰 사항에 기록
  (재현 가능 빌드는 해시값을 넣기도 하므로 "~일 수도 있음"으로 표현).
- **체크섬**: 선언값 `OptionalHeader.CheckSum`과 `pe.generate_checksum()` 비교.
- **플래그 이름**: pefile의 `IMAGE_CHARACTERISTICS`, `DLL_CHARACTERISTICS`는 이름↔값 양방향 사전입니다. 키가 문자열이고
  값이 int인 항목 중 `value & bit == bit`인 것만 골라 접두사(`IMAGE_FILE_`, `IMAGE_DLLCHARACTERISTICS_`)를 떼서 정렬합니다.
- **.NET**: `DATA_DIRECTORY[COM_DESCRIPTOR]`의 주소와 크기가 모두 0이 아니면.
- **오버레이**: `pe.get_overlay_data_start_offset()`. 단, Authenticode 서명 블록(보안 디렉터리, 주소가 **파일 오프셋**)이
  파일 끝에 붙어 있으면 pefile은 이를 오버레이로 봅니다. 그래서 오버레이 시작이 보안 디렉터리 주소와 같으면
  `서명 끝 = 주소 + 크기`로 옮기고, 그 뒤에 남는 데이터가 8바이트 이하(정렬 패딩)면 오버레이 없음으로 처리합니다.
- **섹션**: 이름, VA, VirtualSize, Raw 오프셋/크기, `s.get_data()`의 섀넌 엔트로피(소수 3자리), 권한 문자열 `R/W/X`
  (`0x40000000` / `0x80000000` / `0x20000000`).
- **섀넌 엔트로피**: `-Σ (c/n)·log2(c/n)` (바이트 빈도 c). 0.0 ~ 8.0.
- **Import**: 일반 Import와 지연 로드 Import를 모두 돌며 `ImportedDll(dll, delay_loaded, functions)`. ordinal로만 import한
  함수는 이름이 없으므로, 흔한 DLL(`ws2_32.dll`, `wsock32.dll`, `oleaut32.dll`)은 ordinal→이름 표로 채웁니다
  (예: ws2_32 #4 = connect, #23 = socket, #115 = WSAStartup). 악성코드가 소켓 함수를 ordinal로 숨기는 경우를 잡기 위해서입니다.
- **Export**: `DIRECTORY_ENTRY_EXPORT.symbols` → ordinal, 이름, RVA, forwarder.
- **리소스**: 유형 → 이름 → 언어 3단계 디렉터리를 순회합니다. 유형 ID는 `pefile.RESOURCE_TYPE`으로 이름을 붙이고(`RT_` 제거),
  언어는 `pefile.LANG` / `get_sublang_name_for_lang`. 데이터는 `pe.get_data(rva, size)`로 읽어 엔트로피와 **매직 판별**을 합니다.
  매직 표: `MZ`→PE, `\x89PNG`, `\xff\xd8\xff`(JPEG), `GIF8`, `BM`, `PK\x03\x04`(ZIP), `7z\xbc\xaf`, `Rar!`, `MSCF`(CAB),
  `\x1f\x8b`(GZIP), `BZh`, `\xfd7zXZ`, `%PDF`, `\xd0\xcf\x11\xe0`(OLE), `{\rtf`, `<?xml`, `\x00\x00\x01\x00`(ICO), `RIFF`,
  `<assembly`(Manifest). 이 중 압축 형식 집합(`COMPRESSED_MAGICS`)은 "엔트로피가 높아도 정상"으로 보는 데 씁니다.
- **버전 정보**: `pe.FileInfo`에서 `Key == b"StringFileInfo"`인 항목의 `StringTable[].entries`.
- **PDB 경로**: 디버그 디렉터리 항목의 `entry.PdbFileName`.
- **헤더 탭용 필드 목록**: pefile `Structure.__keys__`를 돌며 `get_field_absolute_offset(name)`으로 **파일 오프셋**까지 기록.
  DOS / NT / File / Optional Header 네 그룹.
- **imphash**: `pe.get_imphash()` (예외 시 빈 문자열).

### 4.4 구조 이상 징후 (`observations`)

다음을 문장으로 기록해 개요 탭 아래쪽에 보여 줍니다.

- W+X 섹션 / 엔트로피 ≥ 7.2인 섹션 / Raw 크기 0인데 Virtual 크기가 있는 실행 섹션(언패킹 대상 공간)
- 엔트리 포인트가 어느 섹션에도 없음, 또는 첫 섹션이 아니면서 실행 권한 없는 섹션에 있음
- DLL이 아닌데 Import가 없음(.NET 제외)
- 체크섬 불일치, 오버레이 존재, 미래 컴파일 시간, TLS 콜백 가능성
- `DYNAMIC_BASE`(ASLR) / `NX_COMPAT`(DEP) 미설정

## 5. 문자열 추출과 IOC 분류 — strings.py

- 정규식 두 개로 추출합니다. 최소 길이 5.
  - ASCII: `rb"[\x20-\x7e\t]{5,}"`
  - UTF-16LE: `rb"(?:[\x20-\x7e\t]\x00){5,}"`
- 상한: 최대 100,000개 보관(전체 개수는 따로 셈), 한 문자열 최대 2,000자(넘으면 자르고 `…`). 결과는 오프셋 순으로 정렬.
- **분류**는 아래 순서로 정규식을 대조해 **처음 맞는 하나만** 붙입니다.

| 순서 | 분류 | 핵심 패턴 |
|---|---|---|
| 1 | url | `(https?|ftp|wss?)://` + 3자 이상 |
| 2 | ip | 각 옥텟 0~255인 점 4개 숫자, 앞뒤에 숫자/점 없음. **잡음 제거**: 첫 옥텟 0 또는 ≥224, 모든 옥텟 ≤10(버전 번호 `1.0.0.0`, `6.2.9200.0` 류), `x.0.0.0` |
| 3 | email | `local@domain.tld` |
| 4 | registry | `HKEY_*\`, `HKLM\`, `HKCU\` … 또는 `SOFTWARE\Microsoft\`, `SYSTEM\CurrentControlSet\` 등 |
| 5 | path | `C:\...`, `%VAR%\`, `\\.\`, UNC `\\host\share` |
| 6 | useragent | `mozilla/x.y`, `user-agent:` |
| 7 | suspicious | `cmd /c`, `powershell`, `vssadmin`, `schtasks`, `certutil`, `mimikatz`, `lsass`, `-enc`, `ransom`, `.onion`, `vmware`, `x64dbg` … |
| 8 | domain | 라벨들 + 알려진 TLD 목록(com, net, org, io, ru, cn, kr, top, xyz, onion …). 앞뒤가 단어/점/@가 아니어야 함 |
| 9 | base64 | 40자 이상, 숫자·소문자·대문자를 모두 포함하는 `[A-Za-z0-9+/]` + `=` 패딩 |

도메인을 URL·경로보다 뒤에 두는 것이 요점입니다. 그렇지 않으면 `kernel32.dll` 같은 값이 전부 도메인으로 분류됩니다
(TLD 목록에 `dll`이 없어서 걸러지지만, 순서가 뒤여야 URL 안의 호스트가 URL로 분류됩니다).

## 6. 기능 탐지 규칙 — rules.py / capabilities.py

### 6.1 규칙 형식

```python
@dataclass(frozen=True)
class Rule:
    name: str          # "원격 스레드 생성"
    category: str      # "프로세스 인젝션"
    attack: str        # "T1055"
    severity: int      # 1 정보, 2 주의, 3 높음
    groups: tuple[tuple[str, ...], ...]   # AND of ORs
```

- **모든 그룹**이 충족되어야 규칙이 매치되고, 그룹 안에서는 특징 **하나만** 있으면 됩니다(capa의 `and: [or: ...]`와 같은 구조).
- 특징 문법
  - `api:Name` — Import에 `Name`, `NameA`, `NameW`(대소문자 무시)가 있으면 매치. Import에 없으면 **API 이름처럼 생긴 문자열**
    (동적 로딩 대상 추정)에서 찾습니다.
  - `str:regex` — 추출된 문자열 중 하나가 정규식(IGNORECASE)에 매치.
- 예

```python
_r("프로세스 할로잉 (Process Hollowing)", INJECTION, "T1055.012", 3,
   ["api:CreateProcess", "api:CreateProcessInternal"],
   ["api:NtUnmapViewOfSection", "api:ZwUnmapViewOfSection"],
   ["api:WriteProcessMemory", "api:NtWriteVirtualMemory"]),
```

- 분류 11개: 프로세스 인젝션, 방어 회피 / 분석 방해, 지속성, 권한 상승, 자격 증명 접근, 정보 수집, 데이터 수집,
  네트워크 / C2, 실행, 파괴 / 랜섬웨어, 페이로드 처리. 규칙은 총 66개이고 목록은 `rules.py`에 그대로 있습니다.

### 6.2 매칭 엔진 (`_Features`)

1. Import 사전: `소문자 함수명 → "dll!Name"`.
2. 동적 로딩 후보 문자열: 길이 4~64이고 `str.isidentifier()`인 문자열. **파일 자신이 export하는 이름은 제외**합니다
   (export 이름 테이블에 들어 있는 문자열이라 "동적으로 부른다"는 근거가 아니기 때문). 이걸 빼먹으면 `kernel32.dll` 같은 시스템
   DLL을 열었을 때 자기 export 이름 때문에 거의 모든 규칙이 매치됩니다.
3. `api:` 특징은 Import → 문자열 순으로 찾아 근거 종류를 `import` / `dynamic`으로 구분합니다.
4. `str:` 특징은 정규식별로 결과를 캐시하고, 특징 하나당 근거를 최대 5개까지 남깁니다. FLOSS에서 온 문자열은 encoding이
   `floss-decoded` 같은 형태라 근거에 "FLOSS decoded"로 표시합니다.
5. 규칙 평가: 그룹마다 근거를 모으고, 빈 그룹이 하나라도 있으면 불일치. 근거는 `(종류, 텍스트)`로 중복 제거.
6. 정렬: 심각도 내림차순 → 분류 → 이름.

### 6.3 Imports 탭 강조용 색인

`suspicious_api_index(min_severity=2)`: 심각도 2 이상 규칙에 나오는 `api:` 이름(A/W 변형 포함) → (분류, 심각도).
단, `CreateFile`, `WriteFile`, `OpenProcess`처럼 위험 규칙의 일부지만 단독으로는 너무 흔한 API(`_COMMON_APIS`)는 빼서
Imports 탭이 온통 빨갛게 되지 않게 합니다.

## 7. 패커·컴파일러 식별 — packers.py

`PackerHit(name, kind, evidence)`, kind ∈ `packer / protector / installer / compiler / heuristic / embedded`.

1. **섹션 이름**: `UPX0/UPX1`, `.aspack`, `.MPRESS1`, `.petite`, `.nsp0`, `.themida`, `.vmp0`, `.enigma1`, `.ndata`(NSIS),
   `.gopclntab`(Go) 등 표.
2. **바이트 시그니처**: `UPX!`, `NullsoftInst`, `Inno Setup Setup Data`, `;!@Install@!UTF-8!`(7-Zip SFX), `AU3!EA06`(AutoIt),
   `MEI\x0c\x0b\x0a\x0b\x0e`·`PYZ-00.pyz`(PyInstaller), `Go build ID:`, `/rustc/`, `ConfuserEx`, `Costura` 등.
   **인스톨러 시그니처는 오버레이에서만** 찾습니다(본문에 같은 문자열이 호환성 코드로 들어 있는 정상 프로그램이 많음).
3. **.NET**: CLR 디렉터리가 있으면 `.NET (CLR)`.
4. **휴리스틱**
   - Raw 크기 0인 실행 섹션 + 엔트로피 ≥ 7.0인 섹션 → "일반 패커 정황" (UPX류 구조)
   - 엔트리 섹션 엔트로피 ≥ 7.0 / 엔트리 섹션이 W+X / 엔트리가 마지막 섹션(.NET 제외)
   - Import 함수가 1~10개뿐인데 `GetProcAddress` + `LoadLibrary*`/`GetModuleHandle*` → "최소 Import"
   - 크기 가중 평균 섹션 엔트로피 ≥ 7.0
   - 32KB 이상, 엔트로피 ≥ 7.5, 알려진 압축 형식이 아닌 리소스
5. **내장 PE**: 오프셋 1부터 `MZ`를 찾아 `e_lfanew`(0x40~0x1000) 위치에 `PE\0\0`가 있으면 기록(최대 10개).

## 8. 서명 검증 — signature.py

파일에 내장된 서명뿐 아니라 **Windows 카탈로그 서명**(시스템 파일 대부분이 이 방식)까지 확인하려고 PowerShell의
`Get-AuthenticodeSignature`를 씁니다.

```powershell
[Console]::OutputEncoding=[Text.Encoding]::UTF8;
$s=Get-AuthenticodeSignature -LiteralPath $env:PEA_TARGET;
[pscustomobject]@{Status=[string]$s.Status;Type=[string]$s.SignatureType;
  Subject=$s.SignerCertificate.Subject;Issuer=$s.SignerCertificate.Issuer;
  NotAfter=if($s.SignerCertificate){$s.SignerCertificate.NotAfter.ToString('yyyy-MM-dd')};
  Message=$s.StatusMessage}|ConvertTo-Json -Compress
```

- 경로는 **환경 변수 `PEA_TARGET`** 으로 넘깁니다. 명령줄에 경로를 끼워 넣으면 따옴표·`$`·백틱이 든 파일 이름으로 인용이
  깨지거나 명령이 주입될 수 있기 때문입니다.
- `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ...`, `CREATE_NO_WINDOW`, 20초 제한.
- 출력은 `utf-8-sig`로 디코딩해 JSON 파싱. Subject/Issuer에서 `CN=` 값만 뽑습니다.
- 메모리에서 꺼낸 데이터(origin 있음)는 파일이 없으므로 서명을 검증하지 않습니다.

## 9. 숨겨진 페이로드 — payloads.py / ciphers.py

### 9.1 엔트로피 프로파일과 고엔트로피 블롭

- 파일을 **1024바이트 창**으로 나눠 창마다 엔트로피 → `profile` (그래프의 막대).
- 엔트로피 ≥ **7.2**인 창을 이어 붙입니다. 창 1~2개의 끊김은 허용(`i - 마지막 ≤ 2`).
  (참고: 1KB 무작위 데이터의 엔트로피 ≈ 7.8, 일반 x86 코드 6.0~6.6)
- 경계 다듬기(`_refine`): 1KB 단위 경계를 **64바이트 단위**로, 256바이트 창의 엔트로피가 6.9 이상인 곳까지 늘리거나 줄입니다.
- 2048바이트 미만 구간은 버립니다.
- 판단(`verdict`)
  - 보안 디렉터리(인증서) 범위 안(±1KB) → "서명"
  - 구간이 PNG/JPEG/GIF/ZIP/7z/RAR/CAB/GZIP/BZIP2/XZ/Zstandard/PDF 시그니처로 시작 → "정상 압축 데이터"
  - 리소스 범위에 속하고 그 리소스가 압축 형식 → "정상 압축 데이터", 아니면 비고에 리소스 이름
  - 그 밖은 "의심". 단 **8192바이트 미만이면 "작은 고엔트로피 데이터"** (정상 바이너리에도 수 KB짜리 해시 테이블·압축 데이터가 흔함)
- 위치(`location`): 섹션 이름 / "오버레이" / "헤더" / "?". 위험도는 섹션 안의 의심 블롭만 반영합니다(오버레이는 인스톨러가 흔함).

### 9.2 XOR 인코딩 PE — 알려진 평문 공격

**파일 전체가 인코딩된 경우** (`decode_xor_pe`): PE 파일 앞부분은 거의 항상 같습니다.

- MSVC 링커의 표준 DOS 헤더(0x00~0x3B, `e_lfanew` 제외)와 DOS 스텁(0x40~, `"This program cannot be run in DOS mode."` 포함)
- 링커가 달라도 공통인 최소 평문: `MZ`, 예약 필드 0x1C~0x3B는 0

키 길이 L(1~128, 최소 평문은 1~32)마다:

1. 알려진 평문 위치 p마다 `key[p % L] = cipher[p] ^ plain[p]`. 같은 슬롯에 다른 값이 나오면 그 L은 탈락.
2. 비어 있는 슬롯(`e_lfanew` 위치 등)은 `e_lfanew` 후보값 0x40~0x3F8(8 간격)을 넣어 채워 봅니다.
3. 키가 전부 0이면(평문) 제외. 앞 0x1000바이트를 복호화해 `describe_pe()`가 성공하면 채택.
4. 키를 최소 주기로 줄입니다(`abab` → `ab`). 섹션 테이블로 계산한 파일 크기만큼 잘라 `RecoveredPayload("XOR", ...)`.

**파일 안에 숨긴 경우** (`find_xor_embedded_pe`, 키 길이 1~24): 위치를 모르므로 키를 모른 채 찾습니다.
반복 XOR에서는 `c[i] ^ c[i+L] = p[i] ^ p[i+L]` (키가 상쇄됨)이 성립합니다. 그래서

1. `shifted = data[:-L] XOR data[L:]`
2. `pattern = crib[:-L] XOR crib[L:]` (crib = DOS 스텁 문자열, 0x4E 위치)
3. `shifted.find(pattern)`로 위치를 찾으면, 그 자리에서 `key = cipher ^ crib`로 키를 얻고 `base = 위치 - 0x4E`에서 PE를 검증합니다.

`ciphers.xor_bytes(data, key)`는 키를 데이터 길이만큼 반복한 뒤 `int.from_bytes(...) ^ int.from_bytes(...)`로 한 번에 XOR합니다
(파이썬 루프보다 수십 배 빠름).

`describe_pe(buf)`: `MZ` + `e_lfanew`(0x40~0x1000) + `PE\0\0`를 확인하고 Machine/섹션 수/Characteristics/Magic으로
`"PE32+ DLL (AMD64), 섹션 6개"` 같은 설명과, 섹션 테이블의 `max(PointerToRawData + SizeOfRawData)`로 **파일 크기 추정값**을 돌려줍니다.
모듈 전체에서 "이 바이트가 PE인가"를 판정하는 공통 함수입니다.

### 9.3 왜 직접 복호화(키 탐색)를 넣지 않았나

처음에는 특정 암호(HC-256)의 키를 파일에서 찾아 직접 푸는 기능이 있었지만 뺐습니다.

- 키가 스택 문자열이나 연산으로 조립되면 파일에 키가 그대로 있지 않습니다.
- 악성코드는 표준 알고리즘을 살짝 바꿔 쓰는 경우가 많습니다(라운드 수, 상수, 덧셈 하나).
- 알고리즘 종류가 너무 많습니다.

대신 **샘플이 스스로 복호화하게 하는 에뮬레이션**(다음 절)으로 바꿨습니다. XOR은 알고리즘이 단순하고 알려진 평문 공격이 확실하므로 남겨 두었습니다.

---

## 10. 에뮬레이션 언패킹 — emulate.py

### 10.1 개념

speakeasy는 Unicorn(QEMU 기반 CPU 에뮬레이터) 위에 Windows 로더, 가짜 시스템 DLL, 수백 개 API의 흉내, 가짜 파일 시스템·레지스트리·
네트워크를 얹은 사용자 모드 에뮬레이터입니다. 샘플 코드는 에뮬레이션된 CPU에서만 실행되고, `VirtualAlloc`을 부르면 에뮬레이터
메모리에 할당되며, `CreateFile`/`WriteFile`은 가짜 파일 시스템에 기록됩니다. 실행이 끝나면 **에뮬레이터 메모리 전체를 덤프**해서
복호화된 결과를 찾습니다.

### 10.2 결과 모델

```python
ApiCall(run, return_address, name, args, result, seq)        # seq: API 호출과 이벤트를 합친 실행 순서
EmuEvent(seq, run, kind, target, detail, data, size)        # 파일·레지스트리·네트워크·프로세스 등
EmuRun(index, kind, name, start, api_calls, error)           # 실행 단위: DLL_ENTRY / EXPORT / THREAD ...
EmulationResult(arch, seconds, runs, calls, calls_total, payloads, errors, events)
```

상한: API 호출 5,000개 보관(전체 개수는 따로 셈), 이벤트 2,000개, 이벤트당 데이터 64KB, 데이터 덤프 20개.

### 10.3 speakeasy 설정과 실행 (`run_emulation`)

```python
cfg = {
    "limits": {"per_run_time": timeout, "total_time": timeout},
    "runs": {"exports": entry == "all", "children": False},   # DLL의 export를 모두 실행할지, 자식 프로세스는 따라가지 않음
    "memory": {"accesses": False, "strings": False, "final_contents": False,
               "dynamic_code_contents": {"enabled": False}},   # 보고서를 가볍게
    "code": {"coverage": False},
}
se = speakeasy.Speakeasy(config=cfg)
module = se.load_module(data=data, filename=_safe_filename(filename, se))
se.run_module(module)                     # EXE: 엔트리, DLL: DllMain (+ exports 설정 시 모든 export)
if entry not in ("all", "main"):          # 특정 export만
    exp = module.get_export_by_name(entry)
    se.call(exp.address, [0, 0, 0, 0])
report = se.get_report()
```

- speakeasy·unicorn 로거는 `CRITICAL`로 낮추고 `NullHandler`를 달아 콘솔 출력을 막습니다.
- `report.runs[]`를 돌며 실행 단위와 오류(`run.error.type`, `api_name`)를 기록하고, `run.events[]`를 seq 순으로 처리합니다.
  - `api` 이벤트 → `ApiCall` (인자는 `a.display`를 `, `로 이어 붙임). **반환 주소를 `executed` 집합에 추가**합니다.
  - `thread_create` → 시작 주소를 `executed`에 추가.
  - 나머지 → `_convert_event()`로 `EmuEvent` 변환.
- 각 실행 단위의 `start_address`도 `executed`에 넣습니다. `executed`는 "이 주소에서 코드가 실행됐다"는 증거로, 할당 메모리 중
  셸코드를 가려내는 데 씁니다.

### 10.4 이벤트 변환 (`_convert_event`)

speakeasy 2.x 보고서는 pydantic 모델이고, 큰 데이터(파일에 쓴 내용, 레지스트리 값, HTTP 본문)는 이벤트에 직접 들어 있지 않고
`data_ref` 키로 `report.data[ref]`에 **zlib 압축 + base64** 로 들어 있습니다. `_event_data()`가 이를 풀어 최대 64KB를 가져옵니다.

| speakeasy 이벤트 | target | detail |
|---|---|---|
| `file_*`, `directory_*` | 경로 | open/access 플래그 |
| `reg_*` | 키 경로 | 값 이름 |
| `net_dns` | 질의 이름 | 응답 |
| `net_traffic` | `server:port` | 프로토콜·종류 |
| `net_http` | `proto://server:port` | 헤더 전체 |
| `process_create` | 경로 | 명령줄 |
| `thread_inject` | 대상 경로 | 시작 주소 |
| `mem_write` | 대상 경로 | 주소 (**자기 프로세스면 버림**: 행위가 아님) |
| `mem_protect` | 경로 | 주소·크기·권한 (**실행 권한이 아니면 버림**) |
| `module_load` | 모듈 이름 | 경로 |

### 10.5 메모리에서 페이로드 찾기 (`_collect`)

`se.get_memory_dumps()`는 `(tag, base, size, is_free, process, bytes)`를 돌려줍니다. 각 영역에 대해:

1. `base == module.base` → **샘플 자신의 이미지** → `_scan_image()` (10.7).
2. 태그가 `emu.`로 시작하거나(에뮬레이터 내부 구조, 가짜 시스템 DLL, 스택) 64MB 초과 → 건너뜀.
3. 영역 안에서 `MZ`를 찾아 `describe_pe()`가 성공하는 곳마다 → `_to_file_layout()`로 파일 형태로 되돌려 **kind="pe"**.
4. PE가 없고, 영역 안의 주소가 `executed`에 있으면 → **kind="code"** (실행된 코드, 셸코드 추정). 끝의 0은 잘라냄.
5. 그 밖에 0이 아닌 바이트가 4096 이상 → **kind="data"** (할당 메모리 데이터).
6. 원본 파일과 같거나 이미 나온 내용(SHA-256)은 제외. 데이터 덤프는 크기순 상위 20개만.

이어서 `_dropped_files()`: `se.get_dropped_files()`로 샘플이 가짜 파일 시스템에 쓴 파일을 받아, PE면 kind="pe"(key `드롭 파일 경로`),
아니면 kind="data"로 추가합니다.

### 10.6 메모리 매핑 형태 → 파일 형태 (`_to_file_layout`)

메모리에 있는 PE는 섹션이 **VA 위치**에 놓여 있어(매핑 형태) 그대로 저장하면 pefile·IDA가 제대로 못 읽습니다.
반대로 샘플이 파일 형태 그대로 버퍼에 복호화했을 수도 있습니다. 둘을 이렇게 구분합니다.

- 섹션 중 Raw 크기가 있는 것들의 `첫 Raw 오프셋`과 `첫 VA`를 구합니다(보통 0x400과 0x1000).
- 매핑 형태라면 `buf[첫Raw : 첫VA]`는 **헤더 뒤 정렬용 0**이고, `buf[첫VA:]`에는 내용이 있습니다.
- 파일 형태라면 그 자리(`첫Raw`부터)에 첫 섹션의 Raw 데이터가 있으므로 0이 아닙니다.
- 매핑 형태면 새 버퍼(크기 = `max(SizeOfHeaders, 각 섹션 Raw 끝)`)에 헤더를 복사하고, 섹션마다 `buf[VA : VA+RawSize]`를
  `PointerToRawData` 위치로 옮깁니다.

> 처음에는 "섹션 VA 위치의 데이터가 Raw 위치의 데이터와 같은가"로 판별했는데, 파일 형태를 매핑 형태로 오판하는 경우가 있어
> 위의 "간격이 0인가" 방식으로 바꿨습니다.

### 10.7 제자리 복호화 탐지 (`_scan_image`)

새 메모리를 할당하지 않고 `.data` 같은 자기 섹션에서 바로 복호화하는 샘플도 많습니다. 이미지를 **실행 전 모습**과 비교합니다.

1. 원본으로 `pefile.PE`를 만들고, 에뮬레이터가 다른 주소에 올렸으면 `full_load()` + `relocate_image(base)`로 재배치 차이를 없앱니다.
2. `pe.get_memory_mapped_image()` = 실행 전 메모리 모습.
3. **로더가 쓰는 구간은 비교에서 뺍니다**: IMPORT(1), IAT(12), DELAY_IMPORT(13) 디렉터리 범위와 `.idata`, `.didat` 섹션.
   그 범위는 덤프 쪽을 원래 값으로 덮어 차이가 안 나게 합니다.
4. 256바이트 단위로 비교해 바뀐 연속 구간을 구하고, 1024바이트 미만 구간은 무시.
5. 구간 안에 PE가 있으면 → kind="pe" (`이미지 .data RVA 0x... (제자리 복호화)`).
6. PE가 없으면, 구간이 4096바이트 이상이고 **복호화 전 엔트로피 ≥ 6.5 이면서 복호화 후 엔트로피가 1.0 이상 떨어졌을 때만**
   kind="data"로 보고합니다. 전역 변수 초기화, CRT 초기화 같은 정상 변경은 엔트로피가 떨어지지 않으므로 걸러집니다.

### 10.8 별도 프로세스 실행 (`emulate`)

```python
ctx = multiprocessing.get_context("spawn")
q = ctx.Queue()
proc = ctx.Process(target=_child, args=(data, filename, entry, timeout, q), daemon=True)
proc.start()
# 0.3초마다 q.get(timeout=0.3) 시도하면서:
#  - cancel 이벤트가 켜지면 Cancelled
#  - 프로세스가 죽었는데 큐가 비었으면 "비정상 종료(종료 코드 N)"
#  - timeout + 90초를 넘으면 중단 (메모리 분석과 결과 전송 여유)
#  - on_log("에뮬레이션 중... N초")
# finally: 살아 있으면 terminate(), join(5)
```

- 자식(`_child`)은 결과를 `("ok", EmulationResult)` 또는 `("error", 메시지+traceback)`으로 큐에 넣습니다. 결과 dataclass는 pickle됩니다.
- `PEA_EMU_INPROC` 환경 변수가 있으면 같은 프로세스에서 실행합니다(디버깅용).
- `main.py`의 `if __name__ == "__main__":`에서 `multiprocessing.freeze_support()`를 불러야 PyInstaller 실행 파일에서 spawn이 동작합니다.

### 10.9 큰 스택 스레드 (`_with_big_stack`)

Unicorn(QEMU)은 초기화 때 스택을 많이 씁니다. python.exe의 기본 스택은 2MB지만 PyInstaller 실행 파일은 1MB라 접근 위반으로 죽을 수
있어, `threading.stack_size(64MB)`로 만든 스레드에서 실행하고 결과/예외를 돌려받습니다. (실제 크래시의 주원인은 16.3의 CFG였지만,
이 처리도 유지합니다.)

### 10.10 이름 충돌 (`_safe_filename`)

DLL 사이드로딩 악성코드는 `version.dll`, `dbghelp.dll`처럼 시스템 DLL 이름을 그대로 씁니다. 이 이름으로 로드하면 샘플이 부르는
`version.dll!GetFileVersionInfoW`가 **샘플 자신**으로 연결되어 무한 루프에 빠집니다. 그래서 파일 이름의 stem이 speakeasy 설정의
모듈 목록(`se.config.modules.user/system`) 또는 `kernel32, kernelbase, ntdll, user32, advapi32, msvcrt, version, dbghelp`에 있으면
`sample_<이름>`으로 바꿔 로드합니다.

---

## 11. 행위 요약 — behavior.py

### 11.1 모델

```python
Evidence(text, source, confirmed)            # source: 에뮬레이션 / 규칙 / capa / FLOSS / 문자열 / 정적 복원 / 엔트로피
Behavior(category, title, severity, attack: list, evidence: list)   # .confirmed = 근거 중 하나라도 confirmed
TimelineStep(seq, category, text)
Ioc(kind, value, source, confirmed)          # kind: URL / 도메인 / IP / User-Agent / 뮤텍스 / 파일 / 레지스트리 / 명령줄 / 이메일
BehaviorReport(behaviors, timeline, iocs, emulated)
```

분류는 rules.py의 11개 + `파일 시스템`, `레지스트리`, `암호화 / 인코딩`, `동적 API 로딩`, `기타`. 표시 순서는 페이로드 처리 →
인젝션 → 지속성 → C2 → 실행 → 파일 → 레지스트리 → 권한 → 자격 증명 → 회피 → 정보 수집 → 데이터 수집 → 파괴 → 암호화 → 동적 로딩 → 기타.
분류 안에서는 확인된 것 → 심각도 높은 것 → 제목 순.

### 11.2 빌더

`_Builder.add(category, title, severity, text, source, confirmed, attack, seq)`:
- `(분류, 제목)`이 같으면 같은 항목에 근거를 추가합니다(근거 중복 제거, 최대 40개). 심각도는 최댓값, ATT&CK ID는 합집합.
- `seq`가 있고 **confirmed이며 심각도 ≥ 2**이면 실행 흐름에 한 줄 추가.

`_Builder.ioc(kind, value, source, confirmed)`: `(종류, 소문자 값)`으로 중복 제거. 나중에 확인된 출처가 오면 confirmed로 올립니다.

### 11.3 입력별 처리 (`build(r)`)

순서: 에뮬레이션 → 페이로드 스캔 → 자체 규칙 → capa → 문자열 IOC → 병합.

**에뮬레이션 이벤트 (`_emu_event`)**

| 이벤트 | 조건 | 결과 (분류 / 제목 / 심각도 / ATT&CK) |
|---|---|---|
| `reg_write_value` | 키가 `\CurrentVersion\Run(Once…)` | 지속성 / 레지스트리 Run 키로 자동 실행 등록 / 3 / T1547.001 |
| | `\Winlogon`, `\Services\`, `Image File Execution Options`, `AppInit_DLLs`, `\shell\open\command`, `Shell Folders`, `Active Setup` | 각각 지속성 3 (T1547.004, T1543.003, T1546.012, T1546.010, T1546.001, T1547.001, T1547.014) |
| `reg_*` | `Windows Defender` 정책, `DisableTaskMgr`, `EnableLUA` 등 | 방어 회피 / 3 / T1562.001 |
| `reg_*` (위에 해당 없음) | create 제외 | 레지스트리 / 값 쓰기·삭제 / 1 / T1112 |
| `reg_read_value` | `MachineGuid`, `ProductName`, `ComputerName` … | 정보 수집 / 2 / T1082 |
| `file_create/write` | 경로에 `\Startup\` | 지속성 / 시작프로그램 폴더 / 3 |
| `file_write` | 데이터가 `MZ`로 시작 | 파일 시스템 / 실행 파일(PE) 드롭 / 3 / T1105 + 파일 IOC |
| | 확장자 bat/cmd/ps1/vbs/js/hta/lnk… | 스크립트 파일 드롭 / 3 / T1059 + 파일 IOC |
| | 그 밖 | 파일 쓰기 / 1 |
| `file_open/read` | `Login Data`, `Cookies`, `logins.json`, `key4.db`, `wallet`, `Local State`, `.ssh` … | 자격 증명 접근 / 3 / T1555.003 |
| `net_dns` | | C2 / 도메인 이름 조회 / 2 + 도메인/IP IOC |
| `net_http` | | C2 / HTTP(S) 통신 / 3 / T1071.001 + 호스트 IOC + 헤더의 `User-Agent:` IOC |
| `net_traffic` | | C2 / 소켓 통신 / 3 / T1095 |
| `process_create` | 명령줄에 cmd/powershell/rundll32/schtasks/… | 실행 / 명령 해석기·시스템 도구 실행 / 3 / T1059, 아니면 새 프로세스 실행 / 2. `schtasks`면 예약 작업(지속성), `vssadmin delete` 등이면 복구 수단 삭제(파괴). 명령줄 IOC |
| `thread_inject`, `mem_write`(타 프로세스) | | 인젝션 / 3 / T1055 |
| `mem_protect`(실행 권한) | | 페이로드 처리 / 메모리를 실행 가능하게 변경 / 2 |
| `module_load` | | 동적 API 로딩 / DLL 동적 로드 / 1 / T1129 |

**레지스트리 지속성은 `reg_write_value`일 때만** 인정합니다. 정상 DLL(crypt32 등)도 `Services` 아래 키를 **열기만** 하는 일이
흔해서, 키 열기·생성만으로 "서비스 등록"이라 하면 오탐이 납니다.

파일 쓰기 이벤트의 크기는 첫 `WriteFile` 크기일 수 있어, 같은 경로의 드롭 파일이 있으면 **최종 파일 크기**로 바꿉니다.

**API 호출 (`_emu_calls`)**: 이벤트로 기록되지 않는 행위를 API 이름으로 잡습니다.

- `CreateMutex*`/`OpenMutex*` → 인자에서 뮤텍스 이름(문자열이 `0x`로 시작하지 않을 때) → 기타 / 뮤텍스 생성 / 2 + 뮤텍스 IOC.
  `CreateMutexA(attr, owner, name)`은 3번째, `CreateMutexExA(attr, name, …)`·`OpenMutex(access, inherit, name)`는 2번째 인자.
- `Sleep(ms)` ≥ 30초 → 방어 회피 / 장시간 대기 (샌드박스 회피) / T1497.003
- `VirtualAlloc` 인자에 `EXECUTE` → 실행 가능한 메모리 할당 / 2
- `InternetOpenA/W`, `WinHttpOpen`의 첫 인자 → User-Agent IOC
- `GetProcAddress`의 두 번째 인자를 모아 "GetProcAddress로 API 동적 해석 (N개)" — 10개 이상이면 심각도 2
- 그 밖에는 `_API_BEHAVIOR` 표(이름 소문자, A/W/Ex 접미사 제거)로 매핑:
  `IsDebuggerPresent`→디버거 탐지, `GetComputerName`/`GetUserName`/`GetAdaptersInfo`→정보 수집, `GetKeyboardLayoutList`→지역 확인,
  `CreateToolhelp32Snapshot`→프로세스 목록, `URLDownloadToFile`→파일 다운로드(3), `InternetOpenUrl`/`HttpOpenRequest`/`WinHttpConnect`→HTTP(3),
  `SetWindowsHookEx`→키보드 후킹(3, 단 훅 종류가 WH_KEYBOARD_LL(13)이 아니면 "윈도우 메시지 후킹" 2), `GetAsyncKeyState`, `BitBlt`,
  `GetClipboardData`, `CryptEncrypt/Decrypt`, `CreateService`(3), `NtUnmapViewOfSection`/`SetThreadContext`→할로잉(3),
  `QueueUserAPC`(3), `WriteProcessMemory`(3), `CreateRemoteThread`(3), `DeleteFile`.
- 인자 중 `http(s)://`로 시작하는 값은 URL IOC와 호스트 IOC로.

**에뮬레이션 페이로드**: kind="pe" → 페이로드 처리 / 메모리에서 숨겨진 PE 복호화 / 3 / T1140, kind="code" → 할당한 메모리에서
코드 실행 (셸코드) / 3 / T1620, 키에 "복호화"가 든 data → 실행 중 데이터 복호화 / 2. 드롭 파일은 파일 쓰기에서 이미 다루므로 건너뜀.
이 둘은 `seq=10**9`로 실행 흐름의 맨 끝에 놓입니다.

**정적 입력**
- origin 있음 → "인코딩된 상태로 저장되어 있던 PE" (confirmed: 실제 복원했으므로)
- XOR 복원 PE → "XOR로 숨긴 PE" (confirmed)
- 의심 엔트로피 블롭 → "암호화된 것으로 보이는 데이터 블롭" / 2 (정적)
- 자체 규칙 매치 → 같은 분류·제목·심각도·ATT&CK로 (정적, 근거 6개까지)
- capa 규칙 → `capa_category(namespace)`로 분류 매핑 (정적). 매핑 표는 접두사 일치이고 위에서부터 먼저 맞는 것:
  `anti-analysis`→회피, `collection`→데이터 수집, `communication`→C2, `data-manipulation/encryption|encoding|hashing|compression|obfuscation`→암호화,
  `host-interaction/process/inject`→인젝션, `…/process/list`→정보 수집, `…/process`·`…/thread`→실행, `…/file-system`→파일,
  `…/registry`→레지스트리, `…/service`→지속성, `…/os|hardware|network|session|environment-variable`→정보 수집, `…/gui|clipboard`→데이터 수집,
  `…/mutex`→기타, `targeting`→정보 수집, `impact`→파괴, `load-code`→페이로드 처리, `persistence`→지속성, `linking`→동적 API 로딩, 그 외 기타.
- 문자열·FLOSS 문자열 중 url/ip/domain/useragent/email로 분류된 것 → IOC (정적)

### 11.4 병합과 실행 흐름

- **병합**(`_merge_static_into_confirmed`): 정적으로만 보인 항목과 **같은 분류이면서 ATT&CK ID가 겹치는** 확인된 항목이 있으면,
  정적 항목을 따로 두지 않고 확인된 항목의 근거로 넣습니다(`[원래 제목] 근거` 형태, confirmed=False). 예를 들어 규칙의 "Run 레지스트리
  키 등록"(T1547.001)은 에뮬레이션의 "레지스트리 Run 키로 자동 실행 등록"(T1547.001) 아래로 들어갑니다.
- **실행 흐름**: seq로 정렬하고, 같은 분류·같은 제목이 **연달아** 나오면 텍스트가 더 긴(정보가 많은) 쪽 하나만 남깁니다
  (예: `InternetOpenUrlA` API와 `net_http` 이벤트가 같은 HTTP 요청을 두 번 기록). 최대 80단계.
- **요약 문장**: "실제 확인: 분류들 · 정적으로만 보임: (심각도 2 이상인) 분류들 · 에뮬레이션을 실행하면 …".

## 12. 위험도 — risk.py

모든 요인을 더해 0~100으로 자릅니다. 등급: **≥70 위험, ≥45 의심, ≥20 주의, 그 아래 낮음**.

| 요인 | 점수 |
|---|---|
| 자체 규칙 심각도 3 | 개당 +18, 최대 60 |
| 자체 규칙 심각도 2 | 개당 +7, 최대 35 |
| 자체 규칙 심각도 1 | 개당 +1, 최대 8 |
| 프로텍터 사용 | +15 |
| 패커 사용 | +12 |
| 패킹 휴리스틱 | 건당 +6, 최대 18 |
| 내장 PE (인스톨러가 아닐 때) | +8 |
| W+X 섹션 | +6 |
| 엔트리 포인트가 섹션 밖 | +8 |
| capa 심각도 3 규칙 | 개당 +8, 최대 24 |
| capa 심각도 2 규칙 | 개당 +3, 최대 12 |
| FLOSS 디코딩 문자열 있음 | +4 |
| FLOSS 복원 문자열에 URL/IP/도메인/의심/레지스트리 | +8 |
| 인코딩된 상태로 저장되어 있던 PE (origin) | +25 |
| 숨겨진 PE 페이로드 복원 (XOR / 에뮬레이션) | +40 |
| 에뮬레이션 중 할당 메모리에서 코드 실행 | +30 |
| 섹션 안 의심 고엔트로피 블롭 | +10 |
| 위 블롭 + 암호 알고리즘(capa `encryption` namespace 또는 규칙 "암호화 API 사용") | +15 |
| 에뮬레이션에서 확인된 심각도 3 행위 (페이로드 처리 제외) | 분류당 +10, 최대 40 |
| 네트워크 IOC 문자열 | +4 |
| 유효한 서명 (내장/카탈로그) | **−40** |
| 서명 검증 실패 (HashMismatch / NotTrusted) | +15 |
| 내장 서명 있음, 검증 못함 | −5 |
| 버전 정보(CompanyName) + PDB 경로 + 패킹 정황 없음 | −5 |

capa 규칙의 심각도는 namespace 부분 문자열로 정합니다: `malware-family`, `inject`, `impact/`, `credential`, `ransom` → 3,
`encryption`, `anti-analysis`, `persistence`, `keylog`, `communication/c2`, `shellcode`, `privilege`, `defense-evasion`, `spy`,
`collection/screenshot` → 2, 나머지 1.

## 13. capa / FLOSS 연동 — external.py

### 13.1 도구 정의와 찾기

```python
TOOLS = {
    "capa":  ToolSpec("capa",  "capa",  "mandiant/capa",        "capa.exe",  ("-j",)),
    "floss": ToolSpec("floss", "FLOSS", "mandiant/flare-floss", "floss.exe", ("-j", "--no", "static", "--")),
}
```

- 앱 폴더: 실행 파일로 패키징되었으면(`sys.frozen`) `sys.executable`의 폴더, 아니면 저장소 루트. 그 아래 `tools/`.
- `find_tool`: `tools/<exe>` → 없으면 `shutil.which(exe)` (PATH).
- FLOSS는 `--no static`으로 정적 문자열을 빼고, `--` 뒤에 대상 경로를 둡니다(경로가 `-`로 시작해도 안전).

### 13.2 설치 (`download_tool`)

1. `https://api.github.com/repos/<repo>/releases/latest` (헤더 `Accept: application/vnd.github+json`, `User-Agent`) 조회.
2. 이름이 `-windows.zip`으로 끝나는 asset의 `browser_download_url`.
3. `tools/`에 임시 zip으로 256KB씩 받으며 진행률 콜백·취소 확인.
4. zip 안에서 파일 이름이 `capa.exe`/`floss.exe`인 항목만 꺼내 `tools/`에 쓰고, 태그를 `tools/<key>.version`에 기록. 임시 zip 삭제.

### 13.3 실행 (`run_tool`)

- `Popen([exe, *args, abspath(target)], stdout=PIPE, stderr=PIPE, env={PYTHONIOENCODING=utf-8, NO_COLOR=1, TERM=dumb}, CREATE_NO_WINDOW)`.
- stdout(JSON)은 별도 스레드가 64KB씩 모읍니다. stderr(진행 로그)는 다른 스레드가 `read1(4096)`으로 읽으며 **`\r`과 `\n` 모두에서**
  줄을 끊어 `on_log`로 보냅니다(tqdm 진행 표시줄은 `\r`로 같은 줄을 갱신하므로).
- 0.2초마다 취소를 확인하고, 취소되면 `_kill_tree`: 공식 빌드는 PyInstaller **onefile**이라 실제 작업은 자식 프로세스가 하므로
  `taskkill /T /F /PID <pid>`로 트리째 죽인 뒤 `proc.kill()`.
- 종료 코드 0이 아니거나 출력이 비면 `ToolError`. 출력은 `json.loads`.

### 13.4 결과 파싱

**capa** (`parse_capa`): `doc["rules"]`의 각 규칙에서
- `meta.lib`이 참이거나 namespace가 `internal`로 시작하면 제외(라이브러리 규칙).
- ATT&CK: `tactic::technique[::subtechnique] [id]`, MBC: `objective::behavior[::method] [id]`.
- `matches`(주소, 노드) 최대 20개. 노드 트리를 재귀로 돌며 `success`인 `feature` 노드의 텍스트(`api: VirtualAlloc`, `number: 0x40 = PAGE_EXECUTE_READWRITE` …)
  를 모으고, regex처럼 실제 매치 문자열이 있는 경우 `captures`를 덧붙입니다. 매치당 특징 최대 8개.
- 주소는 `{"type":..., "value": int | list}` 형태라 int면 hex, list면 `/`로 이어 붙임.
- scope는 `meta.scopes.static` 또는 `dynamic`. 정렬: 심각도 내림차순 → namespace → 이름.

**FLOSS** (`parse_floss`): `doc["strings"]`의 `decoded_strings`(위치 = 디코딩된 주소, 루틴 = `decoding_routine`), `stack_strings`,
`tight_strings`(위치 = 함수), `language_strings`(위치 = 오프셋). 최대 20,000개. 언어가 `unknown`이면 빈 문자열.

### 13.5 캐시와 메모리 데이터

- GUI는 `sha256 → {"capa": 결과, "floss": 결과}` 캐시를 둬서, 같은 파일을 다시 열면 재실행하지 않습니다.
- 메모리에서 꺼낸 데이터(origin 있음)를 capa/FLOSS로 돌릴 때는 `%TEMP%\pe-analyzer\<sha256>.bin`에 써서 넘깁니다
  (백신이 막으면 경고).

---

## 14. GUI — pe_analyzer/gui

### 14.1 공용 위젯 (widgets.py)

- **`DataView`**: `QStandardItemModel` + `QSortFilterProxyModel` + `QTreeView` + (선택) 필터 `QLineEdit`. 표와 트리를 이 하나로 씁니다.
  - 정렬은 별도 역할 `SORT_ROLE = UserRole + 1`의 값으로 합니다(`add_row(..., sort_keys=[...])`). 숫자 열이 문자열 순으로 정렬되는 것을 막습니다.
  - 필터: `setFilterKeyColumn(-1)`(모든 열), `setRecursiveFilteringEnabled(True)` + `setAutoAcceptChildRows(True)` → 트리에서
    부모나 자식 중 하나가 맞으면 보이게. 필터 입력 시 트리는 모두 펼침.
  - `add_row(values, parent=, sort_keys=, background=, bold=)`. 배경색을 주면 글자색을 어둡게 고정(다크 테마 대비).
  - `finish(expanded=)`: 트리를 전부 펼친 상태에서 열 너비를 내용에 맞추고(최대 600px) 다시 접습니다. 접힌 자식은 너비 계산에서 빠지기 때문입니다.
  - Ctrl+C / 우클릭 "복사": 선택한 행을 탭으로 구분해 클립보드로.
- **`DropZone`**: 점선 테두리 QFrame. 드래그 중에는 `active` 속성으로 파란 테두리. 클릭하면 파일 선택.
- **`StringsView`**: 문자열은 수만~10만 행이라 `QStandardItem`을 만들면 느립니다. 그래서 리스트를 그대로 들고 있는
  `QAbstractTableModel`(`data()`에서 바로 포맷)과 `filterAcceptsRow`를 직접 구현한 프록시를 씁니다. 분류 콤보(전체 / 분류된 것만 / 분류별 개수)와
  검색어 입력은 **250ms 지연 타이머**로 묶어 입력할 때마다 10만 행을 다시 거르지 않게 합니다. url/ip/suspicious 행은 주황 배경.

### 14.2 백그라운드 작업

- **`AnalyzeTask(QRunnable)`**: 파일(또는 메모리 데이터)을 읽어 `analyze_bytes`. 시그널 `finished(job_id, report, data)`,
  `failed(job_id, msg)`, `encoded(job_id, path, payload)`.
  - **job_id**: 파일을 연속으로 열면 이전 작업 결과가 늦게 도착할 수 있습니다. 시작할 때마다 `_job_id += 1`하고, 결과의 job_id가
    최신과 다르면 버립니다.
  - QRunnable은 QObject가 아니라 시그널을 가질 수 없으므로 시그널은 별도 `QObject`(`_TaskSignals`)에 둡니다.
- **`FuncTask(fn, cancelled_exc)`** (external_panel.py): `fn(log, cancel_event)`를 실행하는 범용 작업. 시그널 `log(str)`,
  `finished(object)`, `failed(str)`, `cancelled()`. capa/FLOSS 실행, 도구 설치, 에뮬레이션에 모두 씁니다. `cancel_event`는
  `threading.Event`이고, 작업 함수가 주기적으로 확인합니다.
- 다른 파일을 열면 진행 중인 capa/FLOSS/에뮬레이션을 모두 취소합니다. 창을 닫을 때도 취소하고 잠시 기다립니다.

### 14.3 메인 창 (main_window.py)

- `QStackedWidget`: 0번 = DropZone, 1번 = 결과 페이지(제목 라벨 + `QTabWidget`).
- 메뉴: 파일(열기 Ctrl+O, JSON 보고서 저장 Ctrl+S, 종료), 도구(capa 실행 F5, FLOSS 실행 F6, 에뮬레이션 언패킹 F7,
  "파일을 열 때 capa / FLOSS 자동 실행"(체크, `QSettings`에 저장), capa/FLOSS 설치·업데이트).
- 드래그 앤 드롭: `dragEnterEvent`에서 MIME 데이터의 URL 중 실제로 존재하는 로컬 파일이 있으면 수락하고 DropZone을 활성 표시,
  `dropEvent`에서 그 첫 파일을 `open_path`. 창 어디에 놓아도 됩니다(`setAcceptDrops(True)`는 메인 창에).
- 탭: 개요, 행위 요약, 기능 탐지, 숨겨진 페이로드, 에뮬레이션, capa, FLOSS, 문자열, 헤더, 섹션, Imports, Exports, 리소스, 버전 정보.
  탭 제목에 개수를 붙입니다(예: `기능 탐지 (2 / 6)` = 주의 이상 / 전체, `숨겨진 페이로드 (1 / 0)` = 복원 / 의심 블롭, `행위 요약 (확인 6)`).
- 제목 줄: 파일 이름(굵게) + `PE32 (32-bit) · I386 · DLL · WINDOWS_GUI · 3.5 KB` + 위험도 배지(등급별 색: 위험 #c62828, 의심 #e65100, 주의 #f9a825, 낮음 #2e7d32).
- **개요 탭**: 위쪽 표(위험도와 요인, 서명, 패커, 해시, 헤더 요약…), 아래쪽 표(관찰 사항, 파서 경고)를 `QSplitter`로.
- **섹션 탭**: 엔트로피 ≥ 7.2 빨강, ≥ 6.8 주황 배경. W+X 강조.
- **Imports 탭**: DLL → 함수 트리. `suspicious_api_index()`에 있는 함수는 심각도 색 배경과 비고(분류).
- **기능 탐지 탭**: 규칙 → 근거 트리. 심각도 3 빨강, 2 주황, 굵게.
- **XOR 인코딩 파일**: `encoded` 시그널이 오면 "복원해서 분석할까요?" 묻고, 예면 `open_bytes(payload.data, "<경로> [XOR 디코딩]", origin)`.
- **페이로드 [분석]**: `describe_pe()`가 실패하면(셸코드·데이터) "디스어셈블러로 보세요" 안내. 성공하면
  `open_bytes(p.data, "<이름> @0x<주소> [<방법>]", "<이름> 내부 0x<주소>에서 복원 (<방법>)")`.
- **페이로드 [저장]**: 기본 파일 이름 `<원본>_payload_<주소>.bin`, 대화상자 제목에 "실행하지 마세요".

### 14.4 탭별 패널

- **PayloadPanel** (payload_panel.py)
  - `EntropyGraph(QWidget)`의 `paintEvent`: 섹션별 배경 띠(7색 순환, 폭 30px 이상이면 이름), 기준선 6 / 7.2 / 8(점선),
    창마다 막대(≥7.2 빨강 #c62828, ≥6.8 주황 #ef6c00, 그 외 파랑 #1565c0), 의심 구간은 빨간 테두리. x좌표 = `40 + (폭-50) × 오프셋 / 파일크기`.
    마우스를 올리면 툴팁에 오프셋·섹션·엔트로피.
  - 고엔트로피 구간 표(오프셋, 크기, 엔트로피, 위치, 판단, 비고), 복원된 페이로드 표(방법, 오프셋 / 주소, 크기, 결과, 키 / 출처) + [저장] [분석].
  - 의심 블롭이 있는데 에뮬레이션을 안 했으면 아래에 "에뮬레이션으로 언패킹 →" 버튼(에뮬레이션 탭으로 이동).
- **EmulationPanel** (emulation_panel.py)
  - 실행 대상 콤보: DLL이면 `DllMain + 모든 export (N개)`(all), `DllMain만`(main), `DllMain → <export>`(export 이름). EXE면 `진입점`.
  - 시간 제한 스핀박스 5~900초(기본 60). [에뮬레이션 실행] [취소] 버튼과 상태 줄.
  - 세 표: 메모리에서 찾은 페이로드(종류, 메모리 주소, 크기, 내용, 출처; pe/code 빨강, data 주황) + [저장] [분석],
    실행 단위(#, 종류, 이름, 시작 주소, API 호출, 오류), API 호출 순서(#, 호출 위치, API, 인자, 반환값; 필터 가능).
  - 시그널: `run_clicked(entry, timeout)`, `cancel_clicked`, `save_clicked(index)`, `analyze_clicked(index)`.
- **에뮬레이션 완료 처리** (`_on_emulation_done`): 결과의 sha256이 현재 보고서와 같은지 확인 → `report.emulation = result` →
  `payload_scan.payloads`에서 이전 에뮬레이션 결과를 지우고 이번 PE·code만 추가(data 덤프는 에뮬레이션 탭에만) →
  `refresh_with_external` → 개요·제목·페이로드·행위 요약 탭 다시 채우기. 아무것도 못 찾으면 가능한 원인(특정 export·인자 필요,
  시간 부족, 미지원 API·안티 에뮬레이션, 외부 파일·레지스트리 의존)과 실행 중 오류를 안내합니다.
- **BehaviorPanel** (behavior_panel.py): 요약 라벨 + "에뮬레이션으로 확인하기 →" 버튼(에뮬레이션 가능 = speakeasy 사용 가능,
  I386/AMD64, .NET 아님, 아직 안 함), 행위 트리(행위 / 근거, 확인 ●/○, 출처, ATT&CK, 심각도 — 분류 행 아래 행위, 그 아래 근거),
  실행 흐름 표(순서, 분류, 행위), IOC 표(종류, 값, 확인, 출처; 확인된 것 먼저) + "IOC 전체 복사"(`종류\t값\t확인|정적\t출처` 줄 목록).
  행위 트리는 분류 행 → 행위 행 → 근거 행 3단계이고, 처음에는 분류와 행위까지만 펼쳐 둡니다.
- **ExternalToolPanel** (external_panel.py): 도구 버전·경로 라벨, [업데이트/설치] [실행] [취소], 설명, 진행 로그 한 줄, 결과 DataView.
  capa는 규칙 → 매치 위치 → 특징 트리(열: 규칙 / 매치 위치, Namespace, ATT&CK, MBC, 매치 수; 심각도별 배경색), FLOSS는 종류·문자열·분류·위치 / 함수·디코딩 루틴·인코딩 표.

## 15. CLI와 JSON 보고서 — main.py

```
python main.py [파일]                                              GUI
python main.py --cli 파일 --out 보고서.json
               [--emulate [all|main|export이름]] [--timeout 초] [--dump-dir 폴더]
```

- `--cli`면 Qt를 import하지 않습니다.
- stdout/stderr를 `reconfigure(errors="replace")`합니다. 한국어 Windows 콘솔(cp949)에서 `—` 같은 문자를 출력하다 예외가 나면,
  창 없는(windowed) 실행 파일은 "Unhandled exception" 대화상자를 띄우고 **멈춰 버리기** 때문입니다. 같은 이유로 `run_cli` 전체를
  try/except로 감싸 traceback만 출력하고 종료 코드 1을 돌려줍니다.
- `EncodedPEError`면 복원한 데이터로 `analyze_bytes(..., origin=...)`.
- `--emulate`: 결과를 보고서에 넣고(PE·code만 payload_scan에 추가), `refresh_with_external`, 요약·행위 요약·실행 흐름 출력.
  `--dump-dir`에는 `{순번:02}_{kind}_{주소:X}.bin`으로 저장.
- JSON: `dataclasses.asdict(report, dict_factory=lambda items: {k: v for k, v in items if not isinstance(v, (bytes, bytearray))})`,
  `ensure_ascii=False, indent=2`. GUI의 저장도 같은 방식입니다.

## 16. 패키징 — pe_analyzer.spec

```powershell
.venv\Scripts\python -m PyInstaller pe_analyzer.spec --noconfirm
```

### 16.1 speakeasy를 실행 파일에 넣기

speakeasy는 API 처리 모듈을 **디스크의 폴더를 나열해서** 동적으로 불러오고, Unicorn·Capstone은 네이티브 DLL이 필요합니다.
PyInstaller의 정적 분석으로는 이게 잡히지 않으므로 명시합니다.

```python
EMU_HIDDEN   = collect_submodules("speakeasy") + collect_submodules("unicorn") + collect_submodules("capstone")
EMU_DATAS    = collect_data_files("speakeasy", include_py_files=True)   # .py 파일 자체가 폴더에 있어야 나열됨
EMU_BINARIES = collect_dynamic_libs("unicorn") + collect_dynamic_libs("capstone")
a = Analysis(["main.py"], hiddenimports=EMU_HIDDEN, datas=EMU_DATAS, binaries=EMU_BINARIES, excludes=...)
```

- `include_py_files=True`가 없으면 `speakeasy/winenv/api/kernelmode` 폴더가 없다는 오류가 납니다.
- `collect_submodules("unicorn")`가 없으면 `unicorn.unicorn_py3.arch.intel`을 못 찾습니다.

### 16.2 용량 줄이기

- 쓰지 않는 Qt 모듈 exclude: QtNetwork, QtQml, QtQuick, QtWebEngine*, QtMultimedia, QtPdf, QtSvg, QtOpenGL, QtSql, QtTest,
  Qt3D, QtCharts, QtDataVisualization, QtBluetooth, QtPositioning, QtDesigner, QtHelp, QtXml, QtDBus, QtConcurrent, QtPrintSupport,
  QtUiTools, QtSerialPort, QtRemoteObjects. 그리고 tkinter, unittest, pydoc, matplotlib, numpy, PyInstaller.
- 빌드 결과에서 이름에 `opengl32sw.dll`, `Qt6Network`, `Qt6Qml`, `Qt6Quick`, `Qt6Pdf`, `Qt6Svg`, `Qt6OpenGL`, `Qt6VirtualKeyboard`,
  `translations`, `qtwebengine`, `Qt6Multimedia`이 들어간 바이너리·데이터 제거.
- `EXE(..., console=False, upx=False)` + `COLLECT` → onedir(폴더 배포). onefile은 실행할 때마다 임시 폴더에 풀어서 느리고 백신 오탐이 잦습니다.

### 16.3 Control Flow Guard 해제 (중요)

PyInstaller 부트로더(`PE-Analyzer.exe`)는 **CFG(Control Flow Guard)를 켠 채** 빌드되어 있습니다. CFG가 켜진 프로세스에서 Unicorn이
JIT으로 만든 코드를 간접 호출하면 CFG 검사에 걸려 **0xC0000409(STATUS_STACK_BUFFER_OVERRUN / fail-fast)** 로 즉시 종료됩니다.
python.exe는 CFG가 꺼져 있어서 소스 실행에서는 문제가 없습니다. 그래서 spec 맨 끝에서 빌드된 exe의 플래그를 끕니다.

```python
_pe = pefile.PE(os.path.join(DISTPATH, "PE-Analyzer", "PE-Analyzer.exe"))
_pe.OPTIONAL_HEADER.DllCharacteristics &= ~0x4000   # IMAGE_DLLCHARACTERISTICS_GUARD_CF
_pe.OPTIONAL_HEADER.CheckSum = _pe.generate_checksum()
data = _pe.write(); _pe.close()
open(exe, "wb").write(data)
```

에뮬레이터는 spawn된 자식 프로세스에서 돌지만, 그 자식도 같은 `PE-Analyzer.exe`(부트로더)이므로 이 패치가 필요합니다.

## 17. 오프라인 ISO — scripts/make_iso.ps1

인터넷이 없는 분석 VM에 넣기 위한 **데이터 ISO**(부팅용 아님)를 Windows 기본 기능만으로 만듭니다.

1. 배포 폴더 준비: `dist\PE-Analyzer\`(빌드 결과) 안에 `tools\capa.exe`, `tools\floss.exe`(+ `.version` 파일)를 넣고, 필요하면 사용법 텍스트를 추가.
2. `IMAPI2FS.MsftFileSystemImage` COM 객체: `FileSystemsToCreate = 7`(ISO9660 + Joliet + UDF; 긴 파일 이름·한글 이름·4GB 근처 파일 대응),
   `FreeMediaBlocks = 0`(크기 제한 없음), `VolumeName`, `Root.AddTree(폴더, $true)`, `CreateResultImage()`.
3. 결과 이미지는 COM `IStream`이라 PowerShell에서 바로 파일로 쓸 수 없습니다. `Add-Type`으로 작은 C# 클래스를 컴파일해
   `System.Runtime.InteropServices.ComTypes.IStream.Read`로 블록 단위(블록 크기 × 64)로 읽어 `FileStream`에 씁니다.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\make_iso.ps1 -Source dist\PE-Analyzer -Out dist\PE-Analyzer-offline.iso -Label PEANALYZER
```

VM이 ISO 파일을 잠그고 있으면 같은 이름으로 덮어쓸 수 없으므로, 새 버전은 `-v2`, `-v3`처럼 다른 이름으로 만듭니다.

## 18. 테스트 — 테스트용 PE를 코드로 만들기

```powershell
.venv\Scripts\python -m unittest discover tests      # 34개
```

실제 악성코드를 저장소에 두지 않기 위해 **모든 테스트 PE를 코드로 생성**합니다.

### 18.1 sample_builder.build_pe32

```python
build_pe32(imports: dict[str, list[str]], strings=(), *, section_names=(".text", ".rdata"), wx_text=False,
           overlay=b"", data_section=b"", is_dll=False, code: Callable[[dict], bytes] | None = None,
           exports: dict[str, int] | None = None) -> bytes
```

- 레이아웃: FileAlignment 0x200, SectionAlignment 0x1000, ImageBase 0x400000. `.text`(RVA 0x1000), `.rdata`(0x2000), 선택적 `.data`.
- `.rdata`에 Import 디렉터리를 직접 조립합니다: IMAGE_IMPORT_DESCRIPTOR 배열(20바이트 × (DLL 수 + 1)) → 함수별 Hint/Name
  (2바이트 hint + 이름 + NUL, 2바이트 정렬) → ILT(이름 RVA 배열 + 0) → IAT(같은 내용) → DLL 이름. 그 뒤에 테스트 문자열들.
- `exports`가 있으면 `.rdata` 뒤에 Export 디렉터리(40바이트 헤더 + 함수 RVA 배열 + 이름 RVA 배열 + ordinal 배열 + 이름 문자열)를 붙입니다.
- `code(layout)`가 있으면 그 기계어를 `.text`에 넣습니다. `layout = {"iat": {함수명: IAT 슬롯의 VA}, "data": .data의 VA}`이므로
  테스트 코드가 `call dword ptr [IAT]`(`FF 15 <VA>`)로 API를 부를 수 있습니다. 기본 코드는 `ret`(C3) 한 바이트.
- 헤더: MSVC 표준 DOS 헤더·스텁, `e_lfanew = 0x80`, FILE_HEADER(Machine 0x14C, Characteristics 0x0102 | DLL이면 0x2000),
  OPTIONAL_HEADER(PE32, Subsystem 2, DllCharacteristics 0x8140), Data Directory 16개(IMPORT, EXPORT만 채움), 섹션 테이블.

### 18.2 에뮬레이션 테스트 (test_emulate.py)

손으로 조립한 x86 복호화 루틴:

```
push KEY[12:16] / push KEY[8:12] / push KEY[4:8] / push KEY[0:4]   ; 키를 스택 문자열로 조립
mov ebx, esp
(VirtualAlloc(0, size, 0x3000, 0x40) → mov edi, eax)  또는  (mov edi, src  ; 제자리)
mov esi, src ; xor ecx, ecx
loop: mov al,[esi+ecx] ; mov edx,ecx ; and edx,15 ; xor al,[ebx+edx] ; sub al,cl ; mov [edi+ecx],al
      inc ecx ; cmp ecx,size ; jb loop
add esp,16 ; mov eax,1 ; ret 4*N
```

암호는 표준이 아닌 `c = ((p + i) & 0xFF) ^ key[i % 16]`이고, 복호화 결과는 또 하나의 build_pe32 DLL입니다(실행하지 않음).

| 테스트 | 확인하는 것 |
|---|---|
| 정적으로는 숨겨짐 | 정적 분석으로 페이로드가 안 나오고, 평문 문자열이 파일에 없음 |
| VirtualAlloc 버퍼 | 복원된 PE가 원본과 **바이트 단위로 같음**, 출처에 VirtualAlloc |
| 제자리 복호화 | `.data`에서 복호화한 PE를 이미지 비교로 찾음 |
| export에서만 복호화 | `main`이면 없음, `all`·`Start`면 찾음 |
| 이름 충돌 | `version.dll`이라는 이름으로도 무한 루프 없이 찾음 |
| 별도 프로세스 | `emulate()`(spawn) 경로로 같은 결과 |
| 매핑 형태 복원 | `get_memory_mapped_image()` 결과를 파일 형태로 정확히 되돌림, 파일 형태는 그대로 둠 |
| 정상 DLL | PE·code 페이로드 없음 |

### 18.3 행위 테스트 (behavior_sample.py / test_behavior.py)

`behavior_sample.build()`가 만드는 DllMain은 차례로
`CreateMutexA("Global\PEA_TestMutex")` → `IsDebuggerPresent()` → `RegCreateKeyExA(HKCU\…\CurrentVersion\Run)` +
`RegSetValueExA("PEA_Updater" = C:\Users\Public\pea_upd.exe)` → `CreateFileA` + `WriteFile(작은 PE)` + `CloseHandle` →
`InternetOpenA("Mozilla/5.0 (PEA-Test)")` + `InternetOpenUrlA("http://c2.pea-test.invalid/gate.php?id=7")` →
`WinExec("cmd.exe /c whoami > C:\Users\Public\pea_who.txt")`를 부릅니다. 문자열은 `.data`에 두고, `push imm32` / `push [mem]` /
`call [IAT]` / `mov [mem], eax`를 생성하는 작은 헬퍼로 조립합니다. 도메인은 예약된 `.invalid` TLD입니다.

테스트(9개)는 에뮬레이션 전에는 정적 항목만 있고 확인 표시가 없음, Run 키 값 쓰기가 지속성으로 확인됨(값 이름과 경로 포함),
분류별 확인 여부, 실행 흐름이 호출 순서와 같음, URL·도메인·User-Agent·뮤텍스·명령줄 IOC, 드롭한 PE가 페이로드로 복원됨,
확인된 위험 행위가 위험도에 반영됨, 정상 DLL에는 확인된 행위가 없음, capa namespace → 분류 매핑을 확인합니다.

### 18.4 그 밖

- test_detection.py (9개): IOC 분류, 버전 번호를 IP로 보지 않음, 기본 파싱, 인젝션·파괴 규칙, 동적 로딩 API 근거, 패커와 위험도,
  정상 파일은 낮음, 인스톨러 시그니처는 오버레이에서만, PE가 아닌 파일.
- test_payloads.py (4개): 파일 전체 XOR(다바이트 키), 1바이트 XOR, 파일 안 XOR 숨김 PE, 암호화 블롭이 의심 구간으로 잡힘.
- test_external.py (4개): capa JSON 파싱, capa namespace 심각도, FLOSS JSON 파싱, FLOSS 문자열이 규칙·위험도에 반영됨 (작은 JSON 조각으로).

### 18.5 스크린샷

`scripts/take_screenshots.py`는 위 생성기로 `build/shots/dropper_test.dll`, `packed_test.dll`을 만들고, `MainWindow`를 1440×900으로 띄운 뒤
`QTimer`(150ms)로 "조건 → 동작" 단계 목록을 진행합니다(파일 열기 → 분석 완료 대기 → 에뮬레이션 → capa → FLOSS → 탭 전환 → `window.grab().save()`).
`QMessageBox`는 출력으로 바꿔 대화상자에서 멈추지 않게 하고, 캡처 직전에 상태 표시줄을 비웁니다.

## 19. 만들면서 겪은 문제와 해결

| 증상 | 원인 | 해결 |
|---|---|---|
| 시스템 DLL에서 거의 모든 규칙이 매치 | export 이름 문자열을 "동적 로딩 API"로 봄 | 자기 export 이름 제외 (6.2) |
| 서명된 파일에 오버레이가 있다고 표시 | pefile이 인증서 블록을 오버레이로 봄 | 인증서 뒤만 오버레이로 (4.3) |
| 버전 번호가 IP로 분류 | `6.2.9200.0` 형태 | IP 잡음 필터 (5) |
| 정상 DLL에서 "할당 메모리 데이터" 다수 | IAT·전역 변수 변경을 복호화로 봄 | 로더 쓰기 구간 마스크 + 엔트로피 하락 조건 (10.7) |
| 파일 형태 PE를 매핑 형태로 오판 | 판별 기준이 약함 | 헤더~첫 섹션 VA 간격이 0인지로 판별 (10.6) |
| 패키징 후 `kernelmode` 폴더 없음 | speakeasy가 폴더를 나열함 | `collect_data_files(include_py_files=True)` (16.1) |
| 패키징 후 `unicorn.unicorn_py3.arch.intel` 없음 | 동적 import | `collect_submodules("unicorn")` |
| 패키징 후 에뮬레이션 시 0xC0000409로 즉사 | 부트로더의 CFG + Unicorn JIT | spec에서 GUARD_CF 해제 (16.3). faulthandler로 `uc_mem_map` 접근 위반 위치를 확인한 뒤 stdio·스택 크기를 차례로 배제해 찾음 |
| 창 없는 exe의 CLI가 멈춤 | cp949 콘솔에 `—` 출력 → 예외 대화상자 | 스트림 `errors="replace"` + 예외 처리 (15) |
| `version.dll` 이름 샘플이 시간 제한까지 루프 | 시스템 DLL 흉내와 이름 충돌 | `sample_` 접두사 (10.10) |
| crypt32.dll에 "서비스 등록" 오탐 | Services 키를 열기만 함 | 값 쓰기일 때만 지속성 (11.3) |
| 드롭 파일 크기가 1024로 표시 | 이벤트 크기 = 첫 WriteFile | 최종 드롭 파일 크기로 교체 |
| 실행 흐름에 HTTP가 두 번 | API 호출과 net_http 이벤트가 같은 요청 | 연속 같은 항목은 긴 쪽만 (11.4) |
| 복원한 페이로드 경로에 현재 폴더가 붙음 | 표시용 이름에 abspath 적용 | origin 있으면 path 그대로 (4.1) |

## 20. 재구현 순서 체크리스트

각 단계가 끝날 때마다 해당 테스트를 먼저 만들어 확인하면서 진행하는 것을 권합니다.

1. **환경**: Python 3.12 venv, `pefile`, `PySide6` 설치. 저장소 구조(`pe_analyzer/core`, `pe_analyzer/gui`, `tests`) 만들기.
2. **테스트 PE 생성기**: `sample_builder.build_pe32` (18.1). pefile로 다시 읽혀야 합니다.
3. **analyzer 기본**: `PEReport`, `analyze_bytes`, 헤더·섹션·Import·Export·리소스·버전·오버레이·관찰 사항 (4).
4. **GUI 뼈대**: `DataView`, `DropZone`, `MainWindow`(스택, 메뉴, 드래그 앤 드롭), `AnalyzeTask` + job_id, 개요·헤더·섹션·Imports·Exports·리소스·버전 탭 (14.1~14.3).
5. **문자열**: `extract_strings` + `classify`, `StringsView` (5, 14.1).
6. **규칙 엔진**: `Rule`, `RULES`, `_Features`, `detect`, Imports 강조 색인, 기능 탐지 탭 (6).
7. **패커**: 섹션 이름·바이트 시그니처·휴리스틱·내장 PE (7).
8. **서명**: PowerShell + 환경 변수 (8).
9. **위험도**: 표대로 (12). 이후 단계에서 요인을 추가합니다.
10. **JSON 저장 / CLI** (15).
11. **capa / FLOSS**: 찾기·설치·실행(로그 스트리밍, 트리 종료)·파싱, `FuncTask`, `ExternalToolPanel`, sha256 캐시, `refresh_with_external` (13).
12. **페이로드 스캔**: 엔트로피 프로파일·블롭 판단·XOR(전체/내장)·`describe_pe`, `EntropyGraph`, `PayloadPanel`, XOR 인코딩 파일 열기 흐름 (9).
13. **에뮬레이션**: `speakeasy-emulator` 설치 → `run_emulation`(설정, 이벤트 변환) → `_collect`·`_pes_in`·`_to_file_layout`·`_scan_image`·`_dropped_files`
    → 별도 프로세스 `emulate` + 큰 스택 + 이름 충돌 처리 → `EmulationPanel`과 완료 처리 (10, 14.4). test_emulate의 x86 루틴으로 확인.
14. **행위 요약**: 빌더, 이벤트·API 매핑 표, capa 분류 매핑, 병합, 실행 흐름, IOC, `BehaviorPanel`, 위험도의 에뮬레이션 요인 (11).
    behavior_sample로 확인.
15. **패키징**: spec(hidden imports·datas·binaries·exclude·CFG 해제) → 빌드한 exe에서 CLI `--emulate`까지 동작 확인 (16).
16. **오프라인 배포**: tools 동봉 후 ISO (17).
