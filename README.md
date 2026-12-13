# PE-Analyzer-GUI

Windows PE / PE+ 파일(EXE, DLL, SYS 등)을 분석하는 데스크톱 GUI 도구입니다.

- 파일을 끌어다 놓으면 헤더·섹션·Import·Export·리소스·문자열을 파싱합니다.
- 자체 규칙(66개)으로 기능을 탐지하고, Mandiant **capa** / **FLOSS**를 연동합니다.
- 암호화되어 숨겨진 페이로드를 찾고, 에뮬레이터(speakeasy)로 샘플이 **스스로 복호화하게** 해서 메모리에서 꺼냅니다.
- 정적 근거와 에뮬레이션에서 실제로 일어난 행위를 합쳐 **행위 요약 · 실행 흐름 · IOC**로 정리합니다.

> **주의**: 이 도구는 악성코드 분석용입니다. 에뮬레이션은 실제 CPU에서 샘플을 실행하지 않지만, 페이로드를 [저장]·[분석]하거나
> capa/FLOSS를 실행하면 디스크에 파일이 생깁니다. **반드시 격리된 분석 환경(VM)에서 사용하세요.**

구현을 처음부터 다시 만들 수 있을 만큼 자세한 설명은 **[docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md)** 에 있습니다.

---

## 화면

아래 화면은 모두 **무해한 테스트 파일**로 만들었습니다 ([scripts/take_screenshots.py](scripts/take_screenshots.py)).

- `dropper_test.dll`: 손으로 조립한 x86 코드. 뮤텍스 생성 → Run 키 등록 → PE 파일 드롭 → HTTP 접속 → `cmd.exe` 실행을 흉내 냅니다.
- `packed_test.dll`: 스택 문자열로 만든 키와 변형된 암호로 PE를 숨겨 두고, 실행 중에 `VirtualAlloc` 버퍼로 복호화합니다.
- `notepad.exe`: 정상 Windows 파일.

### 시작 화면

파일을 창에 끌어다 놓거나 클릭해서 고릅니다. 명령줄 인자로 경로를 넘겨도 됩니다.

![시작 화면](docs/images/01_start.png)

### 개요

위험도(0~100)와 그 근거, 서명 검증 결과(카탈로그 서명 포함), 패커·컴파일러 식별, 해시(MD5 / SHA-1 / SHA-256 / imphash), 형식,
컴파일 시간, 엔트리 포인트, 보안 플래그(ASLR / DEP / CFG), TLS·PDB·오버레이, 구조 이상 징후를 한 화면에 보여 줍니다.

![개요](docs/images/03_overview.png)

> 위험도는 판정이 아니라 **"먼저 들여다볼 가치"를 나타내는 우선순위 지표**입니다. OS 핵심 DLL처럼 정상이지만 강력한 기능을
> 가진 파일은 높게, 패킹된 악성코드는 낮게 나올 수 있으니 항상 근거 목록을 함께 보세요.

### 행위 요약

정적 분석(자체 규칙, capa, FLOSS, 문자열, 숨겨진 페이로드)과 에뮬레이션 관찰을 **분류 → 행위 → 근거** 트리로 묶습니다.

- **●** 에뮬레이션에서 실제로 일어난 행위, **○** 코드·문자열로만 보이는 가능성
- **실행 흐름**: 확인된 '주의' 이상 행위를 실제 실행 순서대로 나열
- **IOC**: URL, 도메인, IP, User-Agent, 뮤텍스, 파일, 레지스트리, 명령줄 (전체 복사 가능)

에뮬레이션 전에는 정적 근거만 보입니다.

![행위 요약 - 에뮬레이션 전](docs/images/02_behavior_static.png)

에뮬레이션 후에는 Run 키에 쓴 값, 드롭한 파일, 접속한 URL, 실행한 명령줄이 확인된 사실로 바뀝니다.

![행위 요약 - 에뮬레이션 후](docs/images/04_behavior.png)

### 기능 탐지

capa 방식(AND-of-ORs) 규칙 66개로 Import·문자열·동적 로딩용 API 이름·FLOSS 복원 문자열을 대조합니다.
행마다 MITRE ATT&CK ID와 심각도가 있고, 펼치면 근거가 보입니다.

![기능 탐지](docs/images/05_capabilities.png)

### 숨겨진 페이로드

파일을 1KB 단위로 나눈 엔트로피 그래프(배경 띠 = 섹션, 빨간 테두리 = 의심 구간)를 그리고, 섹션 안에 섞인 고엔트로피 블롭을 찾습니다.
반복 XOR로 숨긴 PE는 알려진 평문(DOS 헤더/스텁)으로 키를 역산해 바로 복원합니다.

![숨겨진 페이로드 - 에뮬레이션 전](docs/images/09_payload_before.png)

에뮬레이션으로 찾은 PE·셸코드도 여기에 모이고, [저장] 또는 [분석](새 탭처럼 바로 분석)할 수 있습니다.

![숨겨진 페이로드 - 에뮬레이션 후](docs/images/11_payload_after.png)

### 에뮬레이션 언패킹 (F7)

키를 찾아 직접 복호화하는 대신, **샘플 자신의 복호화 코드를 에뮬레이터로 실행**합니다. 키가 스택 문자열로 조립되든,
암호 알고리즘이 변형되었든 상관없습니다.

- DLL은 DllMain과 모든 export를 차례로 실행합니다(기본). 특정 export만 고를 수도 있습니다.
- 실행 후 샘플이 할당한 메모리와 샘플 자신의 이미지를 살펴 **PE / 실행된 코드(셸코드) / 복호화된 데이터**를 덤프합니다.
- 실행 단위(DllMain, export, 스레드)별 오류와 API 호출 순서를 보여 주므로, 복호화가 어디서 막혔는지 확인할 수 있습니다.
- 별도 프로세스에서 돌리므로 시간 제한·취소 시 프로세스째 종료하고, 에뮬레이터가 죽어도 GUI는 영향을 받지 않습니다.

![에뮬레이션](docs/images/10_emulation.png)

복원한 PE를 [분석]하면 출처(`packed_test.dll @0x50000 [에뮬레이션]`)를 단 채로 같은 분석을 다시 합니다.

![복원한 페이로드 분석](docs/images/12_recovered_overview.png)

### capa (F5) / FLOSS (F6)

공식 GitHub 릴리스의 단독 실행 파일을 외부 프로세스로 돌리고 JSON 출력을 읽습니다. 처음 한 번 [설치] 버튼으로 받거나,
오프라인 환경이면 `tools\capa.exe`, `tools\floss.exe`를 직접 넣어 둡니다.

![capa](docs/images/06_capa.png)

FLOSS는 디코딩·스택·타이트 문자열만 받고(정적 문자열은 [문자열] 탭과 겹치므로 제외), 복원된 문자열을 기능 탐지 규칙에 다시 넣습니다.

![FLOSS](docs/images/07_floss.png)

### 문자열

ASCII·UTF-16LE 문자열을 추출하고 URL, IP, 이메일, 레지스트리, 경로, User-Agent, 의심 키워드, 도메인, Base64로 분류합니다.
10만 개 이상도 끊김 없이 다루도록 전용 모델을 씁니다.

![문자열](docs/images/08_strings.png)

### 헤더 · 섹션 · Imports · 리소스

| 헤더 (필드별 파일 오프셋) | 섹션 (엔트로피·W+X 강조) |
|---|---|
| ![헤더](docs/images/14_headers.png) | ![섹션](docs/images/15_sections.png) |

| Imports (지연 로드 포함, 의심 API 강조) | 리소스 (데이터 형식 판별) |
|---|---|
| ![Imports](docs/images/13_imports.png) | ![리소스](docs/images/16_resources.png) |

그 밖에 **Exports**(Ordinal / 이름 / RVA / Forwarder)와 **버전 정보**(VS_VERSIONINFO) 탭이 있습니다.

- 모든 표: Ctrl+C 또는 우클릭으로 선택한 행 복사, 열 머리글 클릭으로 정렬, 필터 입력창
- 파일 > JSON 보고서 저장 (Ctrl+S): 모든 탭의 내용과 capa / FLOSS / 에뮬레이션 결과 포함 (페이로드 바이트는 제외)

---

## 빠른 시작

### 소스에서 실행

Python 3.12 (Windows x64) 기준입니다.

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python main.py                       # 창을 띄운 뒤 파일을 끌어다 놓기
.venv\Scripts\python main.py C:\path\to\sample.dll # 바로 열기
```

### 명령줄 (GUI 없이)

```powershell
.venv\Scripts\python main.py --cli sample.dll --out report.json
.venv\Scripts\python main.py --cli sample.dll --out report.json --emulate            # DllMain + 모든 export
.venv\Scripts\python main.py --cli sample.dll --out report.json --emulate Start --timeout 120 --dump-dir dumps
```

`--emulate`를 주면 에뮬레이션 요약, 행위 요약, 실행 흐름을 출력하고 `--dump-dir`에 찾은 페이로드를 저장합니다.

### 실행 파일로 빌드 (Python 없는 PC용)

```powershell
.venv\Scripts\pip install pyinstaller
.venv\Scripts\python -m PyInstaller pe_analyzer.spec --noconfirm
# 결과: dist\PE-Analyzer\PE-Analyzer.exe  (폴더째 복사해서 사용)
```

### 인터넷이 없는 분석 VM용 ISO

```powershell
# dist\PE-Analyzer\tools\ 에 capa.exe, floss.exe를 넣은 뒤
powershell -ExecutionPolicy Bypass -File scripts\make_iso.ps1 -Source dist\PE-Analyzer -Out dist\PE-Analyzer-offline.iso
```

부팅용이 아닌 **데이터 ISO**입니다. VM의 CD 드라이브에 연결하면 Windows에서 일반 드라이브로 보입니다.

---

## 구조

```
main.py                           진입점 (GUI / --cli)
pe_analyzer/core/                 분석 엔진 (GUI 비의존)
  analyzer.py                     PE 파싱, PEReport 생성, 분석 파이프라인
  strings.py                      문자열 추출, IOC 분류
  rules.py                        기능 탐지 규칙 66개 (데이터) — 규칙 추가는 여기에
  capabilities.py                 규칙 매칭 엔진
  packers.py                      패커/프로텍터/인스톨러/컴파일러 식별, 패킹 휴리스틱, 내장 PE
  signature.py                    Authenticode 서명 검증 (PowerShell)
  payloads.py                     엔트로피 프로파일, 고엔트로피 블롭, XOR 인코딩 PE 복원
  ciphers.py                      XOR 연산
  emulate.py                      에뮬레이션 언패킹 (speakeasy, 별도 프로세스)
  behavior.py                     행위 요약, 실행 흐름, IOC
  risk.py                         위험도 점수
  external.py                     capa / FLOSS 설치·실행·결과 파싱
pe_analyzer/gui/                  PySide6 GUI (main_window + 탭별 패널)
pe_analyzer.spec                  PyInstaller 빌드 설정 (CFG 플래그 해제 포함)
scripts/                          스크린샷 촬영, 오프라인 ISO 생성
tests/                            테스트 (무해한 테스트용 PE를 코드로 생성)
docs/IMPLEMENTATION.md            상세 구현 문서
```

## 테스트

```powershell
.venv\Scripts\python -m unittest discover tests     # 34개
```

테스트용 PE는 모두 코드로 만듭니다(`tests/sample_builder.py`). 에뮬레이션 테스트의 x86 코드는 손으로 조립했고 실제 악성 동작은 없습니다.

## 한계

- 에뮬레이션: 안티 에뮬레이션, 에뮬레이터가 지원하지 않는 API, 특정 인자·외부 파일·레지스트리·C2 응답이 있어야 복호화하는
  경우에는 페이로드가 나오지 않습니다. 이때 [실행 단위]의 오류와 [API 호출 순서]의 마지막 호출이 막힌 지점을 알려 줍니다.
- 에뮬레이터는 네트워크 응답을 흉내 내므로 C2 응답에 따라 갈라지는 이후 동작은 보이지 않을 수 있습니다.
- .NET 어셈블리는 IL을 분석하지 않습니다 (헤더·리소스·문자열·capa 결과만).
- 서명 검증은 Windows에서만 동작합니다.
