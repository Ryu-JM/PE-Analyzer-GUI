"""PE Analyzer 실행 진입점.

    python main.py [분석할 파일]                                    GUI
    python main.py --cli 파일 --out 보고서.json                      GUI 없이 분석해 JSON 저장
        [--emulate [all|main|export이름]] [--timeout 초] [--dump-dir 폴더]
"""
import multiprocessing
import sys


def run_cli(argv: list[str]) -> int:
    import argparse
    import dataclasses
    import json
    import os

    from pe_analyzer.core import emulate
    from pe_analyzer.core.analyzer import EncodedPEError, analyze_bytes, analyze_file, refresh_with_external

    parser = argparse.ArgumentParser(prog="PE-Analyzer --cli")
    parser.add_argument("file")
    parser.add_argument("--out", required=True, help="JSON 보고서 경로")
    parser.add_argument("--emulate", nargs="?", const=emulate.ENTRY_ALL, metavar="대상",
                        help="에뮬레이션 언패킹 실행. all(기본: DllMain+모든 export) / main(DllMain만) / export 이름")
    parser.add_argument("--timeout", type=int, default=60, help="에뮬레이션 시간 제한(초), 기본 60")
    parser.add_argument("--dump-dir", help="에뮬레이션으로 찾은 페이로드를 저장할 폴더")
    args = parser.parse_args(argv)

    try:
        report = analyze_file(args.file)
        with open(args.file, "rb") as fp:
            data = fp.read()
    except EncodedPEError as exc:  # XOR 인코딩된 PE는 복원해서 분석
        data = exc.payload.data
        report = analyze_bytes(data, args.file + " [XOR 디코딩]", origin=f"XOR 인코딩 파일, {exc.payload.key}")

    if args.emulate:
        try:
            result = emulate.emulate(data, filename=os.path.basename(args.file), entry=args.emulate,
                                     timeout=args.timeout)
        except Exception as exc:  # 창 없는 exe에서 오류 대화상자로 멈추지 않도록 메시지만 출력
            print(f"에뮬레이션 실패: {exc}", file=sys.stderr)
            return 2
        report.emulation = result
        if report.payload_scan is not None:
            report.payload_scan.payloads += [p for p in result.payloads if p.kind in ("pe", "code")]
            report.payload_scan.emulated = True
            report.payload_scan.emulation_summary = result.summary()
        refresh_with_external(report)
        print(result.summary())
        if report.behavior is not None:
            print("행위 요약:", report.behavior.summary())
            for n, step in enumerate(report.behavior.timeline, 1):
                print(f"  {n:2}. [{step.category}] {step.text[:160]}")
        if args.dump_dir:
            os.makedirs(args.dump_dir, exist_ok=True)
            for i, p in enumerate(result.payloads, 1):
                path = os.path.join(args.dump_dir, f"{i:02}_{p.kind}_{p.offset:X}.bin")
                with open(path, "wb") as fp:
                    fp.write(p.data)
                print(f"  {p.kind:4} 0x{p.offset:X} {p.size:,}바이트 -> {path}")

    def without_bytes(items):
        return {k: v for k, v in items if not isinstance(v, (bytes, bytearray))}

    with open(args.out, "w", encoding="utf-8") as fp:
        json.dump(dataclasses.asdict(report, dict_factory=without_bytes), fp, ensure_ascii=False, indent=2)
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        for stream in (sys.stdout, sys.stderr):
            if stream is not None and hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="replace")  # cp949 콘솔에서도 출력이 죽지 않게
        try:
            return run_cli(sys.argv[2:])
        except SystemExit:
            raise
        except Exception:  # 창 없는 exe가 오류 대화상자를 띄우고 멈추지 않도록 출력만 하고 끝낸다
            import traceback

            traceback.print_exc()
            return 1

    from PySide6.QtWidgets import QApplication

    from pe_analyzer.gui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("PE Analyzer")
    window = MainWindow()
    window.show()
    if len(sys.argv) > 1:
        window.open_path(sys.argv[1])
    return app.exec()


if __name__ == "__main__":
    multiprocessing.freeze_support()  # 에뮬레이터는 별도 프로세스에서 돈다 (PyInstaller 패키징 대비)
    sys.exit(main())
