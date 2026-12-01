"""Launch the compiled debug desktop, require a real WebView IPC result, and enforce timeout."""
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
def main():
    exe=ROOT/"apps/studio/src-tauri/target/debug"/("acnh-studio.exe" if os.name=="nt" else "acnh-studio")
    assert exe.is_file(), f"desktop binary missing: {exe}"
    env=dict(os.environ,ACNH_STUDIO_SMOKE_ROOT=str(ROOT),RUST_BACKTRACE="1")
    command=[str(exe)]
    if sys.platform.startswith("linux"):
        command=["xvfb-run","-a",*command]
    try:
        result=subprocess.run(command,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=150,encoding="utf-8",errors="replace")
    except subprocess.TimeoutExpired as e:
        print(e.stdout or "",flush=True)
        raise RuntimeError("desktop IPC smoke test timed out")
    print(result.stdout)
    if result.returncode!=0 or "ACNH_STUDIO_WEBVIEW_SMOKE PASS" not in result.stdout or "ACNH_STUDIO_WEBVIEW_SMOKE FAIL" in result.stdout:
        raise RuntimeError(f"desktop IPC smoke test failed (exit {result.returncode})")
if __name__=="__main__":main()
