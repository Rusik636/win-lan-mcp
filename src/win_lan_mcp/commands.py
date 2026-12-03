import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from typing import BinaryIO
from uuid import uuid4

import psutil

SHELLS = {"cmd": "cmd.exe", "powershell": r"WindowsPowerShell\v1.0\powershell.exe"}
MAX_COMMAND_LENGTH = 2000
RUN_SECONDS = 20
OUTPUT_BYTES = 32 * 1024


def read_output(pipe: BinaryIO, encoding: str) -> tuple[str, bool]:
    data = bytearray()
    truncated = False
    while chunk := pipe.read(8192):
        remaining = OUTPUT_BYTES - len(data)
        data.extend(chunk[:remaining])
        truncated |= len(chunk) > remaining
    return data.decode(encoding, errors="replace"), truncated


def run_command(shell: str, executable: Path, command: str, stopping: Event) -> dict:
    import win32api
    import win32con
    import win32job

    if shell == "cmd":
        # /s strips the outer pair. Preserve every quote inside the reviewed command.
        args = f'"{executable}" /d /s /c "{command}"'
        encoding = "oem"
    else:
        script = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" + command
        args = [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-Command", script]
        encoding = "utf-8"

    job = win32job.CreateJobObject(None, f"WinLanMCP-{uuid4().hex}")
    try:
        limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
        limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)

        # Attach the shell to the job before it can create any children.
        with subprocess.Popen(
            args, executable=str(executable), cwd=Path.home(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=win32con.CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW,
        ) as process, ThreadPoolExecutor(max_workers=2) as readers:
            try:
                access = win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE
                handle = win32api.OpenProcess(access, False, process.pid)
                try:
                    win32job.AssignProcessToJobObject(job, handle)
                finally:
                    handle.Close()
                stdout = readers.submit(read_output, process.stdout, encoding)
                stderr = readers.submit(read_output, process.stderr, encoding)
                status = "cancelled"
                if not stopping.is_set():
                    psutil.Process(process.pid).resume()
                    deadline = time.monotonic() + RUN_SECONDS
                    while not stopping.is_set():
                        if process.poll() is not None:
                            status = "completed"
                            break
                        if time.monotonic() >= deadline:
                            status = "timed_out"
                            break
                        stopping.wait(0.05)
            finally:
                # Close inherited pipe writers before waiting for the two readers.
                win32job.TerminateJobObject(job, 1)
                if process.poll() is None:
                    process.kill()  # Also handles failure to assign the suspended shell.
                process.wait()
            out, out_cut = stdout.result()
            err, err_cut = stderr.result()
            return {
                "status": status, "exit_code": process.returncode if status == "completed" else None,
                "stdout": out, "stderr": err, "stdout_truncated": out_cut, "stderr_truncated": err_cut,
            }
    finally:
        job.Close()
