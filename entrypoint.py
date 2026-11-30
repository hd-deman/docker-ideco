#!/usr/bin/python3
"""Run the vendor Linux client in a container."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

ROOT = Path("/run/ideco")
APP = ROOT / "client"
URL = "https://docs.ideco.ru/installers/v24/IdecoClient-install.sh"
SHA = "d60ada8ee58d42c6591e8d6448e694274acdfec8082145278917b0c2b0b5c243"


class StartupError(RuntimeError):
    """A diagnostic containing only a fixed launcher message."""


def stage(message):
    print("IDECO: " + message, file=sys.stderr, flush=True)


# Match fixed vendor diagnostics inside the process. Raw records can include
# credentials, so never write or interpolate them into container logs.
VENDOR_EVENTS = {
    b"received 2fa_multifactor_success with success=false": "Second factor rejected.",
    b"ztna check failed": "Device check failed.",
    b"ngfw rejected authorization permanently": "Gateway rejected authorization permanently.",
    b"user authorization is failed": "User authorization failed.",
    b"certificate failure:": "Certificate verification failed.",
    b"user certificate signing failed": "User certificate signing failed.",
    b"failed to set up routes for tunnel": "Tunnel route setup failed.",
    b"cannot enable tunnel interface": "Tunnel interface setup failed.",
    b"can't setup ipv4 dns": "Tunnel DNS setup failed.",
    b"netlink error": "Kernel rejected a network operation.",
    b"error creating wireguard tunnel": "WireGuard tunnel setup failed.",
    b"created tunnel ": "Tunnel interface created.",
    b"failed to spawn process": "Vendor subprocess could not start.",
    b"permission denied": "Permission denied.",
    b"operation not permitted": "Operation not permitted.",
    b"device or resource busy": "Device or resource busy.",
}


AUTH_FAILURES = (
    b"received 2fa_multifactor_success with success=false",
    b"ztna check failed",
    b"ngfw rejected authorization permanently",
    b"user authorization is failed",
    b"certificate failure:",
    b"user certificate signing failed",
)


def report_vendor_events(stream, rejected):
    seen = set()
    with stream:
        while chunk := stream.readline(16384):
            record = chunk.lower()
            if any(marker in record for marker in AUTH_FAILURES):
                rejected.set()
            for marker, message in VENDOR_EVENTS.items():
                if marker in record and marker not in seen:
                    seen.add(marker)
                    stage(message)


def public_call(args, *, timeout=25, **kwargs):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=timeout, **kwargs)


def install():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    mounted = os.getenv("IDECO_INSTALLER")
    expected = os.getenv("IDECO_INSTALLER_SHA256", "" if mounted else SHA)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("Set IDECO_INSTALLER_SHA256 for the mounted installer.")
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        bundle = Path(mounted) if mounted else Path(temp) / "installer"
        if not mounted:
            subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                            "--proto", "=https", "--proto-redir", "=https", "--retry", "2",
                            "--max-time", "180", "-o", str(bundle), URL], check=True)
        with bundle.open("rb") as data:
            if hashlib.file_digest(data, "sha256").hexdigest() != expected.lower():
                raise ValueError("Installer SHA-256 mismatch.")
            data.seek(0)
            for _ in range(16384):
                line = data.readline(16384)
                if line.rstrip(b"\r\n") == b"RAWDATA:":
                    break
                if not line:
                    raise ValueError("Installer payload missing.")
            else:
                raise ValueError("Unrecognized installer header.")
            target = Path(temp) / "client"
            with tarfile.open(fileobj=data, mode="r|gz") as archive:
                archive.extractall(target, filter="data")
        for name in ("ld.so", "IdecoService", "IdecoClient"):
            if not os.access(target / name, os.X_OK):
                raise ValueError("Incomplete installer payload.")
        if APP.exists():
            shutil.rmtree(APP)
        target.rename(APP)


def configure_launcher():
    # Keep this choice visible to separate docker exec / health-check processes.
    interpreter = ROOT / "qemu/lib64/ld-linux-x86-64.so.2"
    interpreter.unlink(missing_ok=True)
    result = subprocess.run(["ideco-client", "--help"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=15)
    if result.returncode in (-signal.SIGSEGV, 128 + signal.SIGSEGV):
        stage("Bundled loader crashed. Switching to direct ELF launch for QEMU.")
        interpreter.parent.mkdir(parents=True, exist_ok=True)
        interpreter.symlink_to(APP / "ld.so")
        public_call(["ideco-client", "--help"], timeout=15)
    elif result.returncode:
        raise StartupError(f"Vendor CLI startup check exited with status {result.returncode}.")


def client(*args, timeout=25):
    # Console operations must not compete with the GUI for the X display.
    env = os.environ.copy()
    env.pop("DISPLAY", None)
    env.pop("XAUTHORITY", None)
    return public_call(["ideco-client", *args], timeout=timeout, env=env)


def wait_for(check, seconds, message):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = check()
        if result:
            return result
        time.sleep(0.5)
    raise StartupError(message)


def status():
    try:
        return json.loads(client("--info", timeout=3))["state"]
    except (subprocess.SubprocessError, ValueError, KeyError):
        return None


def totp(path):
    uri = urlsplit(Path(path).read_text().strip())
    if uri.scheme != "otpauth" or uri.netloc != "totp":
        raise ValueError("Expected an otpauth TOTP URI in the mounted file.")
    fields = parse_qs(uri.query)
    seed = fields.get("secret", [""])[0].upper().rstrip("=")
    period = int(fields.get("period", ["30"])[0])
    digits = int(fields.get("digits", ["6"])[0])
    digest = fields.get("algorithm", ["SHA1"])[0].lower()
    if not re.fullmatch("[A-Z2-7]+", seed) or period < 1 or digits not in (6, 8) or digest not in ("sha1", "sha256", "sha512"):
        raise ValueError("Unsupported TOTP parameters.")
    remaining = period - time.time() % period
    if remaining < 5:
        time.sleep(remaining + 0.1)
    key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    mac = hmac.digest(key, (int(time.time()) // period).to_bytes(8, "big"), digest)
    offset = mac[-1] & 15
    number = (int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff) % 10**digits
    return str(number).zfill(digits).encode()


def window(title, width, height):
    tree = public_call(["xwininfo", "-root", "-tree"]).decode()
    match = re.search(r'^\s*(0x[0-9a-f]+) "' + re.escape(title) +
                      rf'": \("IdecoClient" "Agent"\)\s+{width}x{height}\+', tree, re.M)
    return match[1] if match else None


def click(win, x, y):
    public_call(["xdotool", "windowfocus", "--sync", win, "mousemove", "--window",
                 win, str(x), str(y), "click", "1"])


def enter(win, data, x, y):
    if not data or any(c in data for c in (b"\x00", b"\r", b"\n")):
        raise ValueError("Invalid credential format.")
    click(win, x, y)
    if int(public_call(["xdotool", "getwindowfocus"])) != int(win, 16):
        raise StartupError("Unexpected input focus.")
    public_call(["xdotool", "key", "ctrl+a"])
    public_call(["xdotool", "type", "--clearmodifiers", "--file", "-"], input=data)


def hold_login(message):
    stage(message + " Automatic login paused until operator restart.")
    while True:
        signal.pause()


def login(profile, rejected):
    # The tested English dialogs have fixed geometry in this version.
    data = json.loads(Path(profile).read_text())
    profiles = data.get("profiles", [])
    if len(profiles) != 1 or profiles[0].get("data", {}).get("type") != "password":
        raise ValueError("Auto mode requires one password profile.")
    stage("Waiting for the client window.")
    main = wait_for(lambda: window("Ideco Client - v24.0.1147.0", 360, 380), 20, "Unsupported client window.")
    click(main, 180, 149)
    stage("Waiting for the password dialog.")
    password = wait_for(lambda: window("Enter credentials", 250, 186), 15, "Password dialog missing.")
    stage("Password dialog verified.")
    if rejected.is_set():
        hold_login("Authorization rejected.")
    enter(password, Path(os.environ["IDECO_PASSWORD_FILE"]).read_bytes().removesuffix(b"\n"), 125, 126)
    click(password, 65, 160)

    def auth_state():
        state = status()
        if state in ("Waiting2FA", "Connected"):
            return state
        if state not in (None, "Disconnected", "Connecting", "Authorizing", "Authorization"):
            raise StartupError("Unexpected gateway challenge.")
    stage("Waiting for the gateway after password submission.")
    if wait_for(auth_state, 45, "Authentication timed out.") == "Waiting2FA":
        stage("Gateway requested a second factor.")
        form = wait_for(lambda: window("Form", 348, 146), 15, "Unsupported second-factor form.")
        # Validate the expected text entry before transmitting the code.
        if status() != "Waiting2FA":
            raise StartupError("Second-factor request ended.")
        stage("Second-factor form verified.")
        if rejected.is_set():
            hold_login("Authorization rejected.")
        enter(form, totp(os.environ["IDECO_TOTP_FILE"]), 150, 56)
        click(form, 174, 89)
        stage("Waiting for the gateway to confirm the session.")
        def connected():
            state = status()
            if state == "Error":
                hold_login("Client reported Error after second-factor submission.")
            return state == "Connected"

        wait_for(connected, 45, "Gateway did not confirm the session.")


def monitor_session(service, profile, rejected):
    # Allow the vendor to reconnect itself. Only an idle, disconnected client
    # can start a fresh login; intermediate and unrecognized states cannot.
    disconnected_since = None
    last_attempt = None
    while service.poll() is None:
        if rejected.wait(5):
            hold_login("Gateway or client reported an authorization failure.")
        state = status()
        now = time.monotonic()
        if state == "Error":
            hold_login("Established session ended in Error; cause requires review.")
        if state != "Disconnected":
            disconnected_since = None
            continue
        if disconnected_since is None:
            disconnected_since = now
            stage("Session disconnected. Waiting for the vendor to reconnect.")
        if now - disconnected_since < 60:
            continue
        if last_attempt is not None and now - last_attempt < 600:
            hold_login("Recovered session disconnected again within ten minutes.")
        stage("Session remains disconnected. Starting one fresh login.")
        last_attempt = now
        try:
            login(profile, rejected)
        except (StartupError, OSError, ValueError, KeyError, subprocess.SubprocessError):
            hold_login("Recovery login did not complete.")
        disconnected_since = None
        stage("Recovery login connected.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["service", "auto", "client"], nargs="?", default="service")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if args.mode == "auto" and "DISPLAY" not in os.environ:
        os.execvp("xvfb-run", ["xvfb-run", "-a", "-s", "-screen 0 1000x700x24 -nolisten tcp",
                              sys.executable, __file__, "auto"])
    stage("Checking and extracting the installer.")
    install()
    configure_launcher()
    ca = os.getenv("IDECO_CA_FILE")
    if ca:
        shutil.copyfile(ca, "/usr/local/share/ca-certificates/ideco.crt")
        subprocess.run(["update-ca-certificates"], check=True, stdout=subprocess.DEVNULL)
    if args.mode == "client":
        os.execvp("ideco-client", ["ideco-client", *args.args])
    for name in ("IdecoService", "IdecoClient"):
        path = Path("/tmp") / f"{name}-{os.getuid()}.diag"
        path.unlink(missing_ok=True)
        path.symlink_to("/dev/null")
    with subprocess.Popen(["ideco-service", "--debug"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as service:
        rejected = threading.Event()
        threading.Thread(target=report_vendor_events, args=(service.stdout, rejected), daemon=True).start()
        gui = None
        try:
            stage("Waiting for the service to answer.")
            def ready():
                code = service.poll()
                if code is not None:
                    raise StartupError(f"IdecoService exited before readiness (status {code}).")
                return status()

            wait_for(ready, 25, "IdecoService is running but --info did not return a state.")
            profile = os.getenv("IDECO_PROFILE")
            if args.mode == "auto" and not profile:
                raise ValueError("Set IDECO_PROFILE.")
            if profile:
                stage("Applying the client profile.")
                client("--set-json-config", profile)
            if args.mode == "auto":
                stage("Starting the client UI.")
                gui = subprocess.Popen(["ideco-client", "--show"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    login(profile, rejected)
                except StartupError:
                    if rejected.is_set():
                        hold_login("Authorization rejected during startup.")
                    raise
                print("IDECO connected.", flush=True)
                monitor_session(service, profile, rejected)
            if service.wait():
                raise StartupError("IdecoService exited.")
        finally:
            if gui and gui.poll() is None:
                gui.terminate()
            if service.poll() is None:
                service.terminate()


if __name__ == "__main__":
    try:
        main()
    except StartupError as error:
        sys.exit("IDECO: " + str(error))
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        # Exceptions from parsers and subprocesses can include their input.
        sys.exit("IDECO startup failed (" + type(error).__name__ + "). Check mounts, installer version and client status.")
