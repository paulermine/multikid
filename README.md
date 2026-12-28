# MultiKid — Windows 10 setup and test guide

This guide is for a **Windows 10 x64 test machine**. It walks through copying the project, installing Python, preparing the local server, adding the child Windows account, installing the companion, and starting Task 3 testing.

MultiKid is visible software for a parent’s disclosed use with their own child. The child companion must remain visible. It does not record screenshots, keystrokes, window titles, or full web addresses.

## Before you start

You need:

- A Windows 10 x64 test machine and an administrator account.
- A separate Windows account for the child. It must be a **Standard User**, not an Administrator.
- Python 3.11 or newer, 64-bit, installed **for all users**.
- Microsoft Edge WebView2 Runtime. Windows 10 usually has it; install it if the companion reports it is missing.
- The project folder copied onto the test machine.

Use a dedicated test machine. The installer changes its DNS settings to test the filter. Do not use the test install on a machine you do not administer.

## 1. Copy the project onto the Windows machine

In File Explorer, copy the **contents** of the submitted project folder to `C:\multikid`. This folder must directly contain `README.md`, `requirements-dev.txt`, and the `agent`, `server`, and `dashboard` folders. If Windows asks for administrator permission, choose **Continue**. If you are using a VirtualBox shared folder, copy the files out of `\\VBOXSVR` first; run the project from `C:\multikid`. Do not copy `.venv`, `.git`, or cache folders; Windows needs its own environment.

Check that this file exists:

```text
C:\multikid\agent\service.py
```

## 2. Install Python for all Windows users

Download the 64-bit Windows installer from [python.org](https://www.python.org/downloads/windows/). If **Install Python for all users** is unavailable, close the installer and reopen it with **Run as administrator**.

1. Run the installer. If Windows asks, allow it to make changes.
2. Choose **Customize installation**.
3. Continue to **Advanced Options** and check **Install Python for all users**. The install path should be under `C:\Program Files`.
4. Finish installation.

The “for all users” checkbox beside **py launcher** on the Optional Features screen is a different option. The important setting is **Install Python for all users** on Advanced Options. The service and child account cannot use Python installed privately under another account’s `AppData` folder.

## 3. Create the project environment and install packages

Open PowerShell and check that Windows can find Python:

```powershell
py -3 --version
```

The version should be Python 3.11 or newer. Check that the selected interpreter is shared:

```powershell
py -3 -c "import sys; print(sys.executable)"
```

The path must start with `C:\Program Files\`. If it starts with `C:\Users\...\AppData`, stop here: Python is still installed for one user. Reopen the Python installer as administrator and select **Install Python for all users** on **Advanced Options**. If PowerShell says `py` is not recognized, modify the Python installation to include **py launcher**, then close and reopen PowerShell.

For a fresh copy, create the project environment:

```powershell
cd C:\multikid
py -3 -m venv C:\multikid\.venv
Test-Path C:\multikid\.venv\Scripts\python.exe
```

The last command should print `True`. If `.venv` already exists from an earlier attempt, stop any MultiKid server and close MultiKid windows first; use the recovery steps under **If something fails** before recreating it. Now install the project and test dependencies:

```powershell
C:\multikid\.venv\Scripts\python.exe -m pip install -r C:\multikid\requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw 'Package installation failed. Stop here and fix the first pip error before continuing.' }
```

Check which base Python the environment uses:

```powershell
C:\multikid\.venv\Scripts\python.exe -c "import sys; print(sys.base_prefix)"
```

It should show a shared install path such as `C:\Program Files\Python314`, not `C:\Users\<name>\AppData\...`. The installer checks this too and stops with an explanation if Python is private to one Windows account. If you change Python’s install location, delete and recreate `.venv` before installing packages again.

## 4. Create the child’s Windows login

This Windows login is separate from the child profile on the parent website.

1. Open **Start → Settings → Accounts → Family & other users**.
2. Under **Other users**, click **Add someone else to this PC**.
3. Choose **I don’t have this person’s sign-in information**, then **Add a user without a Microsoft account**.
4. Create a local account named `An` and choose its Windows password.
5. Select An under **Other users → Change account type** and choose **Standard User**.

Do not create the optional browser report login from the parent dashboard for this step.

## 5. Create the local HTTPS certificate

Open PowerShell as Administrator for this step because the certificate folder is at `C:\MultiKidCerts`. Run this once for a fresh test setup:

```powershell
New-Item -ItemType Directory -Force C:\MultiKidCerts | Out-Null
C:\multikid\.venv\Scripts\python.exe C:\multikid\scripts\create_lab_certificate.py --host 127.0.0.1 --out C:\MultiKidCerts
```

The command prints a **SHA-256 certificate pin**. Save that value for enrollment. It also creates `ca.crt`, `server.crt`, and private key files in `C:\MultiKidCerts`. On Windows, the script restricts this folder to the current account, local administrators, and SYSTEM so the child account cannot read the private keys. Use this same parent/admin Windows account for the certificate and server steps. The script will not overwrite existing certificates; if they already exist, keep using those files and their original pin.

Trust the lab certificate in the current Windows account so its browser accepts the local dashboard:

```powershell
certutil.exe -user -addstore Root C:\MultiKidCerts\ca.crt
```

## 6. Create the parent login and start the server

Use the **same Windows account** for these commands each time you run the local server. The `-m server...` commands must run from the project folder, so first switch to `C:\multikid` even if PowerShell opened in `C:\Windows\System32`. Generate and save the master key only on the first setup; do not replace it after the database has been created.

```powershell
Set-Location C:\multikid
if (-not $env:MULTIKID_MASTER_KEY) {
    $key = & C:\multikid\.venv\Scripts\python.exe -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
    [Environment]::SetEnvironmentVariable('MULTIKID_MASTER_KEY', $key, 'User')
    $env:MULTIKID_MASTER_KEY = $key
    Remove-Variable key
} else {
    Write-Host 'Using the existing MULTIKID_MASTER_KEY; keeping the database key unchanged.'
}
C:\multikid\.venv\Scripts\python.exe -m server.seed --username parent --demo
```

The seed command asks you to choose the parent website password. Remember it. On a fresh database, `--demo` creates the website profiles An and Bình. If the database already exists, do not seed it again.

Start the HTTPS server in this PowerShell window and leave it open:

```powershell
C:\multikid\.venv\Scripts\python.exe -m server --host 127.0.0.1 --cert C:\MultiKidCerts\server.crt --key C:\MultiKidCerts\server.key
```

Open this address in Edge: [https://127.0.0.1:8000/dashboard/login.html](https://127.0.0.1:8000/dashboard/login.html). Sign in as `parent` with the password you chose. Select An and create a pairing code. Keep the code private and use it promptly; it expires after 10 minutes.

## 7. Enroll and install the Windows companion

Open PowerShell as Administrator: open Start, type `PowerShell`, right-click **Windows PowerShell**, and choose **Run as administrator**. Python's `-m agent.main` command must run from the project folder, so first switch to `C:\multikid` even if PowerShell opens in `C:\Windows\System32`. Then run:

```powershell
Set-Location C:\multikid
$pin = 'PASTE THE 64-CHARACTER PIN FROM STEP 5'
$code = 'PASTE THE 8-CHARACTER CODE FROM THE DASHBOARD'
C:\multikid\.venv\Scripts\python.exe -m agent.main enroll --server https://127.0.0.1:8000 --ca C:\MultiKidCerts\ca.crt --pin $pin --code $code
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed. Stop here; do not run the installer.' }
powershell.exe -ExecutionPolicy Bypass -File C:\multikid\agent\install.ps1 -ProjectRoot C:\multikid -ConfigureDns
if ($LASTEXITCODE -ne 0) { throw 'Installer failed. Fix the first installer error before continuing.' }
Get-Service MultiKidAgent
```

Replace the two example values before pressing Enter: `$pin` is the 64-character hexadecimal SHA-256 pin printed in Step 5, and `$code` is the 8-character pairing code from the dashboard. Do not swap them. A successful install should show the service status as `Running`. The installer registers the visible companion to start when a Windows user signs in.
Login account username for this README: parent then use your password you just typed.

`-ConfigureDns` changes the test machine’s DNS to the local filter. Keep this machine for the lab. Follow [the Windows acceptance checklist](docs/WINDOWS_ACCEPTANCE.md) and save real results in `docs/evidence/` using [the evidence filenames](docs/EVIDENCE_CHECKLIST.md).

## 8. Sign in as An and check the visible companion

Use **Start → your user icon → Switch user** and choose `An`. Keep the parent Windows session signed in so the server window remains running. The visible MultiKid window or tray icon should appear. If it does not, open PowerShell as An and run:

```powershell
Set-Location C:\multikid
C:\multikid\.venv\Scripts\python.exe -m agent.main ui
```

Return to the parent dashboard. An’s device should show as online. Keep the visible child companion open during tests; closing it stops monitoring and enforcement by design.

## Video demo (5–7 minutes)

For the Vietnamese narration and timed screen-by-screen sequence, use [the demo script](docs/DEMO_SCRIPT_VI.md). Keep the server running, and show the parent dashboard and An’s visible companion together. Do not show passwords, the master key, certificate pin, or pairing code. A demo of the main user flow does not by itself count as completing the Windows acceptance checklist.

## If something fails

- **“Access is denied” for `C:\Users\...\Python...\pythonw.exe`:** Python is installed per-user. Install Python for all users under `C:\Program Files`, delete `.venv`, then repeat Steps 3 onward. Do not copy random Python DLLs or repeatedly rerun the service installer.
- **Pip says “Permission denied” for a file under `C:\multikid` after an older installer attempt:** make sure the server is stopped and no MultiKid window is open. First check the project-root permissions:

  ```powershell
  icacls.exe C:\multikid
  ```

  The root should give Administrators and SYSTEM full access, and Users read/execute access. If it does, reset only the contents so they inherit from the root; this preserves the root permissions:

  ```powershell
  takeown.exe /F C:\multikid\* /A /R /D Y
  icacls.exe C:\multikid\* /reset /T /C /Q
  if (Test-Path C:\multikid\.venv) { Remove-Item -LiteralPath C:\multikid\.venv -Recurse -Force }
  & 'C:\Program Files\Python314\python.exe' -m venv C:\multikid\.venv
  & 'C:\multikid\.venv\Scripts\python.exe' -m pip install --no-cache-dir -r C:\multikid\requirements-dev.txt
  ```

  If the project root does not show the expected permissions, stop and correct the root ACL before resetting its contents. Do not run these permission commands on `C:\` or `C:\ProgramData`. If Python was installed in a different Program Files folder, replace `C:\Program Files\Python314\python.exe` with the path shown by the installer.
- **`Get-Service MultiKidAgent` says `Stopped`:** stop here and record the exact PowerShell error plus the recent System event for MultiKidAgent. Do not rerun the installer repeatedly.
- **`Get-Service` says the service cannot be found:** the installer stopped before registering the service. Fix the first installer error, then rerun the installation command in Step 7.
- **The browser warns about the local certificate:** confirm `ca.crt` from this test setup was added with the command in Step 5, then restart Edge.

After testing, use the documented uninstall steps in [the Windows agent guide](agent/README.md) to remove the service and restore the test machine’s saved DNS settings.
