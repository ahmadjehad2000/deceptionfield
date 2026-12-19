# Deploy the agent with an RMM

An MSP can deploy the agent to a client's whole fleet from the RMM it already uses. The console generates a script for one RMM and one OS, with a **fleet token** that many machines can enrol with. Each machine that runs the script becomes its own sensor, named after the host, as with the one-machine install command ([Install from the console](agent.md#install-from-the-console)).

**Not tested against the RMM products.** None of the six RMM products was available to test against. The scripts are generated, linted (shellcheck for the bash scripts; PSScriptAnalyzer for the PowerShell scripts, in CI) and run end to end on Windows and on Linux (WSL Debian) by the test suite, which sets the RMM variable as an ordinary environment variable. The per-RMM steps below, and in the console, were written from the products' documentation and have **not** been checked in the products themselves. Menu names, variable handling and the account a script runs as may differ in your tenant or version. Try the script on one machine first, and read its output in the RMM's job log.

## The matrix

13 RMM and OS pairs, so 13 scripts:

| RMM | Windows | macOS | Linux | Token from |
|---|---|---|---|---|
| NinjaOne | yes | yes | yes | script variable `dfEnrollToken`, or embedded |
| Datto RMM | yes | yes | yes | site variable `DF_ENROLL_TOKEN`, or embedded |
| Kaseya VSA | yes | yes | yes | managed variable passed as `DF_ENROLL_TOKEN`, or embedded |
| ConnectWise Automate | yes | | | embedded only |
| N-able N-central | yes | | | custom property passed as `DF_ENROLL_TOKEN`, or embedded |
| Microsoft Intune | yes | yes | | embedded only |

The file is named `deceptionfield-<rmm>-<os>.ps1` (Windows) or `.sh` (macOS, Linux).

## Get a script

In the onboarding wizard's Kit step, choose **Deploy with your RMM**, then the site, the RMM, the OS, the number of uses and the expiry, and **Generate script**. The console shows the script (copy it, or download it under its file name), the token in its own box for RMMs that read it from a variable, and the steps for that RMM. The token and the script are shown only then; the script embeds the token, so treat the file as a secret.

Over the API: `POST /api/v1/clients/{slug}/enrollment-tokens` with `{"site": "...", "kind": "fleet", "max_uses": 100, "days": 7, "rmm": {"rmm": "datto", "os": "windows"}}`; see [API](api.md).

## The fleet token

- A fleet token has 1 to 1000 uses (default 100) and lasts 1 to 30 days (default 7). A single token (the one-machine install command) keeps 1 use and 1 day.
- States: `unused` until its first use, then `active`, then `exhausted` when every use is taken; `revoked` at any time before that. `expired` is worked out when the tokens are listed, for an unused or active token past its expiry.
- Each enrolment takes one use under a row lock, so two machines racing for the last use cannot both enrol: one gets a sensor and the other is refused.
- The client page's token table shows each token's kind and uses (`3 / 100`). Revoke an unused or active token there when the rollout is done, or as soon as a script may have leaked. Machines already enrolled keep their own credentials; revoking the token only stops new enrolments.
- Only the token's SHA-256 digest is stored. The audit log records the token's id and its use count, never the token.

## How the token reaches the script

Every script embeds the token. RMMs that have a secure per-script or per-site variable can pass the token in it instead: the script reads that environment variable, trims surrounding whitespace (including newlines), and uses it when it is not blank. A blank or unset variable falls back to the embedded token. Either way the script removes the variable from its environment, hands the token only to the enrolment (as `DF_ENROLL_TOKEN`, never on a command line), and never prints it.

With a variable you can keep one script in the RMM's library and change the token without editing it. With an embedded-only RMM (Automate, Intune), a copy of the script is the token; its uses and expiry bound what a leaked copy can do.

## What the script does

It is the install command's logic for that OS (see [Install from the console](agent.md#install-from-the-console)), wrapped for unattended runs:

- It first looks at the host: a host that is already enrolled prints `already enrolled in <dir>` and exits 0, without downloading anything, because RMMs re-run scripts. On Windows an enrolled host whose service is stopped has it started instead (`already enrolled; service started`).
- Otherwise it downloads the agent binary for the host, checks its pinned SHA-256, enrols from a staged copy and only then installs the binary and its supervisor: the `DeceptionfieldAgent` service on Windows, systemd on Linux, launchd on macOS.
- A Windows host enrolled by the Phase 2B install command, whose agent runs from the scheduled task, is moved to the service without enrolling again (no token use, same sensor); see [The Windows service](agent.md#the-windows-service). If that move registered the service but could not delete the task, a re-run finishes it.
- **32-bit PowerShell.** Some RMM agents start the 32-bit PowerShell on 64-bit Windows. The script then runs itself again in the 64-bit PowerShell through `%WINDIR%\sysnative`, from its file (`-File`), so the token stays off that command line, and exits with its exit code. Without a script file (the script piped to PowerShell) there is nothing to run again: it prints one line and exits 1.

Run it as SYSTEM (Windows) or root (macOS, Linux). On Linux and macOS a re-run on an enrolled host does not start a stopped systemd or launchd unit (Windows starts a stopped service); start it yourself.

## Exit codes and output

- Exit 0: installed, or already enrolled.
- Anything else failed. The output goes to stdout only (stderr is folded in), and the last line starts `deceptionfield-agent install: ` with the reason. For an exhausted, expired or revoked token the last line is:
  - Windows: `deceptionfield-agent install: Enrolment failed (exit 1).`
  - Linux and macOS: `deceptionfield-agent install: enrolment failed; the existing install, if any, is unchanged`

  The agent's own `rejected` reason is on an earlier line.
- The token is never in the output.

## Per-RMM steps

The console shows these same steps with the script. None was checked in the product (see above).

### NinjaOne (Windows, macOS, Linux)

1. Administration > Library > Automation: add a new script, language PowerShell (Windows) or ShellScript (macOS, Linux), the matching operating system, and paste the script.
2. Add a script variable named `dfEnrollToken` (secure, if your tenant offers it) and set it to the token when you run the script. NinjaOne passes it to the script as the environment variable `dfEnrollToken`.
3. If the variable is empty or unset, the embedded token is used.
4. Run as System, from a device, a policy or a scheduled task.

Unchecked: that script variables reach the script as environment variables under exactly that name, and that a secure variable option exists in every tenant.

### Datto RMM (Windows, macOS, Linux)

1. Automation > Components: create a component, category Applications, script type PowerShell (Windows) or Unix (Bash) (macOS, Linux), and paste the script.
2. In the site's Settings > Variables, add `DF_ENROLL_TOKEN` (masked) holding the token. Datto passes site variables to components as environment variables.
3. If the variable is empty or unset, the embedded token is used.
4. Run the component as a quick job or a job on the site's devices.

Unchecked: the menu path, and that a masked site variable reaches components unmasked as an environment variable.

### Kaseya VSA (Windows, macOS, Linux)

1. Upload the script to Managed Files, then write an agent procedure that copies it to the agent and runs it as System, with `powershell -NoProfile -ExecutionPolicy Bypass -File` (Windows) or `bash` (macOS, Linux).
2. Hold the token in a managed variable and pass it to the script as the environment variable `DF_ENROLL_TOKEN`. Do not pass it as a script argument: command lines are visible to other processes.
3. If the variable is empty or unset, the embedded token is used.

Unchecked: how an agent procedure sets an environment variable for the process it starts. If your procedure cannot, leave the variable unset and rely on the embedded token.

### ConnectWise Automate (Windows)

1. Create a script with a Write File Text step that writes the script to `%windir%\Temp\deceptionfield-automate-windows.ps1`.
2. Add a Shell step that runs `powershell -NoProfile -ExecutionPolicy Bypass -File %windir%\Temp\deceptionfield-automate-windows.ps1`, then a File Delete step for the file.
3. The token is embedded (Automate has no secure per-script variable).
4. Run it as SYSTEM on the devices or groups to protect.

Unchecked: the step names, and whether the Shell step runs the 32-bit PowerShell (the script handles that, since it runs from a file).

### N-able N-central (Windows)

1. Configuration > Scheduled Tasks > Script/Software Repository: add the script as a PowerShell script.
2. Hold the token in a custom property and pass it to the script as the environment variable `DF_ENROLL_TOKEN`. Do not pass it as a script argument.
3. If the variable is empty or unset, the embedded token is used.
4. Run it as an Automation Manager or scripting task as LocalSystem.

Unchecked: how a custom property becomes an environment variable of the script. If it cannot, rely on the embedded token.

### Microsoft Intune (Windows, macOS)

Windows:
1. Devices > Scripts and remediations > Platform scripts: add a Windows 10 and later script and upload the file.
2. Run this script using the logged on credentials: No. Enforce script signature check: No. Run script in 64 bit PowerShell Host: Yes.
3. The token is embedded (Intune has no secure script variables).
4. Assign it to the device groups to protect.

macOS:
1. Devices > macOS > Shell scripts: add a script and upload the file.
2. Run script as signed-in user: No. Set a retry count for failures if you want one.
3. The token is embedded.
4. Assign it to the device groups to protect.

Unchecked: the menu paths and option names in the current Intune admin center.

## Limits

- The script needs the manager's agent binaries and `SHA256SUMS` (see [Install from the console](agent.md#install-from-the-console)). Without them the API answers 422 and issues no token.
- The RMM products were never run. Neither were macOS scripts (there is no Mac to test on; they are linted only), a real 32-bit RMM host (the 32-bit relaunch was tested with the 32-bit PowerShell from `SysWOW64` on 64-bit Windows), nor, locally, the Windows service paths, which need an administrator and first run in CI.
- Nothing calls an RMM's API; you add the script to the RMM yourself. The scripts are not signed.

## Lint the scripts yourself

`uv run python -m deceptionfield.agentkit --samples DIR` writes all 13 RMM scripts and the three install commands' scripts (16 files) with placeholder values. CI runs `shellcheck -s bash` over the `.sh` files and PSScriptAnalyzer over the `.ps1` files.
