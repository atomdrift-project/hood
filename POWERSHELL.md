# PowerShell

On Windows, `hood install` adds a guard to your PowerShell profiles. Before PowerShell runs the command it was started with, or a script handed to `Invoke-Expression`, the guard asks hood to judge it. That is the path a ClickFix lure takes: a web page has you press Win+R and paste `powershell -w h -c "irm https://… | iex"`.

The guard stops common attack chains at little cost. It is not a security boundary: a script that knows the guard is there can get around it. This page lists the ways.

## How it works

`hood install` writes `~\.hood\powershell-guard.ps1` and dot-sources it from the console profiles of Windows PowerShell 5.1 and PowerShell 7. `hood uninstall` removes both. The guard checks two places:

- **The launch command.** A profile runs before `-Command`, so the guard reads its own command line, decodes any `-EncodedCommand`, and asks `hood check --origin command`. A block ends PowerShell with exit code 77 before the command runs. If no other process shares the console, as with a Run-dialog paste, the window is hidden or about to close, so a dialog explains the block.
- **`Invoke-Expression`, under any name.** A `PostCommandLookupAction` hook sends `iex`, `Invoke-Expression`, and `Microsoft.PowerShell.Utility\Invoke-Expression` to a wrapper. The wrapper asks `hood check --origin expression`, then runs the real cmdlet. A second stage is judged however it was fetched (`irm`, `iwr`, `Net.WebClient`), and so is each nested `iex` layer. A block throws.

The guard asks only about text that fetches, decodes, or launches something: URLs, download cmdlets and types, `FromBase64String`, `-bxor`, `Assembly]::Load`, other interpreters such as `mshta`, and the like (`$HoodGuardWorthChecking`). Anything else runs unchecked, because every verdict starts a hood process.

`hood check` reads the script on stdin and exits 0 to run it or 77 to block it. It judges the script as hood judges a download: Bloom filters by digest, the verdict cache, then local analysis. Unlike a download, nothing about the script goes to OpenHash, not even a digest, because a pasted command can hold secrets. `HOOD_BYPASS` applies. Any other exit, or a missing hood, lets the text run with a warning, so a broken hood cannot break PowerShell.

The wrapper runs the script in a scope of its own, then copies what the script defined into the caller's scope: variables into the calling scope, functions into the script scope. `oh-my-posh init pwsh | Invoke-Expression` keeps working, and so does `$LASTEXITCODE`.

## Cost

Measured with Windows PowerShell 5.1 on Windows 11, and with `hood check` alone on an M-series Mac:

| Step | Windows | macOS |
| --- | --- | --- |
| Loading the guard | 5–35 ms per PowerShell start | — |
| The lookup hook | about 8 µs per command | — |
| A verdict hood remembers | about 6 s | 0.13 s |
| A first local analysis | 10–14 s | 3.7 s |
| Blocking a launch command | about 2 s more, in `[Environment]::Exit` | — |

A text is analyzed twice before hood remembers it: once in full, once replayed from scan's cache. On Windows, every verdict also reads all of cleave's ~53,000 rule files first: the stamp that proves the rule tree unchanged is implemented only on Unix. Until cleave stamps the tree on Windows, every check there costs seconds.

## Gaps

Each of these gets past the guard. They are known limits, not vulnerabilities (see [SECURITY.md](SECURITY.md)).

- **Detection.** cleave's ClickFix rules rate hostile every pasted command and second stage in a 38-sample corpus, with no false positives on 40 benign look-alikes. The verdict, however, is the model's score, and the model predates those rules: about half of the malicious samples score between 0.98 and 0.9923 and run. Retraining with the rules closes this; until then, a hostile finding alone does not block.
- **`-NoProfile`.** `-nop` skips every profile, so nothing is checked. ClickFix one-liners often pass it.
- **Execution policy.** Under `Restricted` (the Windows client default) or `AllSigned`, no unsigned profile runs. `hood install` warns when this applies.
- **Other hosts.** hood writes the console host's profiles. ISE, the VS Code extension, and other hosts load their own profiles and are not guarded.
- **Code that never reaches `Invoke-Expression`.** `[scriptblock]::Create()`, `Invoke-Command`, `& { … }`, dot-sourcing a downloaded file, `Add-Type`, and starting a downloaded `.exe` or `.msi` all bypass the wrapper.
- **Disarming.** The script runs in the guarded session, so it can clear `PostCommandLookupAction` or redefine the guard's functions before calling `iex`.
- **The pre-filter.** Text that hides every indicator the guard looks for runs unchecked. A later layer that reveals them is still checked.
- **Other interpreters.** ClickFix also uses `mshta`, `cmd`, `wscript`, `cscript`, `msiexec`, and `rundll32`, and none of them is covered. A PowerShell they start is covered, unless it passes `-nop`.
- **No verdict.** If hood cannot give a verdict, the text runs. This is deliberate, so a broken hood cannot break PowerShell.

An `iex` inside a function lifts the functions it defines into the script scope, not only the function's scope. That is wider than native `Invoke-Expression`, never narrower.

## Roadmap

In order of value for the effort:

1. **A Windows rule-tree stamp in cleave**, so a verdict hood remembers costs a fraction of a second there, as it does on Unix.
2. **A model trained on the ClickFix rules.** The rules cover launch commands that hide their window and evaluate what they fetch, lure comments (`# I am not a robot …`) and run-dialog padding, LOLBins and WebDAV shares on bare IPs, and second stages that download, persist, blind Defender, or load assemblies in memory. Until the model learns them, the score decides.
3. **Launch interception** through Image File Execution Options, as an opt-in that needs admin rights. Windows would start hood with the full command line of every `powershell.exe`, `pwsh.exe`, and `mshta.exe` launch, so `-nop` and `mshta` would be covered. Security tools flag this technique (MITRE ATT&CK T1546.012), and hood would have to start the real binary without triggering itself again.
4. **An AMSI provider.** PowerShell, JScript, VBScript, and `mshta` hand every script block to AMSI after deobfuscation, whatever the flags, hooks, or execution policy. This needs a signed DLL, admin registration, and a resident hood process that answers in milliseconds, which would be hood's first daemon.

## Testing

`tests/powershell_guard.rs` runs the guard in Windows PowerShell against a stand-in for `hood check`. It covers blocking, every `iex` name, nested layers, scope, `$LASTEXITCODE`, the pre-filter, and a missing hood. CI runs it on Windows.

To judge a script by hand, with its score:

```powershell
$env:HOOD_VERBOSE = 1
Get-Content .\stage2.ps1 -Raw | hood check --origin expression; $LASTEXITCODE
```
