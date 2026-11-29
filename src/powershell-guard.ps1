# hood's PowerShell guard. `hood install` writes this file and dot-sources it
# from your PowerShell profiles; `hood uninstall` removes both. It asks hood to
# judge the command PowerShell was started with, before it runs, and every
# script handed to Invoke-Expression. What it covers, and what it cannot:
# https://github.com/atomdrift-project/hood/blob/main/POWERSHELL.md
#
# `hood install` puts the line defining $global:HoodGuardExe above this one.

# Text worth a verdict: it fetches, decodes, or launches. Anything else runs
# unchecked, since each verdict starts hood.
$global:HoodGuardWorthChecking = '(?i)https?://|\\\\[\w.-]+\\|\b(iwr|irm|iex|saps|curl|wget)\b|' +
    'invoke-(webrequest|restmethod|expression|command)|webclient|download(string|file|data)|' +
    'bitstransfer|net\.http|xmlhttp|frombase64string|-bxor|\[char\]|gzipstream|deflatestream|' +
    'assembly\]::load|add-type|scriptblock\]::create|start-process|' +
    '\b(mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|wscript|cscript|powershell|pwsh)\b'

# Ask hood whether $Text may run. A verdict hood cannot give leaves the text
# running: a missing or broken hood must not stop PowerShell.
function global:HoodGuardAllows([string]$Text, [string]$Origin) {
    $exitCode = $global:LASTEXITCODE
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    try {
        $null = $Text | & $global:HoodGuardExe check --origin $Origin
        $verdict = $global:LASTEXITCODE
    } catch {
        $verdict = $_
    } finally {
        $global:LASTEXITCODE = $exitCode
    }
    if ($verdict -eq 0) { return $true }
    if ($verdict -eq 77) { return $false }
    [Console]::Error.WriteLine("hood: no verdict ($verdict); running unchecked")
    $true
}

# Say so where a user will see it. A console no other process shares, as a
# Run-dialog paste gets, is hidden or closes as PowerShell exits, so a dialog
# says it instead; a terminal that started PowerShell keeps the message.
function global:HoodGuardBlocked([string]$Message) {
    [Console]::Error.WriteLine("hood: $Message")
    if (-not [Environment]::UserInteractive) { return }
    try {
        Add-Type -Namespace HoodGuard -Name Console -MemberDefinition (
            '[DllImport("kernel32.dll")] public static extern uint GetConsoleProcessList(uint[] ids, uint count);')
        if ([HoodGuard.Console]::GetConsoleProcessList([uint32[]]::new(2), 2) -le 1) {
            $null = (New-Object -ComObject WScript.Shell).Popup($Message, 60, 'Atomdrift Hood', 0x30)
        }
    } catch { }
}

# 1. The command PowerShell was started with. A Run-dialog paste arrives here
# before it runs: the profile runs first, unless -NoProfile skips it.
& {
    $argv = [Environment]::GetCommandLineArgs()
    if ($argv.Count -lt 2) { return }
    # The arguments decide whether to ask: the executable's own path always
    # names PowerShell. hood judges the command line as written, quotes and
    # all, as the rules expect a pasted command to look.
    $arguments = $argv[1..($argv.Count - 1)] -join ' '
    $command = [Environment]::CommandLine
    for ($i = 1; $i -lt $argv.Count - 1; $i++) {
        $name = $argv[$i] -replace '^[-/]', ''
        if ($argv[$i] -match '^[-/]' -and $name.Length -gt 0 -and
            ($name -eq 'ec' -or 'encodedcommand'.StartsWith($name.ToLowerInvariant()))) {
            try {
                $decoded = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($argv[$i + 1]))
                $arguments += "`n$decoded"
                $command += "`n$decoded"
            } catch { }
        }
    }
    if ($arguments -match $global:HoodGuardWorthChecking -and
        -not (HoodGuardAllows $command 'command')) {
        HoodGuardBlocked ('hood blocked the command this PowerShell was started with. ' +
            'If a web page told you to paste it, it is an attack.')
        # `exit` would leave only this profile, and the command would run.
        [Environment]::Exit(77)
    }
}

# 2. Invoke-Expression, however it is spelled: `iex`, `Invoke-Expression`, or
# module-qualified. Each lookup of the cmdlet runs $HoodGuardIex instead, which
# calls the real cmdlet through its CommandInfo, so this hook does not see that
# call and every nested layer is still checked.
$global:HoodGuardRealIex = $ExecutionContext.InvokeCommand.GetCommand(
    'Microsoft.PowerShell.Utility\Invoke-Expression', 'Cmdlet')

# A replacement runs in a scope of its own, so what the script defines is
# lifted into the caller's afterwards: variables one scope up, functions into
# the script scope, which a profile or a pasted command shares with its caller.
$global:HoodGuardIex = {
    $hoodTexts = if ($args.Count) { @([string]$args[-1]) } else { @($input) }
    foreach ($hoodText in $hoodTexts) {
        if ("$hoodText" -match $global:HoodGuardWorthChecking -and
            -not (HoodGuardAllows "$hoodText" 'expression')) {
            HoodGuardBlocked 'hood blocked a script passed to Invoke-Expression.'
            throw 'hood blocked a script passed to Invoke-Expression'
        }
    }
    $hoodFunctions = @{}
    foreach ($hoodF in Get-ChildItem function:) { $hoodFunctions[$hoodF.Name] = $hoodF.Definition }
    $hoodVariables = @{}
    foreach ($hoodV in Get-Variable -Scope 0) { $hoodVariables[$hoodV.Name] = $true }
    if ($args.Count) { & $global:HoodGuardRealIex @args } else { $hoodTexts | & $global:HoodGuardRealIex }
    foreach ($hoodV in Get-Variable -Scope 0) {
        if (-not $hoodVariables.ContainsKey($hoodV.Name) -and $hoodV.Name -notlike 'hood*') {
            Set-Variable -Name $hoodV.Name -Value $hoodV.Value -Scope 1
        }
    }
    foreach ($hoodF in Get-ChildItem function:) {
        if ($hoodFunctions[$hoodF.Name] -ne $hoodF.Definition) {
            Set-Item -LiteralPath "function:script:$($hoodF.Name)" -Value $hoodF.ScriptBlock
        }
    }
}

$ExecutionContext.InvokeCommand.PostCommandLookupAction = {
    param($name, $e)
    $command = $e.Command
    if ($command -is [Management.Automation.AliasInfo]) { $command = $command.ResolvedCommand }
    if ($command -and $command.Name -eq 'Invoke-Expression' -and $command.CommandType -eq 'Cmdlet') {
        $e.CommandScriptBlock = $global:HoodGuardIex
    }
}
