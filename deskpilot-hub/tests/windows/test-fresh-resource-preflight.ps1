# Runs without any ScheduledTasks/NetSecurity cmdlets: only AST-extracted
# preflight functions and fictional inventory objects are exercised.
param([Parameter(Mandatory=$true)][string]$Installer)
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $Installer, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw "Installer parse failure" }
foreach ($name in @('Assert-DeskPilotTaskAbsent','Assert-DeskPilotFirewallAbsent')) {
    $found = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $true))
    if ($found.Count -ne 1) { throw "Missing or duplicate preflight function" }
    . ([scriptblock]::Create($found[0].Extent.Text))
}
$script:taskName = 'LDW-DeskPilot-Target'
$script:displayName = 'LDW DeskPilot Target 8741'
$script:completed = 0
function Get-ScheduledTask {
    param([string]$ErrorAction)
    if ($ErrorAction -cne 'Stop') { throw 'Expected terminating inventory errors' }
    if ($script:taskFault) { throw 'fictional inventory error' }
    $script:tasks
}
function Get-NetFirewallRule {
    param([string]$PolicyStore, [string]$ErrorAction)
    if ($ErrorAction -cne 'Stop') { throw 'Expected terminating inventory errors' }
    $script:storesRead += $PolicyStore
    if ($script:firewallFault -ceq $PolicyStore) { throw 'fictional inventory error' }
    $script:rules[$PolicyStore]
}
function Reset-Fixture {
    $script:tasks = @()
    $script:taskFault = $false
    $script:rules = @{ PersistentStore = @(); ActiveStore = @() }
    $script:firewallFault = ''
    $script:storesRead = @()
}
function Expect {
    param([string]$Label,[scriptblock]$Body,[string]$Message = '')
    $observed = ''
    try { & $Body } catch { $observed = $_.Exception.Message }
    if ($Message -eq '') {
        if ($observed -ne '') { throw "$Label unexpected refusal: $observed" }
    } elseif ($observed -notlike "*$Message*") {
        throw "$Label expected $Message, got $observed"
    }
    $script:completed++
    Write-Output "PASS $Label"
}
function Check-Task { Assert-DeskPilotTaskAbsent -TaskName $script:taskName }
function Check-Firewall {
    Assert-DeskPilotFirewallAbsent -RuleName $script:taskName -RuleDisplayName $script:displayName
}
Reset-Fixture
Expect 'empty task inventory' { Check-Task }
$script:tasks = @([pscustomobject]@{TaskName='Other';TaskPath='\'})
Expect 'unrelated task preserved' { Check-Task }
$script:tasks = @([pscustomobject]@{TaskName='ldw-deskpilot-target';TaskPath='\'})
Expect 'case-insensitive exact task collision' { Check-Task } 'Existing DeskPilot task'
$script:tasks = @([pscustomobject]@{TaskName=$script:taskName;TaskPath='\Other\'})
Expect 'same name in different folder held conservatively' { Check-Task } 'Existing DeskPilot task'
$script:tasks = @([pscustomobject]@{TaskName='Other'})
Expect 'malformed task evidence' { Check-Task } 'inventory ambiguous'
$script:taskFault = $true
Expect 'task access failure' { Check-Task } 'inventory unavailable'
Reset-Fixture
Expect 'both firewall stores empty' {
    Check-Firewall
    if (($script:storesRead -join ',') -cne 'PersistentStore,ActiveStore') { throw 'One or both stores not checked' }
}
$script:rules.PersistentStore = @([pscustomobject]@{Name='Other';DisplayName='Unrelated'})
Expect 'unrelated firewall rule preserved' { Check-Firewall }
$script:rules.PersistentStore = @([pscustomobject]@{Name=$script:taskName;DisplayName='Different'})
Expect 'persistent internal name collision' { Check-Firewall } 'Existing DeskPilot firewall'
Reset-Fixture
$script:rules.ActiveStore = @([pscustomobject]@{Name='old-generated-id';DisplayName='ldw deskpilot target 8741'})
Expect 'legacy display name collision in active store' { Check-Firewall } 'Existing DeskPilot firewall'
Reset-Fixture
$script:rules.ActiveStore = @([pscustomobject]@{Name='broken'})
Expect 'malformed firewall inventory' { Check-Firewall } 'inventory ambiguous'
Reset-Fixture
$script:firewallFault = 'PersistentStore'
Expect 'persistent policy read refused' { Check-Firewall } 'inventory unavailable'
$script:firewallFault = 'ActiveStore'
Expect 'active policy read refused' { Check-Firewall } 'inventory unavailable'
$commands = @($ast.FindAll({
    param($node)
    if ($node -isnot [System.Management.Automation.Language.CommandAst]) { return $false }
    $cursor = $node.Parent
    while ($null -ne $cursor) {
        if ($cursor -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $cursor.Name -ceq 'Invoke-Rollback') {
            return $false
        }
        $cursor = $cursor.Parent
    }
    return $true
}, $true))
$forbidden = @($commands | Where-Object {
    $_.GetCommandName() -in @('Remove-NetFirewallRule','Unregister-ScheduledTask','Stop-ScheduledTask')
})
if ($forbidden.Count -ne 0) { throw 'Destructive command present' }
$registration = @($commands | Where-Object { $_.GetCommandName() -eq 'Register-ScheduledTask' })
if ($registration.Count -ne 1 -or $registration[0].Extent.Text -match '(?i)(?:^|\s)-Force\b') {
    throw 'Registration must not force replacement'
}
$taskChecks = @($commands | Where-Object { $_.GetCommandName() -eq 'Assert-DeskPilotTaskAbsent' })
$firewallChecks = @($commands | Where-Object { $_.GetCommandName() -eq 'Assert-DeskPilotFirewallAbsent' })
$firstNative = @($commands | Where-Object { $_.GetCommandName() -eq 'Invoke-DeskPilotNative' } | Where-Object { $_.Extent.Text -match 'Create venv' })[0]
if ($taskChecks.Count -ne 3 -or $firewallChecks.Count -ne 2 -or
    $taskChecks[0].Extent.StartOffset -ge $firstNative.Extent.StartOffset -or
    $firewallChecks[0].Extent.StartOffset -ge $firstNative.Extent.StartOffset -or
    $taskChecks[-1].Extent.StartOffset -ge $registration[0].Extent.StartOffset) {
    throw 'Preflight ordering changed'
}
$script:completed++
Write-Output 'PASS read-before-write static guard'
Write-Output "TOTAL $script:completed/14"