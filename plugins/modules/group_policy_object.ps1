#!powershell

# Copyright (c) 2026 Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

#AnsibleRequires -CSharpUtil Ansible.Basic
#AnsibleRequires -PowerShell ..module_utils._GroupPolicy

function Get-TrusteeSid {
    param($Entry, $Server)

    $name = $Entry.name
    if ($Entry.type -eq 'computer' -and -not $name.EndsWith('$') -and $name -notmatch '^S-1-') {
        $name += '$'
    }
    if (-not $Server -or $name -match '^S-1-') {
        return [Ansible.Basic.AnsibleModule]::ParseSid($name).Value
    }

    # Resolve domain accounts on the same controller that processes the GPO.
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $context = [System.DirectoryServices.AccountManagement.PrincipalContext]::new('Domain', $Server)
    $principal = $null
    try {
        $principal = [System.DirectoryServices.AccountManagement.Principal]::FindByIdentity($context, $name)
        if ($principal) { return $principal.Sid.Value }

        # Well-known trustees such as Authenticated Users have no domain account.
        $sid = [Ansible.Basic.AnsibleModule]::ParseSid($name)
        if ($sid.IsAccountSid()) { throw "Cannot find '$name' on '$Server'." }
        $sid.Value
    }
    finally {
        if ($principal) { $principal.Dispose() }
        $context.Dispose()
    }
}

$spec = @{
    options = @{
        name = @{ type = 'str' }
        guid = @{ type = 'str' }
        state = @{ type = 'str'; default = 'present'; choices = @('present', 'absent') }
        description = @{ type = 'str' }
        status = @{ type = 'str'; choices = @('all_enabled', 'all_disabled', 'user_disabled', 'computer_disabled') }
        registry_values = @{
            type = 'list'
            elements = 'dict'
            required_if = @(, @('state', 'present', @('type', 'value')))
            options = @{
                key = @{ type = 'str'; required = $true; no_log = $false }
                value_name = @{ type = 'str'; required = $true }
                type = @{ type = 'str'; choices = @('string', 'expandstring', 'dword', 'qword', 'binary', 'multistring') }
                value = @{ type = 'raw' }
                state = @{ type = 'str'; default = 'present'; choices = @('present', 'absent') }
            }
        }
        permissions = @{ type = 'list'; elements = 'dict'
            options = @{
                name = @{ type = 'str'; required = $true }
                type = @{ type = 'str'; required = $true; choices = @('user', 'group', 'computer') }
                level = @{ type = 'str'; required = $true; choices = @('read', 'apply', 'edit', 'edit_delete_modify_security', 'none') }
            }
        }
        domain_server = @{ type = 'str' }
    }
    required_one_of = @(, @('name', 'guid'))
    supports_check_mode = $true
}

$module = [Ansible.Basic.AnsibleModule]::Create($args, $spec)
$p = $module.Params
$module.Result.changed = $false
$ErrorActionPreference = 'Stop'

$identity = if ($p.guid) { $p.guid } else { $p.name }
$operation = 'look up'
try {
    $connection = Initialize-GroupPolicy $p.domain_server
    if (-not $p.name -and -not $p.guid) { throw 'Specify a nonempty name or GUID.' }
    if ($p.guid -and $p.name -and $p.state -eq 'absent') { throw 'Specify only one identifier for deletion.' }
    if ($p.state -eq 'absent' -and ($null -ne $p.description -or $p.status -or $p.registry_values -or $p.permissions)) {
        throw 'Do not specify settings or permissions when deleting a GPO.'
    }
    $policy = Get-AnsiblePolicy $connection $p.name $p.guid
    $operation = 'validate settings for'
    $before = @{}
    $after = @{}
    if ($policy) {
        $before = Get-PolicyProperty $policy
        $module.Result.guid = $policy.Id.ToString()
    }
    elseif ($module.CheckMode -and $p.state -eq 'present' -and -not $p.guid) {
        $module.Result.guid = [guid]::Empty.Guid
    }
    $module.Diff.before = $before
    $module.Diff.after = $after
    if ($p.state -eq 'absent') {
        if ($policy) {
            if (-not $module.CheckMode) {
                $operation = 'delete'
                Remove-GPO @connection -Guid $policy.Id -Confirm:$false
            }
            $module.Result.changed = $true
        }
        $module.ExitJson()
    }

    if ($p.guid -and -not $policy) { throw 'Cannot create a GPO with a specified GUID.' }
    if ($policy -and $p.name -and $p.name -ne $before.name -and (Get-AnsiblePolicy $connection $p.name)) {
        throw "Another GPO already has the name '$($p.name)'."
    }
    $statuses = @{
        all_enabled = 'AllSettingsEnabled'
        all_disabled = 'AllSettingsDisabled'
        computer_disabled = 'ComputerSettingsDisabled'
        user_disabled = 'UserSettingsDisabled'
    }
    $after.name = if ($p.name -and $p.name -ne $before.name) { $p.name } else { $before.name }
    $after.description = if ($null -ne $p.description) { $p.description } else { [string]$before.description }
    $after.status = if ($p.status) { $p.status } elseif ($policy) { $before.status } else { 'all_enabled' }

    $types = @{
        string = [string]
        expandstring = [string]
        dword = [int]
        qword = [long]
        binary = [byte[]]
        multistring = [string[]]
    }
    $seen = @{}
    if ($p.registry_values) {
        $before.registry_values = [System.Collections.Generic.List[hashtable]]::new()
        $after.registry_values = [System.Collections.Generic.List[hashtable]]::new()
    }
    $registryChanges = @(
        foreach ($entry in $p.registry_values) {
            $id = "$($entry.key)\$($entry.value_name)"
            $key = "$($entry.key)`0$($entry.value_name)"
            if ($entry.key -notmatch '^HK(LM|CU)\\[^\\]' -or -not $entry.value_name -or $seen.ContainsKey($key)) {
                throw "Invalid or duplicate registry value '$id'."
            }
            $seen[$key] = $true
            $current = if ($policy) { Get-PolicyValue $connection $policy.Id $entry }
            $argsForValue = @{ Key = $entry.key; ValueName = $entry.value_name }
            $desired = @{ key = $entry.key; value_name = $entry.value_name; state = $entry.state }
            if ($entry.state -eq 'present') {
                $value = $entry.value
                $valid = switch ($entry.type) {
                    'string' { $value -is [string] }
                    'expandstring' { $value -is [string] }
                    'dword' {
                        ($value -is [int] -or $value -is [long]) -and
                        $value -ge [int]::MinValue -and $value -le [int]::MaxValue
                    }
                    'qword' { $value -is [int] -or $value -is [long] }
                    'binary' {
                        $value -is [System.Collections.IList] -and -not @($value | Where-Object {
                            ($_ -isnot [int] -and $_ -isnot [long]) -or $_ -lt 0 -or $_ -gt 255
                            }).Count
                    }
                    'multistring' {
                        $value -is [System.Collections.IList] -and -not @($value | Where-Object { $_ -isnot [string] }).Count
                    }
                }
                if (-not $valid) { throw "Invalid $($entry.type) data for '$id'." }
                $data = $value -as $types[$entry.type]
                $argsForValue.Type = $entry.type
                $argsForValue.Value = $data
                $desired.type = $entry.type
                $desired.value = $data
                if ($current -and $current.type -eq $entry.type -and $current.policy_state -eq 'set' -and
                    [System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($current.value, $data)) {
                    continue
                }
            }
            elseif ($null -ne $entry.value -or $entry.type) {
                throw "Do not specify type or value when removing '$id'."
            }
            elseif (-not $current) { continue }
            $previous = @{ key = $entry.key; value_name = $entry.value_name; state = 'absent' }
            if ($current) {
                $previous.state = 'present'
                $previous.type = $current.type
                $previous.value = $current.value
                if ($current.policy_state -ne 'set') { $previous.policy_state = $current.policy_state }
            }
            $before.registry_values.Add($previous)
            $after.registry_values.Add($desired)
            $argsForValue
        }
    )

    $levels = @{
        read = 'GpoRead'
        apply = 'GpoApply'
        edit = 'GpoEdit'
        edit_delete_modify_security = 'GpoEditDeleteModifySecurity'
        none = 'None'
    }
    $seen = @{}
    $permissions = if ($policy -and $p.permissions) { Get-PolicyPermission $connection $policy.Id }
    if ($p.permissions) {
        $before.permissions = [System.Collections.Generic.List[hashtable]]::new()
        $after.permissions = [System.Collections.Generic.List[hashtable]]::new()
    }
    $permissionChanges = @(
        foreach ($entry in $p.permissions) {
            $sid = Get-TrusteeSid $entry $p.domain_server
            if ($seen.ContainsKey($sid)) { throw "Duplicate permission for '$($entry.name)'." }
            $seen[$sid] = $true
            $current = @($permissions | Where-Object { $_.sid -eq $sid })
            if ($current | Where-Object { $_.denied }) {
                throw "Cannot replace denied permissions for '$($entry.name)'."
            }
            if ($current.Count -gt 1 -or ($current.Count -and ($current[0].inherited -or $current[0].level -eq 'custom'))) {
                throw "Cannot replace inherited or custom permissions for '$($entry.name)'."
            }
            $old = if ($current.Count) { $current[0].level } else { 'none' }
            if ($policy -and $old -eq $entry.level) { continue }
            $before.permissions.Add(@{ name = $entry.name; type = $entry.type; level = $old })
            $after.permissions.Add(@{ name = $entry.name; type = $entry.type; level = $entry.level })
            @{
                TargetName = $entry.name
                TargetType = $entry.type
                PermissionLevel = $levels[$entry.level]
            }
        }
    )

    $rename = $policy -and $before.name -ne $after.name
    $describe = [string]$before.description -cne $after.description
    $setStatus = $p.status -and $before.status -ne $after.status
    $hasChanges = $registryChanges.Count -gt 0 -or $permissionChanges.Count -gt 0
    $module.Result.changed = -not $policy -or $rename -or $describe -or $setStatus -or $hasChanges
    if (-not $module.CheckMode -and $module.Result.changed) {
        if (-not $policy) {
            $operation = 'create'
            $policy = New-GPO @connection -Name $p.name
            $module.Result.guid = $policy.Id.ToString()
        }
        if ($rename) {
            $operation = 'rename'
            $policy = Rename-GPO @connection -Guid $policy.Id -TargetName $p.name
        }
        $operation = 'update properties of'
        if ($describe) { $policy.Description = $after.description }
        if ($setStatus) { $policy.GpoStatus = $statuses[$p.status] }
        $operation = 'update registry values for'
        foreach ($change in $registryChanges) {
            if ($change.ContainsKey('Type')) {
                Set-GPRegistryValue @connection -Guid $policy.Id @change | Out-Null
            }
            else {
                Remove-GPRegistryValue @connection -Guid $policy.Id @change -Confirm:$false | Out-Null
            }
        }
        $operation = 'update permissions for'
        foreach ($change in $permissionChanges) {
            Set-GPPermission @connection -Guid $policy.Id @change -Replace -Confirm:$false | Out-Null
        }
    }
}
catch {
    $module.FailJson("Failed to $operation GPO '$identity': $_", $_)
}

$module.ExitJson()
