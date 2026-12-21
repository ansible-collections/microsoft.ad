# Copyright (c) 2026 Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)


<#
.SYNOPSIS
Load GroupPolicy and prepare the domain controller parameters.
#>
function Initialize-GroupPolicy {
    param($Server)

    $params = @{ Name = 'GroupPolicy'; ErrorAction = 'Stop'; Global = $true }
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $params.SkipEditionCheck = $true
    }
    Import-Module @params
    $connection = @{ ErrorAction = 'Stop' }
    if ($Server) {
        $connection.Server = $Server
    }
    $connection
}

<#
.SYNOPSIS
Find a GPO by name or GUID, or list all policies.
#>
function Get-PolicyObject {
    param($Connection, $Name, $Guid)

    if ($Name -eq '' -or $Guid -eq '') {
        throw 'A policy identifier cannot be empty.'
    }
    if ($Guid) {
        try {
            Get-GPO @Connection -Guid ([guid]$Guid)
        }
        catch {
            if ($_.FullyQualifiedErrorId -ne 'GpoWithIdNotFound,Microsoft.GroupPolicy.Commands.GetGpoCommand') { throw }
        }
    }
    elseif ($Name) {
        try {
            Get-GPO @Connection -Name $Name
        }
        catch {
            if ($_.FullyQualifiedErrorId -ne 'GpoWithNameNotFound,Microsoft.GroupPolicy.Commands.GetGpoCommand') { throw }
        }
    }
    else {
        Get-GPO @Connection -All
    }
}

<#
.SYNOPSIS
Resolve the backup directory against the current PowerShell location.
#>
function Resolve-PolicyBackupPath {
    param($Path)

    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    }
    catch [System.Management.Automation.ItemNotFoundException] {
        throw "Backup directory '$Path' does not exist."
    }
    if ($item -isnot [System.IO.DirectoryInfo]) { throw "Backup path '$Path' must be a file system directory." }
    $item.FullName
}

<#
.SYNOPSIS
Read backup metadata without contacting the original domain.
#>
function Get-PolicyBackup {
    param($Path, $BackupId, $Name, $Guid, [switch]$RequireMatch)

    if ($Name -eq '' -or $Guid -eq '' -or $BackupId -eq '') {
        throw 'A backup filter cannot be empty.'
    }
    if ($Guid) { $Guid = [guid]$Guid }
    if ($null -ne $BackupId) { $BackupId = [guid]$BackupId }
    $directory = [Microsoft.GroupPolicy.BackupDirectory]::new($Path, 'Gpo')
    if ($BackupId -and $RequireMatch) {
        $backups = $directory.GetGpoBackup($BackupId)
    }
    else {
        $criteria = [Microsoft.GroupPolicy.GPSearchCriteria]::new()
        $backups = $directory.SearchGpoBackups($criteria)
    }
    foreach ($backup in $backups) {
        if ($BackupId -and $backup.Id -ne $BackupId) { continue }
        if ($Guid -and $backup.GpoId -ne $Guid) { continue }
        if ($Name -and $backup.DisplayName -ne $Name) { continue }
        @{
            backup_id = $backup.Id.ToString()
            guid = $backup.GpoId.ToString()
            name = $backup.DisplayName
            domain_name = $backup.DomainName
            creation_time = $backup.CreationTime.ToUniversalTime().ToString('o')
            comment = $backup.Comment
        }
    }
}

<#
.SYNOPSIS
Read a single registry policy value.
#>
function Get-PolicyValue {
    param($Connection, $Guid, $Entry)

    try {
        $value = Get-GPRegistryValue @Connection -Guid $Guid -Key $Entry.key -ValueName $Entry.value_name
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'UnableToRetrievePolicyRegistryItem,*') { return }
        throw
    }
    if ($null -ne $value) {
        # GroupPolicy can include the Windows string terminator in registry data.
        $data = $value.Value
        if ($data -is [string] -and $value.Type -in 'String', 'ExpandString') {
            $data = $data.TrimEnd([char]0)
        }
        @{
            key = $Entry.key
            value_name = $Entry.value_name
            type = ([string]$value.Type).ToLowerInvariant()
            value = $data
            policy_state = ([string]$value.PolicyState).ToLowerInvariant()
        }
    }
}

<#
.SYNOPSIS
List permissions with trustee identifiers and inheritance flags.
#>
function Get-PolicyPermission {
    param($Connection, $Guid)

    foreach ($ace in Get-GPPermission @Connection -Guid $Guid -All) {
        @{
            name = $ace.Trustee.Name
            sid = $ace.Trustee.Sid.ToString()
            type = ([string]$ace.Trustee.SidType).ToLowerInvariant()
            inherited = $ace.Inherited
            denied = $ace.Denied
            level = switch ([string]$ace.Permission) {
                GpoRead { 'read' }
                GpoEdit { 'edit' }
                GpoApply { 'apply' }
                GpoEditDeleteModifySecurity { 'edit_delete_modify_security' }
                default { 'custom' }
            }
        }
    }
}

<#
.SYNOPSIS
Convert editable GPO properties to module options.
#>
function Get-PolicyProperty {
    param($Policy)

    @{
        name = $Policy.DisplayName
        description = [string]$Policy.Description
        status = switch ([string]$Policy.GpoStatus) {
            AllSettingsEnabled { 'all_enabled' }
            AllSettingsDisabled { 'all_disabled' }
            UserSettingsDisabled { 'user_disabled' }
            ComputerSettingsDisabled { 'computer_disabled' }
        }
    }
}

Export-ModuleMember -Function @(
    'Initialize-GroupPolicy'
    'Resolve-PolicyBackupPath'
    'Get-PolicyObject'
    'Get-PolicyBackup'
    'Get-PolicyValue'
    'Get-PolicyPermission'
    'Get-PolicyProperty'
)
