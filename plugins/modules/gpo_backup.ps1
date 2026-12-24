#!powershell

# Copyright (c) 2026 Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

#AnsibleRequires -CSharpUtil Ansible.Basic
#AnsibleRequires -PowerShell ..module_utils._GroupPolicy

$spec = @{
    options = @{
        name = @{ type = 'str' }
        guid = @{ type = 'str' }
        action = @{ type = 'str'; required = $true; choices = @('backup', 'restore') }
        path = @{ type = 'path'; required = $true }
        backup_id = @{ type = 'str' }
        comment = @{ type = 'str' }
        domain_server = @{ type = 'str' }
    }
    mutually_exclusive = @(, @('name', 'guid'))
    required_one_of = @(, @('name', 'guid'))
    required_if = @(, @('action', 'restore', @('backup_id')))
    supports_check_mode = $true
}

$module = [Ansible.Basic.AnsibleModule]::Create($args, $spec)
$p = $module.Params
$module.Result.changed = $false
$ErrorActionPreference = 'Stop'

$identity = if ($p.guid) { $p.guid } else { $p.name }
$operation = if ($p.action -eq 'restore') { "restore GPO '$identity' from backup '$($p.backup_id)'" } else { "back up GPO '$identity'" }
try {
    $connection = Initialize-GroupPolicy $p.domain_server
    $policy = Get-PolicyObject $connection $p.name $p.guid
    if (-not $policy) { throw 'The specified GPO does not exist.' }
    $module.Result.guid = $policy.Id.ToString()
    $path = Resolve-PolicyBackupPath $p.path
    if ($p.action -eq 'backup') {
        if ($null -ne $p.backup_id) { throw 'backup_id is only valid for restore.' }
        if ($module.CheckMode) {
            $module.Result.backup_id = [guid]::Empty.Guid
        }
        else {
            $options = @{}
            if ($p.comment) { $options.Comment = $p.comment }
            $backup = Backup-GPO @connection -Guid $policy.Id -Path $path @options
            $module.Result.backup_id = $backup.Id.ToString()
            $module.Result.creation_time = $backup.CreationTime.ToUniversalTime().ToString('o')
        }
    }
    else {
        if ($null -ne $p.comment) { throw 'comment is only valid for backup.' }
        if (-not $p.backup_id) { throw 'Restore requires a nonempty backup_id.' }
        $backup = Get-PolicyBackup $path $p.backup_id -RequireMatch
        if (-not $backup -or $backup.guid -ne $policy.Id.ToString() -or $backup.domain_name -ne $policy.DomainName) {
            throw 'The backup does not exist or does not match the GPO and domain.'
        }
        $module.Result.backup_id = $backup.backup_id
        $module.Result.creation_time = $backup.creation_time
        if (-not $module.CheckMode) {
            Restore-GPO @connection -Path $path -BackupId $backup.backup_id -Domain $policy.DomainName -Confirm:$false | Out-Null
        }
    }
    $module.Result.changed = $true
}
catch {
    $module.FailJson("Failed to $operation in '$($p.path)': $_", $_)
}

$module.ExitJson()
