#!powershell

# Copyright (c) 2026 Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

#AnsibleRequires -CSharpUtil Ansible.Basic
#AnsibleRequires -PowerShell ..module_utils._GroupPolicy

$spec = @{
    options = @{
        name = @{ type = 'str' }
        guid = @{ type = 'str' }
        path = @{ type = 'path'; required = $true }
        backup_id = @{ type = 'str' }
    }
    mutually_exclusive = @(, @('name', 'guid'))
    supports_check_mode = $true
}

$module = [Ansible.Basic.AnsibleModule]::Create($args, $spec)
$p = $module.Params
$module.Result.changed = $false
$ErrorActionPreference = 'Stop'

$filter = if ($p.backup_id) { $p.backup_id } elseif ($p.guid) { $p.guid } elseif ($p.name) { $p.name } else { 'all' }
try {
    $null = Initialize-GroupPolicy $null
    $path = Resolve-PolicyBackupPath $p.path
    $backups = Get-PolicyBackup $path $p.backup_id $p.name $p.guid
    $module.Result.backups = @($backups | Sort-Object -Property { $_.creation_time } -Descending)
}
catch {
    $module.FailJson("Failed to list backups in '$($p.path)' with filter '$filter': $_", $_)
}

$module.ExitJson()
