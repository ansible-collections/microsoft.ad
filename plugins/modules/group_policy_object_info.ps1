#!powershell

# Copyright (c) 2026 Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

#AnsibleRequires -CSharpUtil Ansible.Basic
#AnsibleRequires -PowerShell ..module_utils._GroupPolicy

$spec = @{
    options = @{
        name = @{ type = 'str' }
        guid = @{ type = 'str' }
        include_permissions = @{ type = 'bool'; default = $false }
        registry_values = @{ type = 'list'; elements = 'dict'
            options = @{
                key = @{ type = 'str'; required = $true; no_log = $false }
                value_name = @{ type = 'str'; required = $true }
            }
        }
        domain_server = @{ type = 'str' }
    }
    mutually_exclusive = @(, @('name', 'guid'))
    supports_check_mode = $true
}

$module = [Ansible.Basic.AnsibleModule]::Create($args, $spec)
$p = $module.Params
$module.Result.changed = $false
$ErrorActionPreference = 'Stop'

$identity = if ($p.guid) { $p.guid } elseif ($p.name) { $p.name } else { 'all' }
try {
    $connection = Initialize-GroupPolicy $p.domain_server
    $module.Result.group_policy_objects = @(
        foreach ($policy in Get-AnsiblePolicy $connection $p.name $p.guid) {
            $identity = $policy.Id.ToString()
            $item = Get-PolicyProperty $policy
            $item.guid = $policy.Id.ToString()
            $item.domain_name = $policy.DomainName
            $item.owner = [string]$policy.Owner
            $item.creation_time = $policy.CreationTime.ToUniversalTime().ToString('o')
            $item.modification_time = $policy.ModificationTime.ToUniversalTime().ToString('o')
            foreach ($section in 'User', 'Computer') {
                $item[$section.ToLowerInvariant() + '_version'] = @{
                    directory = $policy.$section.DSVersion
                    sysvol = $policy.$section.SysvolVersion
                }
            }
            if ($p.include_permissions) {
                $item.permissions = @(Get-PolicyPermission $connection $policy.Id)
            }
            if ($null -ne $p.registry_values) {
                $item.registry_values = @(
                    foreach ($entry in $p.registry_values) {
                        Get-PolicyValue $connection $policy.Id $entry
                    }
                )
            }
            $item
        }
    )
}
catch {
    $module.FailJson("Failed to read GPO '$identity': $_", $_)
}

$module.ExitJson()
